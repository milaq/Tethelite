#include "net.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp_event.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_netif.h"
#include "esp_netif_net_stack.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/semphr.h"

#include "esp_eth.h"
#include "esp_eth_driver.h"
#include "esp_eth_mac.h"
#include "esp_eth_netif_glue.h"
#include "esp_eth_phy.h"
#include "esp_eth_mac_w5500.h"
#include "esp_eth_phy_w5500.h"
#include "driver/gpio.h"
#include "driver/spi_master.h"

#include "lwip/dhcp.h"
#include "lwip/netif.h"

#include "app_log.h"
#include "config.h"
#include "store.h"
#include "util.h"

static const char *TAG = "net";

#define ETH_FAILOVER_MS   15000
#define ETH_SETTLE_MS     10000
#define WIFI_RETRY_MS     30000
#define WIFI_DHCP_TIMEOUT_MS 20000
/* Retry delays by number of consecutive attempts that ended without an IP.
 * A dead AP or a broken DHCP pool would otherwise re-associate and log every
 * 30 s forever, which buries everything else in the 128-line log ring. */
static const uint32_t s_wifi_backoff_ms[] = {
    30000, 60000, 120000, 240000, 480000, 600000,
};
#define DNS_REASSERT_MS   60000
#define DNS_RENEW_HOLD_MS 15000
#define WIFI_TEST_TIMEOUT (25 * 1000)

static SemaphoreHandle_t s_lock;
static esp_netif_t *s_eth_netif;
static esp_netif_t *s_wifi_netif;

static bool s_eth_started;
static bool s_eth_link;
static bool s_eth_ip;
static bool s_wifi_inited;
static bool s_wifi_started;
static bool s_wifi_connected;
static bool s_wifi_ip;
static bool s_wifi_want;
static bool s_wifi_connecting;

static char s_eth_ip_str[16];
static char s_wifi_ip_str[16];
static char s_hostname[64];

static uint64_t s_eth_last_ip_ms;
static uint64_t s_wifi_last_try_ms;
static uint64_t s_wifi_assoc_ms;
static uint64_t s_dns_last_ms;
static uint64_t s_dns_hold_until_ms;
static uint8_t s_wifi_fails;        /* consecutive attempts with no IP */
static uint32_t s_wifi_retry_ms;    /* delay before the next attempt */
static bool s_wifi_tried;           /* an attempt was already made */

static net_ip_cb_t s_ip_cb;

static uint32_t wifi_backoff_delay(uint8_t fails)
{
    if (fails >= ARRAY_SIZE(s_wifi_backoff_ms)) {
        fails = ARRAY_SIZE(s_wifi_backoff_ms) - 1;
    }
    return s_wifi_backoff_ms[fails];
}

/* Called with s_lock held. */
static void wifi_backoff_reset_locked(void)
{
    s_wifi_fails = 0;
    s_wifi_retry_ms = WIFI_RETRY_MS;
    s_wifi_tried = false;
}

static bool s_wifi_test_active;
static bool s_wifi_test_done;
static bool s_wifi_test_ok;
static char s_wifi_test_msg[128];

static bool s_wifi_test_got_ip;

static void on_got_ip(esp_netif_t *netif, const esp_netif_ip_info_t *ip)
{
    char buf[16];
    esp_ip4addr_ntoa(&ip->ip, buf, sizeof(buf));
    bool eth = (netif == s_eth_netif);
    uint8_t fails_before = 0;

    xSemaphoreTake(s_lock, portMAX_DELAY);
    if (eth) {
        util_strlcpy(s_eth_ip_str, buf, sizeof(s_eth_ip_str));
        s_eth_ip = true;
        s_eth_last_ip_ms = util_now_ms();
    } else {
        util_strlcpy(s_wifi_ip_str, buf, sizeof(s_wifi_ip_str));
        s_wifi_ip = true;
        s_wifi_connected = true;
        s_wifi_connecting = false;
        fails_before = s_wifi_fails;
        wifi_backoff_reset_locked();
        if (s_wifi_test_active) {
            s_wifi_test_got_ip = true;
        }
    }
    char hostname[64];
    util_strlcpy(hostname, s_hostname, sizeof(hostname));
    xSemaphoreGive(s_lock);

    ALOGI(TAG, "%s got IP %s", eth ? "ethernet" : "wifi", buf);
    if (!eth && fails_before) {
        ALOGI(TAG, "wifi reconnected after %u failed attempt(s)",
              (unsigned)fails_before);
    }
    if (s_ip_cb) {
        s_ip_cb(eth ? "eth" : "wifi", buf);
    }
    store_lock();
    bool manual_dns = store_config()->time_dns.manual_dns;
    store_unlock();
    if (manual_dns) {
        net_apply_dns();
    }
    (void)hostname;
}

static void on_lost_ip(esp_netif_t *netif)
{
    bool eth = (netif == s_eth_netif);
    bool had_ip;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    if (eth) {
        had_ip = s_eth_ip;
        /* A link-down already cleared the address and started the failover
         * timer.  Do not restart that timer when the stack's delayed lost-IP
         * event finally arrives. */
        if (had_ip) {
            s_eth_last_ip_ms = util_now_ms();
        }
        s_eth_ip = false;
        s_eth_ip_str[0] = '\0';
    } else {
        had_ip = s_wifi_ip;
        s_wifi_ip = false;
        s_wifi_ip_str[0] = '\0';
        if (had_ip) {
            /* Give the DHCP client a fresh timeout to renew or reacquire. */
            s_wifi_assoc_ms = util_now_ms();
        }
    }
    xSemaphoreGive(s_lock);
    if (had_ip) {
        ALOGW(TAG, "%s lost IP", eth ? "ethernet" : "wifi");
    }
}

static void net_event_handler(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    (void)arg;

    if (base == IP_EVENT) {
        ip_event_got_ip_t *ev = (ip_event_got_ip_t *)data;
        if (id == IP_EVENT_ETH_GOT_IP) {
            on_got_ip(ev->esp_netif, &ev->ip_info);
        } else if (id == IP_EVENT_STA_GOT_IP) {
            on_got_ip(ev->esp_netif, &ev->ip_info);
        } else if (id == IP_EVENT_ETH_LOST_IP) {
            on_lost_ip(ev->esp_netif);
        } else if (id == IP_EVENT_STA_LOST_IP) {
            on_lost_ip(ev->esp_netif);
        }
        return;
    }

    if (base == WIFI_EVENT) {
        if (id == WIFI_EVENT_STA_CONNECTED) {
            xSemaphoreTake(s_lock, portMAX_DELAY);
            s_wifi_connected = true;
            s_wifi_connecting = false;
            s_wifi_assoc_ms = util_now_ms();
            xSemaphoreGive(s_lock);
            ALOGI(TAG, "wifi associated");
        } else if (id == WIFI_EVENT_STA_DISCONNECTED) {
            xSemaphoreTake(s_lock, portMAX_DELAY);
            bool had_ip = s_wifi_ip;
            s_wifi_connected = false;
            s_wifi_connecting = false;
            s_wifi_ip = false;
            s_wifi_assoc_ms = 0;
            s_wifi_ip_str[0] = '\0';
            if (had_ip) {
                /* Losing a working link starts a new failure episode, so the
                 * first attempt after it is immediate and then backs off from
                 * 30 s again instead of inheriting the old schedule. */
                wifi_backoff_reset_locked();
            }
            xSemaphoreGive(s_lock);
            ALOGW(TAG, "wifi disconnected");
        }
        return;
    }

    if (base == ETH_EVENT) {
        if (id == ETHERNET_EVENT_CONNECTED) {
            xSemaphoreTake(s_lock, portMAX_DELAY);
            s_eth_link = true;
            xSemaphoreGive(s_lock);
            ALOGI(TAG, "ethernet link up");
        } else if (id == ETHERNET_EVENT_DISCONNECTED) {
            xSemaphoreTake(s_lock, portMAX_DELAY);
            s_eth_link = false;
            /* The IP stack reports IP_EVENT_ETH_LOST_IP only after its 120 s
             * lost-IP timer, which is far too late to fail over.  Treat the
             * link loss as an address loss so monitor_task() starts the WiFi
             * failover timer right away.  The delayed lost-IP event is then a
             * no-op (see on_lost_ip()). */
            s_eth_ip = false;
            s_eth_ip_str[0] = '\0';
            s_eth_last_ip_ms = util_now_ms();
            xSemaphoreGive(s_lock);
            ALOGW(TAG, "ethernet link down, dropping address for failover");
        }
        return;
    }
}

static esp_err_t netif_set_static(esp_netif_t *netif, bool enable, const char *ip,
                                  const char *mask, const char *gw)
{
    esp_err_t err;
    if (enable) {
        err = esp_netif_dhcpc_stop(netif);
        if (err != ESP_OK && err != ESP_ERR_ESP_NETIF_DHCP_ALREADY_STOPPED) {
            ALOGW(TAG, "dhcpc stop: %s", esp_err_to_name(err));
        }
        esp_netif_ip_info_t info;
        memset(&info, 0, sizeof(info));
        if (!util_parse_ipv4(ip, &info.ip.addr) ||
            !util_parse_ipv4(mask, &info.netmask.addr) ||
            !util_parse_ipv4(gw, &info.gw.addr)) {
            return ESP_ERR_INVALID_ARG;
        }
        err = esp_netif_set_ip_info(netif, &info);
        if (err != ESP_OK) {
            ALOGE(TAG, "set static ip: %s", esp_err_to_name(err));
        }
        return err;
    }

    esp_netif_dhcp_status_t st = ESP_NETIF_DHCP_INIT;
    esp_netif_dhcpc_get_status(netif, &st);
    if (st == ESP_NETIF_DHCP_STOPPED) {
        esp_netif_ip_info_t zero;
        memset(&zero, 0, sizeof(zero));
        esp_netif_set_ip_info(netif, &zero);
        err = esp_netif_dhcpc_start(netif);
        if (err != ESP_OK && err != ESP_ERR_ESP_NETIF_DHCP_ALREADY_STARTED) {
            ALOGW(TAG, "dhcpc start: %s", esp_err_to_name(err));
        }
    }
    return ESP_OK;
}

static void netif_apply_dns(esp_netif_t *netif, bool manual, const char *dns1, const char *dns2)
{
    if (!netif) {
        return;
    }
    esp_netif_dns_info_t d;
    memset(&d, 0, sizeof(d));
    d.ip.type = ESP_IPADDR_TYPE_V4;
    if (manual) {
        if (!util_parse_ipv4(dns1, &d.ip.u_addr.ip4.addr)) {
            return;
        }
        esp_netif_set_dns_info(netif, ESP_NETIF_DNS_MAIN, &d);
        if (dns2 && dns2[0] && util_parse_ipv4(dns2, &d.ip.u_addr.ip4.addr)) {
            esp_netif_set_dns_info(netif, ESP_NETIF_DNS_BACKUP, &d);
        } else {
            esp_netif_dns_info_t empty;
            memset(&empty, 0, sizeof(empty));
            empty.ip.type = ESP_IPADDR_TYPE_V4;
            esp_netif_set_dns_info(netif, ESP_NETIF_DNS_BACKUP, &empty);
        }
    }
}

/* Read the resolver the stack actually uses.  With manual DNS disabled this
 * comes from DHCP; with everything left on "automatic" the global lwIP DNS
 * entry is shared by all netifs. */
static bool netif_dns_server(esp_netif_t *netif, esp_netif_dns_type_t type,
                             char *out, size_t len)
{
    out[0] = '\0';
    if (!netif) {
        return false;
    }
    esp_netif_dns_info_t d;
    memset(&d, 0, sizeof(d));
    if (esp_netif_get_dns_info(netif, type, &d) != ESP_OK ||
        d.ip.type != ESP_IPADDR_TYPE_V4 || d.ip.u_addr.ip4.addr == 0) {
        return false;
    }
    return esp_ip4addr_ntoa(&d.ip.u_addr.ip4, out, len) != NULL;
}

static esp_err_t eth_start(void)
{
    if (s_eth_started) {
        return ESP_OK;
    }

    /* The WIZnet driver installs its RX-done GPIO ISR via gpio_isr_handler_add(),
     * which requires the GPIO ISR service. Without it the call fails silently and
     * the W5500 RX task only drains frames once per second, making every TCP
     * round trip take up to a second. ESP_ERR_INVALID_STATE means it is already
     * installed, which is fine. */
    esp_err_t isr_err = gpio_install_isr_service(0);
    if (isr_err != ESP_OK && isr_err != ESP_ERR_INVALID_STATE) {
        ALOGE(TAG, "gpio isr service: %s", esp_err_to_name(isr_err));
        return isr_err;
    }

    spi_bus_config_t buscfg = {
        .mosi_io_num = ETH_SPI_MOSI_GPIO,
        .miso_io_num = ETH_SPI_MISO_GPIO,
        .sclk_io_num = ETH_SPI_SCLK_GPIO,
        .quadwp_io_num = -1,
        .quadhd_io_num = -1,
        .max_transfer_sz = 2048,
    };
    esp_err_t err = spi_bus_initialize(ETH_SPI_HOST, &buscfg, SPI_DMA_CH_AUTO);
    if (err != ESP_OK && err != ESP_ERR_INVALID_STATE) {
        ALOGE(TAG, "spi bus: %s", esp_err_to_name(err));
        return err;
    }

    spi_device_interface_config_t devcfg = {
        .command_bits = 0,
        .address_bits = 0,
        .dummy_bits = 0,
        .mode = 0,
        .clock_speed_hz = ETH_SPI_CLOCK_HZ,
        .spics_io_num = ETH_SPI_CS_GPIO,
        .queue_size = 20,
    };
    /* The WIZnet driver adds the SPI device itself from this config. */
    eth_w5500_config_t w5cfg = ETH_W5500_DEFAULT_CONFIG(ETH_SPI_HOST, &devcfg);
    w5cfg.base.int_gpio_num = ETH_INT_GPIO;

    eth_mac_config_t maccfg = ETH_MAC_DEFAULT_CONFIG();

    esp_eth_mac_t *mac = esp_eth_mac_new_w5500(&w5cfg, &maccfg);
    eth_phy_config_t phycfg = ETH_PHY_DEFAULT_CONFIG();
    phycfg.phy_addr = 1;
    phycfg.reset_gpio_num = ETH_RST_GPIO;
    esp_eth_phy_t *phy = esp_eth_phy_new_w5500(&phycfg);
    if (!mac || !phy) {
        ALOGE(TAG, "failed to create W5500 mac/phy");
        if (mac) mac->del(mac);
        if (phy) phy->del(phy);
        return ESP_FAIL;
    }

    esp_eth_config_t ethcfg = ETH_DEFAULT_CONFIG(mac, phy);
    esp_eth_handle_t eth_handle = NULL;
    err = esp_eth_driver_install(&ethcfg, &eth_handle);
    if (err != ESP_OK) {
        ALOGE(TAG, "eth install: %s", esp_err_to_name(err));
        mac->del(mac);
        phy->del(phy);
        return err;
    }

    uint8_t macaddr[6] = { 0 };
    if (esp_read_mac(macaddr, ESP_MAC_BASE) == ESP_OK) {
        macaddr[0] |= 0x02; /* locally administered */
        esp_eth_ioctl(eth_handle, ETH_CMD_S_MAC_ADDR, macaddr);
    }

    esp_netif_config_t ncfg = ESP_NETIF_DEFAULT_ETH();
    s_eth_netif = esp_netif_new(&ncfg);
    if (!s_eth_netif) {
        esp_eth_driver_uninstall(eth_handle);
        return ESP_ERR_NO_MEM;
    }
    esp_eth_netif_glue_handle_t glue = esp_eth_new_netif_glue(eth_handle);
    if (!glue) {
        esp_netif_destroy(s_eth_netif);
        s_eth_netif = NULL;
        esp_eth_driver_uninstall(eth_handle);
        return ESP_ERR_NO_MEM;
    }
    esp_netif_attach(s_eth_netif, glue);

    err = esp_eth_start(eth_handle);
    if (err != ESP_OK) {
        ALOGE(TAG, "eth start: %s", esp_err_to_name(err));
        return err;
    }

    s_eth_started = true;
    ALOGI(TAG, "W5500 ethernet started");
    return ESP_OK;
}

static esp_err_t wifi_ensure_started_locked(void)
{
    if (s_wifi_started) {
        return ESP_OK;
    }
    if (!s_wifi_netif) {
        s_wifi_netif = esp_netif_create_default_wifi_sta();
        if (!s_wifi_netif) {
            return ESP_ERR_NO_MEM;
        }
    }
    if (!s_wifi_inited) {
        wifi_init_config_t init = WIFI_INIT_CONFIG_DEFAULT();
        esp_err_t err = esp_wifi_init(&init);
        if (err != ESP_OK) {
            ALOGE(TAG, "wifi init: %s", esp_err_to_name(err));
            return err;
        }
        esp_wifi_set_storage(WIFI_STORAGE_RAM);
        s_wifi_inited = true;
    }
    esp_err_t err = esp_wifi_set_mode(WIFI_MODE_STA);
    if (err != ESP_OK) {
        return err;
    }
    err = esp_wifi_start();
    if (err != ESP_OK) {
        ALOGE(TAG, "wifi start: %s", esp_err_to_name(err));
        return err;
    }
    s_wifi_started = true;
    return ESP_OK;
}

static esp_err_t wifi_ensure_started(void)
{
    xSemaphoreTake(s_lock, portMAX_DELAY);
    esp_err_t err = wifi_ensure_started_locked();
    xSemaphoreGive(s_lock);
    return err;
}

/* Must be called with s_lock held. */
static void wifi_configure_locked(void)
{
    app_wifi_config_t cfg;
    store_lock();
    cfg = store_config()->wifi;
    store_unlock();
    wifi_config_t wc;
    memset(&wc, 0, sizeof(wc));
    size_t sl = strlen(cfg.ssid);
    if (sl > sizeof(wc.sta.ssid)) {
        sl = sizeof(wc.sta.ssid);
    }
    memcpy(wc.sta.ssid, cfg.ssid, sl);
    size_t pl = strlen(cfg.password);
    if (pl > sizeof(wc.sta.password)) {
        pl = sizeof(wc.sta.password);
    }
    memcpy(wc.sta.password, cfg.password, pl);
    if (pl > 0) {
        wc.sta.threshold.authmode = WIFI_AUTH_WPA2_PSK;
    }
    esp_wifi_set_config(WIFI_IF_STA, &wc);
    const char *country = cfg.country[0] ? cfg.country : DEFAULT_COUNTRY;
    esp_wifi_set_country_code(country, true);
    netif_set_static(s_wifi_netif, cfg.static_ip, cfg.ip,
                     cfg.netmask, cfg.gateway);
}

static void wifi_connect_now(void)
{
    app_wifi_config_t wifi;
    store_lock();
    wifi = store_config()->wifi;
    store_unlock();
    if (!wifi.enabled || !wifi.ssid[0]) {
        return;
    }
    if (wifi_ensure_started() != ESP_OK) {
        return;
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    wifi_configure_locked();
    s_wifi_want = true;
    s_wifi_connecting = true;
    s_wifi_tried = true;
    s_wifi_last_try_ms = util_now_ms();
    xSemaphoreGive(s_lock);
    esp_wifi_disconnect();
    esp_wifi_connect();
    ALOGI(TAG, "wifi connecting to '%s'", wifi.ssid);
}

static void wifi_release(void)
{
    xSemaphoreTake(s_lock, portMAX_DELAY);
    if (s_wifi_test_active) {
        /* The WiFi test task owns the radio and releases it when it is done. */
        xSemaphoreGive(s_lock);
        return;
    }
    bool started = s_wifi_started;
    s_wifi_want = false;
    s_wifi_connecting = false;
    s_wifi_connected = false;
    s_wifi_ip = false;
    s_wifi_assoc_ms = 0;
    s_wifi_ip_str[0] = '\0';
    s_wifi_started = false;
    s_wifi_inited = false;
    wifi_backoff_reset_locked();
    xSemaphoreGive(s_lock);

    if (started) {
        esp_wifi_disconnect();
        esp_wifi_stop();
        esp_err_t err = esp_wifi_deinit();
        if (err != ESP_OK) {
            ALOGW(TAG, "wifi deinit: %s", esp_err_to_name(err));
            xSemaphoreTake(s_lock, portMAX_DELAY);
            s_wifi_inited = true;
            xSemaphoreGive(s_lock);
        } else {
            ALOGI(TAG, "wifi released (driver deinitialized)");
        }
    }
}

static void wifi_stop_standby(void)
{
    /* Ethernet is the primary path; hand the WiFi driver's internal buffers
     * back to the heap instead of keeping them resident in standby. */
    wifi_release();
}

static void monitor_task(void *arg)
{
    (void)arg;
    for (;;) {
        vTaskDelay(pdMS_TO_TICKS(1000));
        uint64_t now = util_now_ms();

        bool eth_ip;
        uint64_t eth_last;
        bool testing;
        bool wifi_connected;
        bool wifi_ip;
        bool wifi_want;
        bool wifi_tried;
        uint32_t wifi_retry;
        uint64_t wifi_last_try;
        uint64_t wifi_assoc;
        app_wifi_config_t wifi;
        time_dns_config_t td;

        store_lock();
        wifi = store_config()->wifi;
        td = store_config()->time_dns;
        store_unlock();

        xSemaphoreTake(s_lock, portMAX_DELAY);
        eth_ip = s_eth_ip;
        eth_last = s_eth_last_ip_ms;
        testing = s_wifi_test_active;
        wifi_connected = s_wifi_connected;
        wifi_ip = s_wifi_ip;
        wifi_want = s_wifi_want;
        wifi_tried = s_wifi_tried;
        wifi_retry = s_wifi_retry_ms;
        wifi_last_try = s_wifi_last_try_ms;
        wifi_assoc = s_wifi_assoc_ms;
        xSemaphoreGive(s_lock);

        if (testing) {
            /* A WiFi test owns the radio; leave it alone. */
        } else if (eth_ip) {
            /* Return to Ethernet once the lease has been stable. */
            if (now - eth_last >= ETH_SETTLE_MS) {
                if (wifi_connected || wifi_want) {
                    ALOGI(TAG, "ethernet stable, putting wifi back to standby");
                    wifi_stop_standby();
                }
            }
        } else {
            uint64_t down_since = eth_last;
            if (down_since == 0) {
                down_since = now; /* first run */
                xSemaphoreTake(s_lock, portMAX_DELAY);
                s_eth_last_ip_ms = now;
                xSemaphoreGive(s_lock);
            }
            if (wifi.enabled && wifi.ssid[0] &&
                now - down_since >= ETH_FAILOVER_MS) {
                if (wifi_connected && !wifi_ip && !wifi.static_ip &&
                    wifi_assoc != 0 &&
                    now - wifi_assoc >= WIFI_DHCP_TIMEOUT_MS) {
                    /* Associated but DHCP never completed.  No WIFI_EVENT will
                     * arrive for a lease that is never granted, so drop the
                     * link and let the retry below re-associate from scratch. */
                    ALOGW(TAG, "wifi associated but no IP for %u s, reconnecting",
                          (unsigned)(WIFI_DHCP_TIMEOUT_MS / 1000));
                    xSemaphoreTake(s_lock, portMAX_DELAY);
                    s_wifi_connected = false;
                    s_wifi_connecting = false;
                    s_wifi_ip = false;
                    s_wifi_assoc_ms = 0;
                    s_wifi_ip_str[0] = '\0';
                    s_wifi_last_try_ms = now;
                    xSemaphoreGive(s_lock);
                    esp_wifi_disconnect();
                    /* Wait out the retry delay instead of retrying at once. */
                    wifi_connected = false;
                    wifi_last_try = now;
                }
                if (!wifi_connected && now - wifi_last_try >= wifi_retry) {
                    if (wifi_tried) {
                        /* The previous attempt produced no IP: step the delay
                         * up before scheduling the next one, so a dead AP or a
                         * broken DHCP pool does not re-associate and log every
                         * 30 s forever. */
                        uint8_t fails;
                        xSemaphoreTake(s_lock, portMAX_DELAY);
                        if (s_wifi_fails < 255) {
                            s_wifi_fails++;
                        }
                        s_wifi_retry_ms = wifi_backoff_delay(s_wifi_fails);
                        wifi_retry = s_wifi_retry_ms;
                        fails = s_wifi_fails;
                        xSemaphoreGive(s_lock);
                        if (fails >= 2) {
                            ALOGW(TAG, "wifi still down after %u attempts, "
                                  "next try in %u s", (unsigned)fails,
                                  (unsigned)(wifi_retry / 1000));
                        }
                    }
                    wifi_connect_now();
                }
            }
        }

        /* Re-assert manual DNS: DHCP renewals can overwrite it. */
        if (td.manual_dns &&
            (now < s_dns_hold_until_ms ||
             now - s_dns_last_ms >= DNS_REASSERT_MS)) {
            s_dns_last_ms = now;
            netif_apply_dns(s_eth_netif, true, td.dns1, td.dns2);
            netif_apply_dns(s_wifi_netif, true, td.dns1, td.dns2);
        }
    }
}

esp_err_t net_init(void)
{
    s_lock = xSemaphoreCreateMutex();
    if (!s_lock) {
        return ESP_ERR_NO_MEM;
    }
    wifi_backoff_reset_locked();

    esp_err_t err = esp_netif_init();
    if (err != ESP_OK && err != ESP_ERR_INVALID_STATE) {
        return err;
    }
    err = esp_event_loop_create_default();
    if (err != ESP_OK && err != ESP_ERR_INVALID_STATE) {
        return err;
    }
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, ESP_EVENT_ANY_ID, net_event_handler, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, net_event_handler, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(ETH_EVENT, ESP_EVENT_ANY_ID, net_event_handler, NULL));

    app_config_t *cfg = store_config();
    util_strlcpy(s_hostname, cfg->hostname, sizeof(s_hostname));

    eth_start();
    if (s_eth_netif) {
        esp_netif_set_hostname(s_eth_netif, s_hostname);
        netif_set_static(s_eth_netif, cfg->eth.static_ip, cfg->eth.ip,
                         cfg->eth.netmask, cfg->eth.gateway);
    }

    if (cfg->wifi.enabled && cfg->wifi.ssid[0]) {
        if (wifi_ensure_started() == ESP_OK) {
            ALOGI(TAG, "wifi enabled (ssid '%s')", cfg->wifi.ssid);
            esp_netif_set_hostname(s_wifi_netif, s_hostname);
            /* Ethernet is the primary path.  Leave WiFi idle at boot and let
             * monitor_task start it only after Ethernet has been without an
             * address for ETH_FAILOVER_MS. */
        }
    }

    net_apply_dns();
    snprintf(s_wifi_test_msg, sizeof(s_wifi_test_msg), "not run");
    xTaskCreate(monitor_task, "netmon", 4096, NULL, 4, NULL);
    return ESP_OK;
}

void net_set_ip_cb(net_ip_cb_t cb)
{
    s_ip_cb = cb;
}

const char *net_hostname(void)
{
    return s_hostname;
}

net_path_t net_active_path(void)
{
    net_path_t p = NET_PATH_NONE;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    if (s_eth_ip) {
        p = NET_PATH_ETH;
    } else if (s_wifi_ip) {
        p = NET_PATH_WIFI;
    }
    xSemaphoreGive(s_lock);
    return p;
}

const char *net_active_ifname(void)
{
    net_path_t p = net_active_path();
    if (p == NET_PATH_ETH) {
        return "eth";
    }
    if (p == NET_PATH_WIFI) {
        return "wifi";
    }
    return "none";
}

const char *net_active_ip(void)
{
    /* Hand out a rotating buffer so two concurrent HTTP servers cannot
     * clobber each other's result before they copy it. */
    static char bufs[4][16];
    static unsigned idx;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    char *ip = bufs[idx++ & 3u];
    ip[0] = '\0';
    if (s_eth_ip) {
        util_strlcpy(ip, s_eth_ip_str, sizeof(bufs[0]));
    } else if (s_wifi_ip) {
        util_strlcpy(ip, s_wifi_ip_str, sizeof(bufs[0]));
    }
    xSemaphoreGive(s_lock);
    return ip;
}

bool net_eth_has_ip(void)
{
    bool v;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    v = s_eth_ip;
    xSemaphoreGive(s_lock);
    return v;
}

bool net_wifi_has_ip(void)
{
    bool v;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    v = s_wifi_ip;
    xSemaphoreGive(s_lock);
    return v;
}

esp_err_t net_set_hostname(const char *hostname)
{
    if (!util_is_valid_hostname(hostname)) {
        return ESP_ERR_INVALID_ARG;
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    util_strlcpy(s_hostname, hostname, sizeof(s_hostname));
    xSemaphoreGive(s_lock);
    if (s_eth_netif) {
        esp_netif_set_hostname(s_eth_netif, hostname);
    }
    if (s_wifi_netif) {
        esp_netif_set_hostname(s_wifi_netif, hostname);
    }
    return ESP_OK;
}

esp_err_t net_apply_dns(void)
{
    time_dns_config_t td;
    store_lock();
    td = store_config()->time_dns;
    store_unlock();
    if (td.manual_dns) {
        netif_apply_dns(s_eth_netif, true, td.dns1, td.dns2);
        netif_apply_dns(s_wifi_netif, true, td.dns1, td.dns2);
    }
    s_dns_last_ms = util_now_ms();
    return ESP_OK;
}

static esp_err_t dhcp_renew_cb(void *ctx)
{
    struct netif *n = (struct netif *)esp_netif_get_netif_impl((esp_netif_t *)ctx);
    if (!n) {
        return ESP_ERR_INVALID_ARG;
    }
    return dhcp_renew(n) == ERR_OK ? ESP_OK : ESP_FAIL;
}

esp_err_t net_dhcp_renew(void)
{
    esp_netif_t *netif = NULL;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    netif = s_eth_ip ? s_eth_netif : (s_wifi_ip ? s_wifi_netif : NULL);
    xSemaphoreGive(s_lock);
    if (!netif) {
        return ESP_ERR_INVALID_STATE;
    }

    esp_netif_dhcp_status_t st = ESP_NETIF_DHCP_INIT;
    if (esp_netif_dhcpc_get_status(netif, &st) != ESP_OK ||
        st != ESP_NETIF_DHCP_STARTED) {
        return ESP_ERR_INVALID_STATE;
    }

    ALOGI(TAG, "renewing DHCP lease on %s",
          netif == s_eth_netif ? "eth" : "wifi");
    /* A renewal ACK overwrites manual DNS; re-assert it briefly in case
     * only NTP was switched back to automatic. */
    s_dns_hold_until_ms = util_now_ms() + DNS_RENEW_HOLD_MS;
    s_dns_last_ms = 0;
    return esp_netif_tcpip_exec(dhcp_renew_cb, netif);
}

esp_err_t net_apply_config(void)
{
    char hostname[64];
    app_eth_config_t eth;
    app_wifi_config_t wifi;
    store_lock();
    util_strlcpy(hostname, store_config()->hostname, sizeof(hostname));
    eth = store_config()->eth;
    wifi = store_config()->wifi;
    store_unlock();

    net_set_hostname(hostname);

    if (s_eth_netif) {
        netif_set_static(s_eth_netif, eth.static_ip, eth.ip,
                         eth.netmask, eth.gateway);
    }

    if (wifi.enabled && wifi.ssid[0]) {
        bool was_started;
        xSemaphoreTake(s_lock, portMAX_DELAY);
        was_started = s_wifi_started;
        xSemaphoreGive(s_lock);
        if (wifi_ensure_started() == ESP_OK) {
            if (!was_started) {
                ALOGI(TAG, "wifi enabled (ssid '%s')", wifi.ssid);
            }
            if (s_wifi_netif) {
                esp_netif_set_hostname(s_wifi_netif, hostname);
            }
            xSemaphoreTake(s_lock, portMAX_DELAY);
            wifi_configure_locked();
            bool active = s_wifi_connected || s_wifi_want;
            if (active) {
                /* New credentials start a fresh schedule: the reconnect below
                 * is immediate, and a failed attempt retries from 30 s again
                 * instead of inheriting a 10-minute delay. */
                wifi_backoff_reset_locked();
            }
            xSemaphoreGive(s_lock);
            /* Reconnect with the new credentials if we are using WiFi. */
            if (active) {
                wifi_connect_now();
            }
        }
    } else {
        /* WiFi disabled: stop and deinit so the driver's internal buffers are
         * not left resident. */
        wifi_release();
    }

    net_apply_dns();
    return ESP_OK;
}

void net_status_json(cJSON *out, bool admin)
{
    app_config_t *cfg = store_config();
    const char *path = net_active_ifname();

    char hostname[64];
    char eth_addr[16];
    char wifi_addr[16];
    bool eth_link, eth_ip, wifi_connected, wifi_ip, wifi_standby;
    esp_netif_t *active = NULL;

    xSemaphoreTake(s_lock, portMAX_DELAY);
    util_strlcpy(hostname, s_hostname, sizeof(hostname));
    util_strlcpy(eth_addr, s_eth_ip_str, sizeof(eth_addr));
    util_strlcpy(wifi_addr, s_wifi_ip_str, sizeof(wifi_addr));
    eth_link = s_eth_link;
    eth_ip = s_eth_ip;
    wifi_connected = s_wifi_connected;
    wifi_ip = s_wifi_ip;
    wifi_standby = s_wifi_started && !s_wifi_connected && !s_wifi_want;
    active = eth_ip ? s_eth_netif : (wifi_ip ? s_wifi_netif : NULL);
    xSemaphoreGive(s_lock);

    bool wifi_enabled;
    char wifi_ssid[33];
    bool eth_static;
    bool wifi_static;
    bool manual_dns;
    char dns1[16];
    char dns2[16];
    store_lock();
    wifi_enabled = cfg->wifi.enabled;
    util_strlcpy(wifi_ssid, cfg->wifi.ssid, sizeof(wifi_ssid));
    eth_static = cfg->eth.static_ip;
    wifi_static = cfg->wifi.static_ip;
    manual_dns = cfg->time_dns.manual_dns;
    util_strlcpy(dns1, cfg->time_dns.dns1, sizeof(dns1));
    util_strlcpy(dns2, cfg->time_dns.dns2, sizeof(dns2));
    store_unlock();

    char netmask[16] = "";
    char gateway[16] = "";
    if (!manual_dns) {
        dns1[0] = '\0';
        dns2[0] = '\0';
    }
    if (active) {
        esp_netif_ip_info_t info;
        memset(&info, 0, sizeof(info));
        if (esp_netif_get_ip_info(active, &info) == ESP_OK) {
            if (info.netmask.addr) {
                esp_ip4addr_ntoa(&info.netmask, netmask, sizeof(netmask));
            }
            if (info.gw.addr) {
                esp_ip4addr_ntoa(&info.gw, gateway, sizeof(gateway));
            }
        }
        if (!manual_dns) {
            netif_dns_server(active, ESP_NETIF_DNS_MAIN, dns1, sizeof(dns1));
            netif_dns_server(active, ESP_NETIF_DNS_BACKUP, dns2, sizeof(dns2));
            if (dns2[0] && strcmp(dns1, dns2) == 0) {
                dns2[0] = '\0';
            }
        }
    }

    cJSON_AddStringToObject(out, "path", path);
    cJSON_AddStringToObject(out, "hostname", hostname);
    cJSON_AddBoolToObject(out, "ethLink", eth_link);
    cJSON_AddBoolToObject(out, "ethIp", eth_ip);
    cJSON_AddStringToObject(out, "ethIpAddress", eth_addr);
    cJSON_AddBoolToObject(out, "wifiEnabled", wifi_enabled);
    cJSON_AddBoolToObject(out, "wifiConnected", wifi_connected);
    cJSON_AddBoolToObject(out, "wifiIp", wifi_ip);
    cJSON_AddStringToObject(out, "wifiIpAddress", wifi_addr);
    cJSON_AddStringToObject(out, "wifiSsid", wifi_ssid);
    cJSON_AddBoolToObject(out, "wifiStandby", wifi_standby);
    cJSON_AddBoolToObject(out, "ethStatic", eth_static);
    cJSON_AddBoolToObject(out, "wifiStatic", wifi_static);
    cJSON_AddStringToObject(out, "netmask", netmask);
    cJSON_AddStringToObject(out, "gateway", gateway);
    cJSON_AddStringToObject(out, "dnsMode", manual_dns ? "manual" : "auto");
    cJSON_AddStringToObject(out, "dns1", dns1);
    cJSON_AddStringToObject(out, "dns2", dns2);

    if (wifi_connected) {
        wifi_ap_record_t ap;
        if (esp_wifi_sta_get_ap_info(&ap) == ESP_OK) {
            cJSON_AddNumberToObject(out, "rssi", ap.rssi);
        }
    }

    if (admin) {
        uint8_t mac[6] = { 0 };
        if (esp_read_mac(mac, ESP_MAC_BASE) == ESP_OK) {
            char m[18];
            snprintf(m, sizeof(m), "%02x:%02x:%02x:%02x:%02x:%02x",
                     mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
            cJSON_AddStringToObject(out, "mac", m);
        }
    }
    (void)admin;
}

/* -------------------------------- WiFi test ------------------------------- */

static void wifi_test_task(void *arg)
{
    char *ssid = ((char **)arg)[0];
    char *password = ((char **)arg)[1];
    char *country = ((char **)arg)[2];

    if (wifi_ensure_started() != ESP_OK) {
        goto failed;
    }

    esp_wifi_set_country_code(country[0] ? country : DEFAULT_COUNTRY, true);

    wifi_config_t wc;
    memset(&wc, 0, sizeof(wc));
    size_t sl = strlen(ssid);
    if (sl > sizeof(wc.sta.ssid)) sl = sizeof(wc.sta.ssid);
    memcpy(wc.sta.ssid, ssid, sl);
    size_t pl = strlen(password);
    if (pl > sizeof(wc.sta.password)) pl = sizeof(wc.sta.password);
    memcpy(wc.sta.password, password, pl);
    if (pl > 0) {
        wc.sta.threshold.authmode = WIFI_AUTH_WPA2_PSK;
    }
    if (esp_wifi_set_config(WIFI_IF_STA, &wc) != ESP_OK) {
        goto failed;
    }
    esp_wifi_disconnect();
    ALOGI(TAG, "wifi test: connecting to '%s'", ssid);
    if (esp_wifi_connect() != ESP_OK) {
        goto failed;
    }

    uint64_t deadline = util_now_ms() + WIFI_TEST_TIMEOUT;
    bool ok = false;
    while (util_now_ms() < deadline) {
        vTaskDelay(pdMS_TO_TICKS(250));
        xSemaphoreTake(s_lock, portMAX_DELAY);
        ok = s_wifi_test_got_ip;
        xSemaphoreGive(s_lock);
        if (ok) {
            break;
        }
    }

    esp_wifi_disconnect();
    if (ok) {
        ALOGI(TAG, "wifi test: connected and received an IP");
    } else {
        ALOGW(TAG, "wifi test: could not connect or no IP");
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    s_wifi_test_ok = ok;
    s_wifi_test_done = true;
    s_wifi_test_active = false;
    snprintf(s_wifi_test_msg, sizeof(s_wifi_test_msg),
             ok ? "connected and received an IP" : "could not connect or no IP");
    s_wifi_test_got_ip = false;
    bool eth_ip = s_eth_ip;
    xSemaphoreGive(s_lock);

    /* Restore the saved WiFi configuration, but only reconnect when the
     * device is actually relying on WiFi. */
    esp_wifi_disconnect();
    if (!eth_ip) {
        wifi_connect_now();
    }
    /* When nothing is using the radio (Ethernet is primary, or saved WiFi is
     * disabled), release the driver so its internal buffers return to the
     * heap. */
    bool in_use;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    in_use = s_wifi_connected || s_wifi_want || s_wifi_connecting;
    xSemaphoreGive(s_lock);
    if (!in_use) {
        wifi_release();
    }

    for (int i = 0; i < 3; i++) {
        free(((char **)arg)[i]);
    }
    free(arg);
    vTaskDelete(NULL);
    return;

failed:
    esp_wifi_disconnect();
    xSemaphoreTake(s_lock, portMAX_DELAY);
    s_wifi_test_ok = false;
    s_wifi_test_done = true;
    s_wifi_test_active = false;
    snprintf(s_wifi_test_msg, sizeof(s_wifi_test_msg), "failed to start WiFi test");
    s_wifi_test_got_ip = false;
    xSemaphoreGive(s_lock);
    bool eth_ip_failed;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    eth_ip_failed = s_eth_ip;
    xSemaphoreGive(s_lock);
    if (!eth_ip_failed) {
        wifi_connect_now();
    }
    bool in_use_failed;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    in_use_failed = s_wifi_connected || s_wifi_want || s_wifi_connecting;
    xSemaphoreGive(s_lock);
    if (!in_use_failed) {
        wifi_release();
    }
    for (int i = 0; i < 3; i++) {
        free(((char **)arg)[i]);
    }
    free(arg);
    vTaskDelete(NULL);
}

void net_wifi_test_start(const char *ssid, const char *password, const char *country)
{
    xSemaphoreTake(s_lock, portMAX_DELAY);
    if (s_wifi_test_active) {
        xSemaphoreGive(s_lock);
        return;
    }
    s_wifi_test_active = true;
    s_wifi_test_done = false;
    s_wifi_test_ok = false;
    s_wifi_test_got_ip = false;
    /* The test drives its own connect; start it from a clean retry schedule. */
    wifi_backoff_reset_locked();
    snprintf(s_wifi_test_msg, sizeof(s_wifi_test_msg), "connecting...");
    xSemaphoreGive(s_lock);

    char pwbuf[65];
    util_strlcpy(pwbuf, password ? password : "", sizeof(pwbuf));
    if (!pwbuf[0] && ssid && ssid[0]) {
        /* The UI clears the password field after loading; reuse the stored
         * secret when testing the configured network. */
        char cur[33];
        char stored[65];
        store_lock();
        util_strlcpy(cur, store_config()->wifi.ssid, sizeof(cur));
        util_strlcpy(stored, store_config()->wifi.password, sizeof(stored));
        store_unlock();
        if (strcmp(cur, ssid) == 0) {
            util_strlcpy(pwbuf, stored, sizeof(pwbuf));
        }
    }

    char **args = calloc(3, sizeof(char *));
    if (!args) {
        xSemaphoreTake(s_lock, portMAX_DELAY);
        s_wifi_test_active = false;
        s_wifi_test_done = true;
        snprintf(s_wifi_test_msg, sizeof(s_wifi_test_msg), "out of memory");
        xSemaphoreGive(s_lock);
        return;
    }
    args[0] = util_strdup(ssid ? ssid : "");
    args[1] = util_strdup(pwbuf);
    args[2] = util_strdup(country ? country : "");
    if (!args[0] || !args[1] || !args[2]) {
        for (int i = 0; i < 3; i++) free(args[i]);
        free(args);
        xSemaphoreTake(s_lock, portMAX_DELAY);
        s_wifi_test_active = false;
        s_wifi_test_done = true;
        snprintf(s_wifi_test_msg, sizeof(s_wifi_test_msg), "out of memory");
        xSemaphoreGive(s_lock);
        return;
    }
    if (xTaskCreate(wifi_test_task, "wifitest", 4096, args, 4, NULL) != pdPASS) {
        for (int i = 0; i < 3; i++) free(args[i]);
        free(args);
        xSemaphoreTake(s_lock, portMAX_DELAY);
        s_wifi_test_active = false;
        s_wifi_test_done = true;
        snprintf(s_wifi_test_msg, sizeof(s_wifi_test_msg), "could not start test task");
        xSemaphoreGive(s_lock);
    }
}

void net_wifi_test_status_json(cJSON *out)
{
    xSemaphoreTake(s_lock, portMAX_DELAY);
    cJSON_AddBoolToObject(out, "running", s_wifi_test_active);
    cJSON_AddBoolToObject(out, "done", s_wifi_test_done);
    cJSON_AddBoolToObject(out, "ok", s_wifi_test_ok);
    cJSON_AddStringToObject(out, "message", s_wifi_test_msg);
    xSemaphoreGive(s_lock);
}
