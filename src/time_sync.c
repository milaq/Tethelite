#include "time_sync.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

#include "esp_log.h"
#include "esp_event.h"
#include "esp_netif_sntp.h"
#include "apps/esp_sntp.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

#include "app_log.h"
#include "config.h"
#include "store.h"
#include "util.h"

static const char *TAG = "time";

static SemaphoreHandle_t s_mutex;
static bool s_initialized;
static bool s_synced;
static uint64_t s_last_start_ms;
static char s_servers[256];
/* SNTP restarts while unsynced are retried with a growing delay: five quick
 * attempts, then every 5 min, then every 15 min.  A gateway with no reachable
 * NTP source would otherwise log and re-init once a minute forever, pushing
 * everything else out of the 128-line log ring. */
static uint8_t s_retry_step;
static const uint32_t s_retry_ms[] = {
    60000, 60000, 60000, 60000, 60000, 300000, 900000,
};
/* SNTP keeps the server name pointers, so they must outlive the start call. */
static char s_ntp_names[2][128];

static void sync_cb(struct timeval *tv)
{
    s_synced = true;
    s_retry_step = 0;
    char iso[24];
    util_iso8601_from_epoch(tv->tv_sec, iso, sizeof(iso));
    char srv[48] = "";
    const char *name = esp_sntp_getservername(0);
    if (name && name[0]) {
        util_strlcpy(srv, name, sizeof(srv));
    } else {
        const ip_addr_t *ip = esp_sntp_getserver(0);
        if (!ip || ip_addr_isany(ip) ||
            !ipaddr_ntoa_r(ip, srv, sizeof(srv))) {
            util_strlcpy(srv, "unknown", sizeof(srv));
        }
    }
    ALOGI(TAG, "time synchronized: %s (server %s)", iso, srv);
}

static esp_err_t sntp_start_locked(void)
{
    if (s_initialized) {
        esp_netif_sntp_deinit();
        s_initialized = false;
    }

    app_config_t *cfg = store_config();
    time_dns_config_t td;
    store_lock();
    td = cfg->time_dns;
    store_unlock();

    esp_sntp_config_t sc = ESP_NETIF_SNTP_DEFAULT_CONFIG(DEFAULT_NTP_FALLBACK);
    sc.wait_for_sync = false;
    sc.start = true;
    sc.sync_cb = sync_cb;
    sc.renew_servers_after_new_IP = false;

    s_servers[0] = '\0';

    if (!td.manual_ntp) {
        sc.server_from_dhcp = true;
        sc.num_of_servers = 1;
        sc.servers[0] = DEFAULT_NTP_FALLBACK;
        /* Do not enable renew_servers_after_new_IP here.  DHCP ACK applies
         * option 42 directly; the renew handler would run after the ACK and
         * re-register pool.ntp.org over the DHCP-provided address.  The
         * fallback remains in slot 0 only when DHCP supplies no NTP server. */
        util_strlcpy(s_servers, DEFAULT_NTP_FALLBACK, sizeof(s_servers));
    } else {
        sc.server_from_dhcp = false;
        util_strlcpy(s_ntp_names[0], td.ntp1[0] ? td.ntp1 : DEFAULT_NTP_FALLBACK,
                     sizeof(s_ntp_names[0]));
        const char *s1 = s_ntp_names[0];
        const char *s2 = td.ntp2;
        sc.num_of_servers = 1;
        sc.servers[0] = s1;
        util_strlcpy(s_servers, s1, sizeof(s_servers));
        if (s2[0]) {
            util_strlcpy(s_ntp_names[1], s2, sizeof(s_ntp_names[1]));
            sc.num_of_servers = 2;
            sc.servers[1] = s_ntp_names[1];
            util_strlcat(s_servers, ", ", sizeof(s_servers));
            util_strlcat(s_servers, s_ntp_names[1], sizeof(s_servers));
        }
    }

    esp_err_t err = esp_netif_sntp_init(&sc);
    if (err != ESP_OK && err != ESP_ERR_INVALID_STATE) {
        ALOGE(TAG, "sntp init: %s", esp_err_to_name(err));
        return err;
    }
    s_initialized = true;
    s_last_start_ms = util_now_ms();
    ALOGI(TAG, "SNTP started (%s mode: %s)", td.manual_ntp ? "manual" : "auto", s_servers);
    return ESP_OK;
}

static esp_err_t sntp_start(void)
{
    if (!s_mutex) {
        s_mutex = xSemaphoreCreateMutex();
        if (!s_mutex) {
            return ESP_ERR_NO_MEM;
        }
    }
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    esp_err_t err = sntp_start_locked();
    xSemaphoreGive(s_mutex);
    return err;
}

static void time_task(void *arg)
{
    (void)arg;
    for (;;) {
        vTaskDelay(pdMS_TO_TICKS(30000));
        if (s_synced) {
            continue;
        }
        uint32_t step = s_retry_step;
        if (step >= ARRAY_SIZE(s_retry_ms)) {
            step = ARRAY_SIZE(s_retry_ms) - 1;
        }
        if (util_now_ms() - s_last_start_ms < s_retry_ms[step]) {
            continue;
        }
        if (s_retry_step < ARRAY_SIZE(s_retry_ms) - 1) {
            s_retry_step++;
        }
        uint32_t next = s_retry_ms[s_retry_step];
        ALOGW(TAG, "time still not synchronized, restarting SNTP "
              "(next retry in %u s)", (unsigned)(next / 1000));
        sntp_start();
        /* Also move the timestamp when the restart itself failed, so a hard
         * init error backs off instead of retrying every 30 s. */
        s_last_start_ms = util_now_ms();
    }
}

static void ip_event_handler(void *arg, esp_event_base_t base, int32_t id,
                             void *data)
{
    (void)arg;
    (void)base;
    (void)id;
    (void)data;
    /* DHCP has already applied option 42 (if present) by the time GOT_IP is
     * posted.  Restart SNTP so it queries the new server immediately instead
     * of waiting out a DNS timeout from before the interface had an address. */
    if (esp_sntp_restart()) {
        /* A fresh network is a fresh chance: retry at the fast cadence. */
        s_retry_step = 0;
        s_last_start_ms = util_now_ms();
        ALOGI(TAG, "network up, restarting SNTP");
    }
}

esp_err_t time_sync_init(void)
{
    esp_err_t err = sntp_start();
    esp_event_handler_register(IP_EVENT, IP_EVENT_ETH_GOT_IP,
                               ip_event_handler, NULL);
    esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP,
                               ip_event_handler, NULL);
    xTaskCreate(time_task, "timesync", 3072, NULL, 3, NULL);
    return err;
}

esp_err_t time_sync_apply_config(void)
{
    s_synced = false;
    s_retry_step = 0;
    return sntp_start();
}

bool time_sync_synced(void)
{
    return s_synced;
}

/* Report the servers SNTP is actually using.  In automatic mode lwIP may
 * replace the configured name with IPs received through DHCP option 42. */
static void collect_servers(char *out, size_t len)
{
    out[0] = '\0';
    for (int i = 0; i < CONFIG_LWIP_SNTP_MAX_SERVERS; i++) {
        const char *name = esp_sntp_getservername((u8_t)i);
        char addr[48];
        if (!name || !name[0]) {
            const ip_addr_t *ip = esp_sntp_getserver((u8_t)i);
            if (!ip || ip_addr_isany(ip) ||
                !ipaddr_ntoa_r(ip, addr, sizeof(addr))) {
                continue;
            }
            name = addr;
        }
        if (out[0]) {
            util_strlcat(out, ", ", len);
        }
        util_strlcat(out, name, len);
    }
}

void time_sync_status_json(cJSON *out)
{
    bool synced;
    char servers[256];
    bool manual_ntp;
    if (s_mutex) {
        xSemaphoreTake(s_mutex, portMAX_DELAY);
    }
    synced = s_synced;
    collect_servers(servers, sizeof(servers));
    if (!servers[0]) {
        util_strlcpy(servers, s_servers, sizeof(servers));
    }
    if (s_mutex) {
        xSemaphoreGive(s_mutex);
    }
    store_lock();
    manual_ntp = store_config()->time_dns.manual_ntp;
    store_unlock();
    cJSON_AddBoolToObject(out, "synced", synced);
    cJSON_AddStringToObject(out, "mode", manual_ntp ? "manual" : "auto");
    cJSON_AddStringToObject(out, "servers", servers);
    char iso[24];
    util_iso8601_now(iso, sizeof(iso));
    cJSON_AddStringToObject(out, "utc", iso);
    cJSON_AddNumberToObject(out, "epoch", (double)time(NULL));
}
