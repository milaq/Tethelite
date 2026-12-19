#include "modem.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "driver/gpio.h"
#include "driver/uart.h"
#include "esp_log.h"
#include "esp_system.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

#include "app_log.h"
#include "config.h"
#include "store.h"
#include "util.h"

static const char *TAG = "modem";

#define MODEM_BOOT_ATTEMPTS          3
#define MODEM_BOOT_PROBES_RETRY      8
#define MODEM_BOOT_RETRY_DELAY_MS    5000
#define MODEM_BOOT_LISTEN_MS         14000  /* cold: let the modem rail settle */
#define MODEM_BOOT_QUIET_MS          12000
#define MODEM_BOOT_LISTEN_WARM_MS    10000
#define MODEM_BOOT_QUIET_WARM_MS     6000
#define MODEM_BOOT_LISTEN_PROBE_MS   600
#define MODEM_BOOT_PROBE_TIMEOUT_MS  1500
#define MODEM_BOOT_PROBE_GAP_MS      500
#define MODEM_SIM_WAIT_MS            5000

#define MODEM_WD_INTERVAL_MS       60000
#define MODEM_WD_TIMEOUT_MS        2000
#define MODEM_WD_MAX_MISSES        3
#define MODEM_WD_COOLDOWN_MS       300000

/* Periodic refresh of signal/operator/SMSC while the modem is idle.  Short
 * timeouts keep a queued SMS from waiting long if the refresh runs first. */
#define MODEM_INFO_INTERVAL_MS     60000
#define MODEM_INFO_TIMEOUT_MS      2000
#define MODEM_OWN_RETRY_MS        300000
#define MODEM_OWN_RETRY_FAST_MS    60000

/* The module has no reliable SIM-removal URC on this hardware, so presence is
 * polled.  This is the only way to notice a card being pulled or inserted. */
#define MODEM_SIM_POLL_MS          15000

/* Some A7670E revisions latch "SIM not inserted" even after the card is put
 * back; only a SIM-interface or module reset recovers it.  Recovery is
 * bounded: quick retries for the first minutes, then a slower schedule, then
 * stop and require a manual restart. */
#define MODEM_SIM_RECOVER_FIRST_MS     60000ULL
#define MODEM_SIM_RECOVER_SWAP_MS     300000ULL   /* first 5 minutes */
#define MODEM_SIM_RECOVER_HOUR_MS    3600000ULL   /* first hour */
#define MODEM_SIM_RECOVER_GIVEUP_MS (24ULL * 3600000ULL)
#define MODEM_SIM_RECOVER_FAST_MS      60000ULL
#define MODEM_SIM_RECOVER_MID_MS      300000ULL
#define MODEM_SIM_RECOVER_LATE_MS     900000ULL
#define MODEM_SIM_RECOVER_FULL_MS     300000ULL

typedef enum {
    REQ_AT = 0,
    REQ_SMS,
    REQ_APPLY,
    REQ_REINIT,
} req_kind_t;

typedef struct at_req {
    req_kind_t kind;
    char cmd[320];
    char pdu[800];
    char resp[3072];
    size_t resp_len;
    uint32_t timeout_ms;
    esp_err_t result;
    SemaphoreHandle_t done;
    int refs;
} at_req_t;

static portMUX_TYPE s_ref_mux = portMUX_INITIALIZER_UNLOCKED;

static QueueHandle_t s_queue;
static SemaphoreHandle_t s_info_lock;
static modem_state_t s_state = MODEM_OFF;
static modem_sms_cb_t s_sms_cb;

static int s_rssi = 99;
static int s_ber = 99;
static int s_reg = -1;
static bool s_sms_supported;
static bool s_sms_support_checked;
static bool s_sim_ready;
static bool s_sim_state_checked;
static char s_operator[48];
static char s_imei[24];
static char s_model[40];
static char s_smsc[40];
static bool s_smsc_settled;         /* auto mode: s_smsc came from the SIM */
static char s_own_number[24];
static uint64_t s_own_next_ms;
static uint64_t s_own_first_ms;
static char s_last_error[96];
static bool s_expect_cmt;

/* Radio information.  s_radio is "", "none", "2g", "3g" or "lte"; s_band is
 * the serving band in display form (B3, GSM 900, ...). */
static char s_radio[8];
static char s_band[24];
static bool s_supports_2g;
static bool s_supports_lte;
static bool s_net_caps_checked;
static int s_net_mode;                  /* AT+CNMP mode, 0 = unknown */
static bool s_net_mode_checked;
static uint64_t s_gsm_bands;            /* AT+CNBP GSM preference bitmap */
static bool s_cpsi_warned;

static char s_runtime_pin[16];
static bool s_have_runtime_pin;

/* Runtime watchdog state, only touched from the modem task. */
static uint64_t s_wd_next_probe_ms;
static uint64_t s_wd_cooldown_until_ms;
static int s_wd_misses;

/* Next signal/operator/SMSC refresh and next SIM presence probe, only touched
 * from the modem task. */
static uint64_t s_info_next_ms;
static uint64_t s_sim_next_ms;

/* SIM lock and recovery state.  The modem task is the only writer; status
 * reads take info_lock(). */
static char s_sim_lock[4];              /* "", "pin", "puk" */
static bool s_sim_recoverable = true;   /* false for PIN/PUK-locked cards */
static bool s_sim_recover_stopped;
static bool s_sim_recover_active;
static bool s_sim_recover_full_done;
static int s_sim_recover_attempts;
static uint64_t s_sim_recover_since_ms;
static uint64_t s_sim_recover_next_ms;
static uint64_t s_sim_recover_last_full_ms;

static void info_lock(void) { xSemaphoreTake(s_info_lock, portMAX_DELAY); }
static void info_unlock(void) { xSemaphoreGive(s_info_lock); }

static void set_state(modem_state_t st)
{
    info_lock();
    s_state = st;
    if (st == MODEM_BOOTING) {
        /* The module is starting from scratch: cached probe results are not
         * valid until the boot sequence fills them in again.  These sentinels
         * mean "unknown", as opposed to a determined false/empty value. */
        s_sms_supported = false;
        s_sms_support_checked = false;
        s_sim_ready = false;
        s_sim_state_checked = false;
        s_rssi = 99;
        s_ber = 99;
        s_reg = -1;
        s_operator[0] = '\0';
        /* The SMSC and own number belong to the SIM/network, not the module,
         * so a reboot or SIM swap must not keep the previous values around. */
        s_smsc[0] = '\0';
        s_smsc_settled = false;
        s_own_number[0] = '\0';
        s_own_next_ms = 0;
        s_own_first_ms = 0;
        /* Radio information is refreshed from the module after it boots. */
        s_radio[0] = '\0';
        s_band[0] = '\0';
        s_supports_2g = false;
        s_supports_lte = false;
        s_net_caps_checked = false;
        s_net_mode = 0;
        s_net_mode_checked = false;
        s_gsm_bands = 0;
        s_cpsi_warned = false;
    }
    info_unlock();
}

static void set_last_error(const char *msg)
{
    bool changed;
    info_lock();
    changed = strcmp(s_last_error, msg ? msg : "") != 0;
    if (changed) {
        util_strlcpy(s_last_error, msg ? msg : "", sizeof(s_last_error));
    }
    info_unlock();
    if (changed && msg && msg[0]) {
        ALOGW(TAG, "%s", msg);
    }
}

static const char *state_str(modem_state_t st)
{
    switch (st) {
    case MODEM_OFF: return "off";
    case MODEM_BOOTING: return "booting";
    case MODEM_READY: return "ready";
    case MODEM_NO_SMS: return "no-sms";
    case MODEM_ERROR: return "error";
    }
    return "unknown";
}

const char *modem_state_str(void)
{
    return state_str(modem_state());
}

modem_state_t modem_state(void)
{
    info_lock();
    modem_state_t st = s_state;
    info_unlock();
    return st;
}

bool modem_ready(void)
{
    modem_state_t st = modem_state();
    return st == MODEM_READY || st == MODEM_NO_SMS;
}

bool modem_sim_ready(void)
{
    info_lock();
    bool ready = s_sim_ready;
    info_unlock();
    return ready;
}

bool modem_registered(void)
{
    info_lock();
    /* 1 = registered on the home network, 5 = registered while roaming. */
    bool registered = (s_reg == 1 || s_reg == 5);
    info_unlock();
    return registered;
}

const char *modem_smsc(void)
{
    return s_smsc;
}

void modem_own_number_copy(char *out, size_t out_len)
{
    if (!out || out_len == 0) {
        return;
    }
    info_lock();
    util_strlcpy(out, s_own_number, out_len);
    info_unlock();
}

/* -------------------------------- AT engine ------------------------------- */

static void req_append(at_req_t *req, const char *line)
{
    size_t l = strlen(line);
    if (req->resp_len + l + 2 >= sizeof(req->resp)) {
        return;
    }
    memcpy(req->resp + req->resp_len, line, l);
    req->resp_len += l;
    req->resp[req->resp_len++] = '\n';
    req->resp[req->resp_len] = '\0';
}

static bool parse_final(const char *line, bool *ok)
{
    if (strcmp(line, "OK") == 0) {
        *ok = true;
        return true;
    }
    if (strcmp(line, "ERROR") == 0 || strcmp(line, "NO CARRIER") == 0 ||
        strcmp(line, "BUSY") == 0) {
        *ok = false;
        return true;
    }
    if (strncmp(line, "+CME ERROR", 10) == 0 || strncmp(line, "+CMS ERROR", 10) == 0) {
        *ok = false;
        return true;
    }
    return false;
}

static int parse_int_after(const char *line, const char *prefix)
{
    const char *p = strstr(line, prefix);
    if (!p) {
        return -1;
    }
    p += strlen(prefix);
    while (*p == ' ' || *p == ':') {
        p++;
    }
    return atoi(p);
}

static int parse_reg_status(const char *line);
static bool apply_registration(int stat);
static void sim_recover_arm(void);

static void set_sim_state(bool ready)
{
    bool changed;
    modem_state_t st;
    info_lock();
    changed = !s_sim_state_checked || s_sim_ready != ready;
    s_sim_ready = ready;
    s_sim_state_checked = true;
    if (ready) {
        s_sim_lock[0] = '\0';
        s_sim_recoverable = true;
        s_sim_recover_stopped = false;
    }
    if (ready && strcasestr(s_last_error, "SIM")) {
        /* A transient "SIM failure" during boot must not linger once the card
         * is usable. */
        s_last_error[0] = '\0';
    }
    if (!ready) {
        /* The SMSC and own number belong to the current SIM/network; do not
         * keep showing values from a card that is no longer usable.  Signal
         * and operator are equally stale once the SIM is gone.  They are
         * re-read when the SIM becomes ready again. */
        s_smsc[0] = '\0';
        s_smsc_settled = false;
        s_own_number[0] = '\0';
        s_own_next_ms = 0;
        s_own_first_ms = 0;
        s_rssi = 99;
        s_ber = 99;
        s_reg = -1;
        s_operator[0] = '\0';
        s_radio[0] = '\0';
        s_band[0] = '\0';
    }
    st = s_state;
    info_unlock();

    if (changed) {
        ALOGI(TAG, "SIM %s", ready ? "ready" : "not ready");
    }
    if (ready) {
        /* Recovery is over: a later loss starts a fresh 24-hour window. */
        s_sim_recover_active = false;
        s_sim_recover_full_done = false;
        s_sim_recover_attempts = 0;
        s_sim_recover_since_ms = 0;
        s_sim_recover_next_ms = 0;
        s_sim_recover_last_full_ms = 0;
        if (changed && st != MODEM_BOOTING) {
            /* Pull signal/operator/SMSC as soon as the card recovers. */
            s_info_next_ms = util_now_ms();
        }
    } else if (changed && st != MODEM_BOOTING) {
        sim_recover_arm();
    }
}

static void sim_recover_arm(void)
{
    if (s_sim_recover_active) {
        return;
    }
    info_lock();
    bool recoverable = s_sim_recoverable;
    bool stopped = s_sim_recover_stopped;
    bool locked = s_sim_lock[0] != '\0';
    info_unlock();
    if (!recoverable || stopped || locked) {
        return;
    }
    s_sim_recover_active = true;
    s_sim_recover_full_done = false;
    s_sim_recover_attempts = 0;
    s_sim_recover_last_full_ms = 0;
    s_sim_recover_since_ms = util_now_ms();
    s_sim_recover_next_ms = s_sim_recover_since_ms + MODEM_SIM_RECOVER_FIRST_MS;
    ALOGI(TAG, "SIM recovery armed; first attempt in 60 s");
}

static void mark_sim_lock(const char *which, const char *error)
{
    bool changed;
    info_lock();
    changed = strcmp(s_sim_lock, which) != 0;
    util_strlcpy(s_sim_lock, which, sizeof(s_sim_lock));
    s_sim_recoverable = false;
    s_sim_recover_stopped = false;
    info_unlock();
    s_sim_recover_active = false;
    if (error && error[0]) {
        set_last_error(error);
    }
    if (changed) {
        ALOGW(TAG, "SIM locked (%s); automatic recovery disabled",
              strcmp(which, "puk") == 0 ? "PUK" : "PIN");
    }
}

static void handle_urc(const char *line)
{
    if (strncmp(line, "+CMTI:", 6) == 0) {
        int idx = parse_int_after(line, ",");
        if (idx >= 0 && s_sms_cb) {
            s_sms_cb(NULL, idx);
        }
        return;
    }
    if (strncmp(line, "+CMT:", 5) == 0) {
        s_expect_cmt = true;
        return;
    }
    if (strncmp(line, "+CSQ:", 5) == 0) {
        int rssi = 99, ber = 99;
        sscanf(line + 5, " %d,%d", &rssi, &ber);
        info_lock();
        s_rssi = rssi;
        s_ber = ber;
        info_unlock();
        return;
    }
    if (strncmp(line, "+CPIN:", 6) == 0) {
        const char *v = line + 6;
        while (*v == ' ') v++;
        set_sim_state(strncmp(v, "READY", 5) == 0);
        return;
    }
    if (strncmp(line, "+CREG:", 6) == 0 || strncmp(line, "+CGREG:", 7) == 0 ||
        strncmp(line, "+CEREG:", 7) == 0) {
        int stat = parse_reg_status(line);
        if (stat >= 0) {
            bool wake = false;
            /* A registration change can make the own number readable. */
            if (apply_registration(stat)) {
                info_lock();
                if ((s_reg == 1 || s_reg == 5) && s_own_number[0] == '\0') {
                    /* Registration just came up and the own number is still
                     * missing: retry AT+CNUM now instead of waiting for the
                     * slow retry slot. */
                    s_own_next_ms = 0;
                    wake = true;
                }
                info_unlock();
            }
            if (wake) {
                s_info_next_ms = util_now_ms();
            }
        }
        return;
    }
    if (strcmp(line, "SMS DONE") == 0 || strcmp(line, "RDY") == 0) {
        return;
    }
}

/* Pump UART until a final response code, the SMS prompt, or a timeout.
 * Handles unsolicited result codes along the way. */
static void pump(at_req_t *req, uint32_t timeout_ms)
{
    uint64_t start = util_now_ms();
    char line[640];
    size_t ll = 0;
    bool sms = req->kind == REQ_SMS;
    bool prompt_sent = false;

    req->result = ESP_ERR_TIMEOUT;

    while (util_now_ms() - start < timeout_ms) {
        uint8_t c;
        int n = uart_read_bytes(MODEM_UART_NUM, &c, 1, pdMS_TO_TICKS(100));
        if (n <= 0) {
            continue;
        }
        if (sms && !prompt_sent && c == '>') {
            prompt_sent = true;
            uart_write_bytes(MODEM_UART_NUM, req->pdu, strlen(req->pdu));
            const uint8_t ctrlz = 0x1A;
            uart_write_bytes(MODEM_UART_NUM, &ctrlz, 1);
            uart_wait_tx_done(MODEM_UART_NUM, pdMS_TO_TICKS(1000));
            continue;
        }
        if (c == '\r') {
            continue;
        }
        if (c != '\n') {
            if (ll + 1 < sizeof(line)) {
                line[ll++] = (char)c;
            }
            continue;
        }
        line[ll] = '\0';
        ll = 0;
        if (!line[0]) {
            continue;
        }

        if (s_expect_cmt) {
            s_expect_cmt = false;
            /* A PDU always starts with a hex digit.  If the line is not one,
             * the +CMT: body was already consumed elsewhere (e.g. during
             * wait_sms_done), so fall through and process it normally rather
             * than swallowing a real command response. */
            if (isxdigit((unsigned char)line[0])) {
                req_append(req, line);
                if (s_sms_cb) {
                    s_sms_cb(line, -1);
                }
                continue;
            }
        }

        req_append(req, line);
        handle_urc(line);

        bool ok = false;
        if (parse_final(line, &ok)) {
            req->result = ok ? ESP_OK : ESP_FAIL;
            return;
        }
        if (strncmp(line, "+CME ERROR", 10) == 0 || strncmp(line, "+CMS ERROR", 10) == 0) {
            set_last_error(line);
        }
    }
}

static at_req_t *req_new(req_kind_t kind, const char *cmd, uint32_t timeout_ms)
{
    at_req_t *r = calloc(1, sizeof(*r));
    if (!r) {
        return NULL;
    }
    r->kind = kind;
    r->timeout_ms = timeout_ms;
    r->refs = 1;
    if (cmd) {
        util_strlcpy(r->cmd, cmd, sizeof(r->cmd));
    }
    return r;
}

/* A request is shared by the caller and the modem task.  The reference count
 * makes sure the struct (and its completion semaphore) is only freed after
 * neither side is using it any more, including the timeout path where the
 * caller gives up but the modem task is still processing the command. */
static void req_ref(at_req_t *req)
{
    portENTER_CRITICAL(&s_ref_mux);
    req->refs++;
    portEXIT_CRITICAL(&s_ref_mux);
}

static void req_release(at_req_t *req)
{
    int left;
    portENTER_CRITICAL(&s_ref_mux);
    left = --req->refs;
    portEXIT_CRITICAL(&s_ref_mux);
    if (left == 0) {
        if (req->done) {
            vSemaphoreDelete(req->done);
        }
        free(req);
    }
}

/* Direct transaction, only called from the modem task itself. */
static esp_err_t at_direct(const char *cmd, char *resp, size_t resp_len, uint32_t timeout_ms)
{
    at_req_t *r = req_new(REQ_AT, cmd, timeout_ms);
    if (!r) {
        return ESP_ERR_NO_MEM;
    }
    uart_write_bytes(MODEM_UART_NUM, cmd, strlen(cmd));
    uart_write_bytes(MODEM_UART_NUM, "\r", 1);
    uart_wait_tx_done(MODEM_UART_NUM, pdMS_TO_TICKS(1000));
    pump(r, timeout_ms);
    esp_err_t e = r->result;
    if (resp && resp_len) {
        util_strlcpy(resp, r->resp, resp_len);
    }
    req_release(r);
    return e;
}

/* Read-only drain used when no command is in flight. */
static void drain_urcs(void)
{
    uint8_t buf[256];
    int n = uart_read_bytes(MODEM_UART_NUM, buf, sizeof(buf), 0);
    if (n <= 0) {
        return;
    }
    static char line[640];
    static size_t ll;
    for (int i = 0; i < n; i++) {
        char c = (char)buf[i];
        if (c == '\r') {
            continue;
        }
        if (c != '\n') {
            if (ll + 1 < sizeof(line)) {
                line[ll++] = c;
            }
            continue;
        }
        line[ll] = '\0';
        ll = 0;
        if (!line[0]) {
            continue;
        }
        if (s_expect_cmt) {
            s_expect_cmt = false;
            /* Only a hex line is the expected stored PDU.  Anything else is a
             * normal URC or response: process it instead of dropping it. */
            if (isxdigit((unsigned char)line[0])) {
                if (s_sms_cb) {
                    s_sms_cb(line, -1);
                }
                continue;
            }
        }
        handle_urc(line);
    }
}

/* ----------------------------- power / boot ------------------------------- */

static void power_cycle(void)
{
    gpio_config_t io = {
        .pin_bit_mask = (1ULL << MODEM_PWRKEY_GPIO) | (1ULL << MODEM_DTR_GPIO),
        .mode = GPIO_MODE_OUTPUT,
        .pull_up_en = GPIO_PULLUP_DISABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type = GPIO_INTR_DISABLE,
    };
    gpio_config(&io);

    gpio_set_level(MODEM_DTR_GPIO, 0);
    gpio_set_level(MODEM_PWRKEY_GPIO, 0);
    vTaskDelay(pdMS_TO_TICKS(200));
    gpio_set_level(MODEM_PWRKEY_GPIO, 1);
    vTaskDelay(pdMS_TO_TICKS(1500));
    gpio_set_level(MODEM_PWRKEY_GPIO, 0);
}

static void wait_sms_done(uint32_t timeout_ms)
{
    uint64_t start = util_now_ms();
    char line[640];
    size_t ll = 0;
    while (util_now_ms() - start < timeout_ms) {
        uint8_t c;
        int n = uart_read_bytes(MODEM_UART_NUM, &c, 1, pdMS_TO_TICKS(200));
        if (n <= 0) {
            continue;
        }
        if (c == '\r') {
            continue;
        }
        if (c != '\n') {
            if (ll + 1 < sizeof(line)) {
                line[ll++] = (char)c;
            }
            continue;
        }
        line[ll] = '\0';
        ll = 0;
        if (!line[0]) {
            continue;
        }
        if (s_expect_cmt) {
            s_expect_cmt = false;
            /* Deliver the stored PDU instead of dropping it, and never eat a
             * non-hex line (that would leave the flag set across the wait). */
            if (isxdigit((unsigned char)line[0])) {
                if (s_sms_cb) {
                    s_sms_cb(line, -1);
                }
                continue;
            }
        }
        /* SIMCom normally prefixes this with +QIND, so match the suffix. */
        if (strstr(line, "SMS DONE")) {
            ALOGI(TAG, "modem reported SMS DONE");
            break;
        }
        handle_urc(line);
    }
}

static void update_rssi_from(const char *resp)
{
    const char *p = strstr(resp, "+CSQ:");
    if (!p) {
        return;
    }
    int rssi = 99, ber = 99;
    sscanf(p + 5, " %d,%d", &rssi, &ber);
    info_lock();
    s_rssi = rssi;
    s_ber = ber;
    info_unlock();
}

static void update_operator_from(const char *resp)
{
    const char *q1 = strchr(resp, '"');
    const char *q2 = q1 ? strchr(q1 + 1, '"') : NULL;
    if (!q2) {
        return;
    }
    size_t n = (size_t)(q2 - q1 - 1);
    if (n >= sizeof(s_operator)) {
        n = sizeof(s_operator) - 1;
    }
    info_lock();
    memcpy(s_operator, q1 + 1, n);
    s_operator[n] = '\0';
    info_unlock();
}

/* Parse the registration status out of +CREG/+CGREG/+CEREG.  The query form
 * is "<n>,<stat>[,...]"; the unsolicited form may be just "<stat>". */
static int parse_reg_status(const char *line)
{
    const char *p = strchr(line, ':');
    if (!p) {
        return -1;
    }
    p++;
    while (*p == ' ') {
        p++;
    }
    const char *comma = strchr(p, ',');
    if (comma) {
        p = comma + 1;
        while (*p == ' ') {
            p++;
        }
    }
    return atoi(p);
}

/* Store a new registration status and log home/roaming transitions.  Returns
 * true when the registered/unregistered state changed, so a mere 1<->5 move
 * does not count as an event. */
static bool apply_registration(int stat)
{
    info_lock();
    int prev = s_reg;
    s_reg = stat;
    info_unlock();

    bool was_registered = prev == 1 || prev == 5;
    bool now_registered = stat == 1 || stat == 5;
    if (was_registered != now_registered) {
        ALOGI(TAG, "registration %s (stat %d)", now_registered ? "up" : "down", stat);
    }
    return was_registered != now_registered;
}

static void update_registration_from(const char *resp)
{
    const char *p = strstr(resp, "+CREG:");
    if (!p) {
        return;
    }
    int stat = parse_reg_status(p);
    if (stat < 0) {
        return;
    }
    apply_registration(stat);
}

/* ---------------------------- radio information --------------------------- */

static const char *radio_from_act(int act)
{
    switch (act) {
    case 0:
    case 1:
    case 3:
        return "2g";
    case 2:
    case 4:
    case 5:
    case 6:
    case 8:
        return "3g";
    case 7:
        return "lte";
    default:
        return NULL;
    }
}

static void set_radio_state(const char *radio, const char *band)
{
    info_lock();
    util_strlcpy(s_radio, radio ? radio : "", sizeof(s_radio));
    util_strlcpy(s_band, band ? band : "", sizeof(s_band));
    info_unlock();
}

/* +COPS? is the fallback when the firmware has no AT+CPSI support.  It only
 * provides the access technology, so leave any band from CPSI untouched. */
static void update_act_from_cops(const char *resp)
{
    const char *p = strstr(resp, "+COPS:");
    if (!p) {
        return;
    }
    const char *q1 = strchr(p, '"');
    const char *q2 = q1 ? strchr(q1 + 1, '"') : NULL;
    const char *comma = q2 ? strchr(q2 + 1, ',') : NULL;
    if (!comma) {
        return;
    }
    const char *rat = radio_from_act(atoi(comma + 1));
    if (!rat) {
        return;
    }
    info_lock();
    util_strlcpy(s_radio, rat, sizeof(s_radio));
    info_unlock();
}

/* Read one comma-separated +CPSI field.  Whitespace and the line break after
 * the command prefix are skipped. */
static void cpsi_field(const char **cursor, char *out, size_t out_len)
{
    const char *p = *cursor;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
        p++;
    }
    size_t n = 0;
    while (*p && *p != ',' && *p != '\r' && *p != '\n') {
        if (n + 1 < out_len) {
            out[n++] = *p;
        }
        p++;
    }
    out[n] = '\0';
    while (n > 0 && (out[n - 1] == ' ' || out[n - 1] == '\t')) {
        out[--n] = '\0';
    }
    if (*p == ',') {
        p++;
    }
    *cursor = p;
}

static void cpsi_skip(const char **cursor, int fields)
{
    char tmp[64];
    while (fields-- > 0) {
        cpsi_field(cursor, tmp, sizeof(tmp));
    }
}

static void gsm_band_from_arfcn(int arfcn, char *out, size_t out_len)
{
    if (!out || out_len == 0) {
        return;
    }
    out[0] = '\0';
    if (arfcn < 0) {
        return;
    }
    if (arfcn <= 124 || (arfcn >= 975 && arfcn <= 1023)) {
        util_strlcpy(out, "GSM 900", out_len);
        return;
    }
    if (arfcn >= 128 && arfcn <= 251) {
        util_strlcpy(out, "GSM 850", out_len);
        return;
    }
    if (arfcn >= 512 && arfcn <= 885) {
        info_lock();
        uint64_t gsm_bands = s_gsm_bands;
        info_unlock();
        bool dcs = (gsm_bands & (1ULL << 7)) != 0;
        bool pcs = (gsm_bands & (1ULL << 21)) != 0;
        if (dcs && pcs) {
            util_strlcpy(out, "GSM 1800/1900", out_len);
            return;
        }
        if (dcs) {
            util_strlcpy(out, "GSM 1800", out_len);
            return;
        }
        if (pcs) {
            util_strlcpy(out, "GSM 1900", out_len);
            return;
        }
    }
    if (arfcn >= 259 && arfcn <= 293) {
        util_strlcpy(out, "GSM 450", out_len);
        return;
    }
    if (arfcn >= 306 && arfcn <= 340) {
        util_strlcpy(out, "GSM 480", out_len);
        return;
    }
    if (arfcn >= 438 && arfcn <= 511) {
        util_strlcpy(out, "GSM 750", out_len);
        return;
    }
    snprintf(out, out_len, "ARFCN %d", arfcn);
}

static void update_radio_from_cpsi(const char *resp)
{
    const char *p = strstr(resp, "+CPSI:");
    if (!p) {
        return;
    }
    p += 6;

    char mode[16];
    cpsi_field(&p, mode, sizeof(mode));
    if (!mode[0]) {
        return;
    }
    if (strcasecmp(mode, "NO SERVICE") == 0) {
        set_radio_state("none", "");
        return;
    }

    if (strcasecmp(mode, "LTE") == 0) {
        char band_field[32];
        char band[24] = "";
        /* mode, op, mcc-mnc, tac, scellid, pcellid, band */
        cpsi_skip(&p, 5);
        cpsi_field(&p, band_field, sizeof(band_field));
        const char *b = strcasestr(band_field, "BAND");
        if (b) {
            int n = atoi(b + 4);
            if (n > 0) {
                snprintf(band, sizeof(band), "B%d", n);
            }
        }
        set_radio_state("lte", band);
        return;
    }

    if (strcasecmp(mode, "WCDMA") == 0) {
        char band_field[32];
        char band[24] = "";
        /* mode, op, mcc-mnc, lac, cell id, band */
        cpsi_skip(&p, 4);
        cpsi_field(&p, band_field, sizeof(band_field));
        if (band_field[0]) {
            size_t j = 0;
            for (const char *q = band_field; *q && j + 1 < sizeof(band); q++) {
                band[j++] = (*q == '_') ? ' ' : *q;
            }
            band[j] = '\0';
            if (strncasecmp(band, "WCDMA ", 6) == 0) {
                memmove(band, band + 6, strlen(band + 6) + 1);
            }
        }
        set_radio_state("3g", band);
        return;
    }

    if (strcasecmp(mode, "GSM") == 0) {
        char arfcn_field[24];
        char band[24];
        /* mode, op, mcc-mnc, lac, cell id, arfcn */
        cpsi_skip(&p, 4);
        cpsi_field(&p, arfcn_field, sizeof(arfcn_field));
        gsm_band_from_arfcn(atoi(arfcn_field), band, sizeof(band));
        set_radio_state("2g", band);
    }
}

static bool query_radio_info(uint32_t timeout_ms)
{
    char resp[512];
    if (at_direct("AT+CPSI?", resp, sizeof(resp), timeout_ms) == ESP_OK) {
        update_radio_from_cpsi(resp);
        return true;
    }
    if (!s_cpsi_warned) {
        s_cpsi_warned = true;
        ALOGW(TAG, "AT+CPSI? unavailable; serving band will not be shown");
    }
    return false;
}

static int parse_cnmp_mode(const char *resp)
{
    const char *p = strstr(resp, "+CNMP:");
    if (!p) {
        return 0;
    }
    p += 6;
    while (*p == ' ' || *p == ':') {
        p++;
    }
    return atoi(p);
}

static bool parse_cnmp_caps(const char *resp, bool *supports_2g, bool *supports_lte)
{
    const char *p = strstr(resp, "+CNMP:");
    if (!p) {
        return false;
    }
    bool found = false;
    while (*p) {
        while (*p && !isdigit((unsigned char)*p)) {
            p++;
        }
        if (!*p) {
            break;
        }
        int mode = atoi(p);
        if (mode == MODEM_NETMODE_GSM) {
            *supports_2g = true;
        } else if (mode == MODEM_NETMODE_LTE) {
            *supports_lte = true;
        }
        found = true;
        while (isdigit((unsigned char)*p)) {
            p++;
        }
    }
    return found;
}

static uint64_t parse_cnbp_gsm(const char *resp)
{
    const char *p = strstr(resp, "+CNBP:");
    if (!p) {
        return 0;
    }
    p += 6;
    while (*p == ' ' || *p == ':') {
        p++;
    }
    return strtoull(p, NULL, 16);
}

static void query_network_caps(void)
{
    char resp[512];
    bool supports_2g = false;
    bool supports_lte = false;
    bool checked = false;

    if (at_direct("AT+CNMP=?", resp, sizeof(resp), 3000) == ESP_OK) {
        checked = parse_cnmp_caps(resp, &supports_2g, &supports_lte);
    }
    if (at_direct("AT+CNMP?", resp, sizeof(resp), 2000) == ESP_OK) {
        int mode = parse_cnmp_mode(resp);
        if (mode) {
            info_lock();
            s_net_mode = mode;
            s_net_mode_checked = true;
            info_unlock();
        }
    }
    if (at_direct("AT+CNBP?", resp, sizeof(resp), 5000) == ESP_OK) {
        uint64_t bands = parse_cnbp_gsm(resp);
        info_lock();
        s_gsm_bands = bands;
        info_unlock();
    }

    info_lock();
    s_supports_2g = supports_2g;
    s_supports_lte = supports_lte;
    s_net_caps_checked = checked;
    info_unlock();

    if (checked) {
        ALOGI(TAG, "network modes: 2g=%d lte=%d", supports_2g ? 1 : 0, supports_lte ? 1 : 0);
    } else {
        ALOGW(TAG, "AT+CNMP=? unavailable; network mode support unknown");
    }
}

static const char *net_mode_label(int mode)
{
    switch (mode) {
    case MODEM_NETMODE_AUTO:
        return "Automatic";
    case MODEM_NETMODE_GSM:
        return "2G only";
    case MODEM_NETMODE_LTE:
        return "LTE only";
    default:
        return "unknown";
    }
}

bool modem_network_mode_supported(int mode)
{
    bool checked;
    bool supports_2g;
    bool supports_lte;
    info_lock();
    checked = s_net_caps_checked;
    supports_2g = s_supports_2g;
    supports_lte = s_supports_lte;
    info_unlock();

    if (mode == MODEM_NETMODE_AUTO) {
        return true;
    }
    if (mode == MODEM_NETMODE_GSM) {
        return !checked || supports_2g;
    }
    if (mode == MODEM_NETMODE_LTE) {
        return !checked || supports_lte;
    }
    return false;
}

static void apply_network_mode_direct(void)
{
    int desired;
    store_lock();
    desired = store_config()->modem.network_mode;
    store_unlock();

    if (desired != MODEM_NETMODE_AUTO && desired != MODEM_NETMODE_GSM &&
        desired != MODEM_NETMODE_LTE) {
        desired = MODEM_NETMODE_AUTO;
    }
    if (!modem_network_mode_supported(desired)) {
        info_lock();
        int current = s_net_mode;
        info_unlock();
        ALOGW(TAG, "network mode %s is not supported; staying at %s",
              net_mode_label(desired), net_mode_label(current));
        return;
    }

    bool checked;
    int current;
    info_lock();
    checked = s_net_mode_checked;
    current = s_net_mode;
    info_unlock();
    if (checked && current == desired) {
        return;
    }

    char cmd[24];
    char resp[256];
    snprintf(cmd, sizeof(cmd), "AT+CNMP=%d", desired);
    if (at_direct(cmd, resp, sizeof(resp), 10000) == ESP_OK) {
        info_lock();
        s_net_mode = desired;
        s_net_mode_checked = true;
        /* The old band belongs to the previous mode; re-read it after the
         * modem has had time to re-register. */
        s_radio[0] = '\0';
        s_band[0] = '\0';
        info_unlock();
        s_info_next_ms = util_now_ms() + 10000;
        ALOGI(TAG, "network mode set to %s", net_mode_label(desired));
    } else {
        ALOGW(TAG, "network mode %s rejected by the modem", net_mode_label(desired));
    }
}

static void query_smsc_auto(uint32_t timeout_ms)
{
    char resp[1024];
    if (at_direct("AT+CSCA?", resp, sizeof(resp), timeout_ms) != ESP_OK) {
        return;
    }
    const char *q1 = strchr(resp, '"');
    const char *q2 = q1 ? strchr(q1 + 1, '"') : NULL;
    if (!q2) {
        return;
    }
    size_t n = (size_t)(q2 - q1 - 1);
    if (n >= sizeof(s_smsc)) {
        n = sizeof(s_smsc) - 1;
    }
    info_lock();
    memcpy(s_smsc, q1 + 1, n);
    s_smsc[n] = '\0';
    info_unlock();
}

/* Read the SIM's own SMSC (EF_SMSC, file 0x6F42) so "auto" means the value on
 * the card rather than whatever AT+CSCA was last set to.  The record is
 * <length><TOA><BCD digits>. */
static bool query_smsc_from_sim(char *out, size_t out_len, uint32_t timeout_ms)
{
    if (!out || out_len == 0) {
        return false;
    }
    out[0] = '\0';
    char resp[256];
    /* 0x6F42 = 28482; request the full 12-byte EF_SMSC record. */
    if (at_direct("AT+CRSM=176,28482,0,0,12", resp, sizeof(resp), timeout_ms) != ESP_OK) {
        return false;
    }
    const char *q1 = strchr(resp, '"');
    const char *q2 = q1 ? strchr(q1 + 1, '"') : NULL;
    if (!q1 || !q2 || q2 - q1 < 5) {
        return false;
    }

    uint8_t rec[32];
    int nb = 0;
    for (const char *h = q1 + 1; h + 1 < q2 && nb < (int)sizeof(rec); h += 2) {
        int hi = -1, lo = -1;
        char c = h[0];
        if (c >= '0' && c <= '9') hi = c - '0';
        else if (c >= 'A' && c <= 'F') hi = c - 'A' + 10;
        else if (c >= 'a' && c <= 'f') hi = c - 'a' + 10;
        c = h[1];
        if (c >= '0' && c <= '9') lo = c - '0';
        else if (c >= 'A' && c <= 'F') lo = c - 'A' + 10;
        else if (c >= 'a' && c <= 'f') lo = c - 'a' + 10;
        if (hi < 0 || lo < 0) {
            break;
        }
        rec[nb++] = (uint8_t)((hi << 4) | lo);
    }
    if (nb < 3) {
        return false;
    }

    int len = rec[0]; /* TOA + BCD octets */
    if (len < 1 || len > nb - 1) {
        len = nb - 1;
    }
    int toa = rec[1];
    char digits[24];
    int dn = 0;
    for (int i = 0; i < len - 1 && dn < 20; i++) {
        uint8_t b = rec[2 + i];
        int lo = b & 0x0F;
        int hi = (b >> 4) & 0x0F;
        if (lo <= 9) {
            digits[dn++] = (char)('0' + lo);
        }
        if (hi <= 9 && dn < 20) {
            digits[dn++] = (char)('0' + hi);
        }
    }
    if (dn < 3) {
        return false;
    }
    digits[dn] = '\0';

    char raw[32];
    bool intl = (toa & 0x70) == 0x10;
    snprintf(raw, sizeof(raw), "%s%s", intl ? "+" : "", digits);
    if (!util_normalize_phone(raw, out, out_len)) {
        if (!util_normalize_phone(digits, out, out_len)) {
            out[0] = '\0';
            return false;
        }
    }
    return true;
}

static void apply_smsc_setting(uint32_t timeout_ms)
{
    modem_config_t mc;
    store_lock();
    mc = store_config()->modem;
    store_unlock();

    if (mc.smsc_auto || !mc.smsc[0]) {
        /* Auto: pull the SIM's own SMSC and restore it on the modem so an
         * override left by older firmware cannot linger.  Outgoing PDUs then
         * carry this value explicitly. */
        char sim[40];
        if (query_smsc_from_sim(sim, sizeof(sim), timeout_ms)) {
            bool changed;
            info_lock();
            changed = strcmp(s_smsc, sim) != 0;
            info_unlock();
            if (changed) {
                if (mc.smsc[0] && strcmp(sim, mc.smsc) == 0) {
                    ALOGW(TAG, "auto SMSC matches the last manual value; the "
                               "SIM record may have been overwritten by older "
                               "firmware");
                }
                char cmd[512];
                char resp[256];
                snprintf(cmd, sizeof(cmd), "AT+CSCA=\"%s\"", sim);
                at_direct(cmd, resp, sizeof(resp), timeout_ms);
                ALOGI(TAG, "SMSC auto: %s", sim);
            }
            info_lock();
            util_strlcpy(s_smsc, sim, sizeof(s_smsc));
            s_smsc_settled = true;
            info_unlock();
        } else {
            query_smsc_auto(timeout_ms);
            info_lock();
            s_smsc_settled = false;
            info_unlock();
        }
        return;
    }

    /* Manual: leave the modem and SIM untouched; the configured value is
     * encoded into every outgoing PDU. */
    info_lock();
    util_strlcpy(s_smsc, mc.smsc, sizeof(s_smsc));
    s_smsc_settled = true;
    info_unlock();
}

/* Effective SMSC for an outgoing message: the configured value in manual
 * mode, otherwise the SIM's auto value.  Empty means "modem default". */
void modem_smsc_effective(char *out, size_t out_len)
{
    if (!out || out_len == 0) {
        return;
    }
    out[0] = '\0';
    modem_config_t mc;
    store_lock();
    mc = store_config()->modem;
    store_unlock();
    if (!mc.smsc_auto && mc.smsc[0]) {
        util_strlcpy(out, mc.smsc, out_len);
        return;
    }
    info_lock();
    util_strlcpy(out, s_smsc, out_len);
    info_unlock();
}

/* AT+CNUM reports "<alpha>","<number>",<type>.  The number is optional and
 * some SIMs never provision it, so retry while it is empty instead of
 * querying on every SMS or status request. */
static void refresh_own_number(uint32_t timeout_ms)
{
    info_lock();
    bool have = s_own_number[0] != '\0';
    bool sim_ready = s_sim_ready;
    uint64_t next = s_own_next_ms;
    info_unlock();
    /* AT+CNUM can be rejected before the network is registered and some
     * SIMs never provision EF_MSISDN.  Retry every minute until the first
     * 5-minute mark, then every 5 minutes; the +CREG handler also clears
     * the gate when registration comes up, so a boot-time miss does not
     * hide the number for long. */
    if (have || !sim_ready) {
        return;
    }
    uint64_t now = util_now_ms();
    if (next != 0 && now < next) {
        return;
    }

    char resp[512] = "";
    bool stored = false;
    esp_err_t e = at_direct("AT+CNUM", resp, sizeof(resp), timeout_ms);
    if (e == ESP_OK) {
        const char *p = strchr(resp, '"');
        if (p) {
            p = strchr(p + 1, '"'); /* end of the alpha field */
        }
        const char *q1 = p ? strchr(p + 1, '"') : NULL;
        const char *q2 = q1 ? strchr(q1 + 1, '"') : NULL;
        if (q1 && q2) {
            size_t n = (size_t)(q2 - q1 - 1);
            if (n > 0 && n < sizeof(s_own_number)) {
                info_lock();
                memcpy(s_own_number, q1 + 1, n);
                s_own_number[n] = '\0';
                s_own_next_ms = 0;
                s_own_first_ms = 0;
                info_unlock();
                ALOGI(TAG, "own number loaded");
                stored = true;
            }
        }
    }
    if (!stored) {
        uint64_t now = util_now_ms();
        uint64_t slow_at;
        bool fast;
        info_lock();
        if (s_own_first_ms == 0) {
            s_own_first_ms = now;
        }
        slow_at = s_own_first_ms + MODEM_OWN_RETRY_MS;
        uint64_t fast_at = now + MODEM_OWN_RETRY_FAST_MS;
        if (slow_at <= now) {
            s_own_next_ms = now + MODEM_OWN_RETRY_MS;
            fast = false;
        } else if (fast_at < slow_at) {
            s_own_next_ms = fast_at;
            fast = true;
        } else {
            /* Do not let the fast retries skip the 5-minute attempt: if the
             * SIM only makes the number readable late, this preserves the
             * old worst-case latency. */
            s_own_next_ms = slow_at;
            fast = true;
        }
        info_unlock();
        if (fast) {
            /* Some SIMs never provision EF_MSISDN; only log the fast window,
             * after that the slow retry is expected background noise. */
            ALOGI(TAG, "own number not available (CNUM %s); retrying",
                  e == ESP_OK ? "returned nothing" : "failed");
        }
    }
}

static void refresh_info(void)
{
    char resp[512];

    if (at_direct("AT+CSQ", resp, sizeof(resp), 5000) == ESP_OK) {
        update_rssi_from(resp);
    }
    if (at_direct("AT+COPS?", resp, sizeof(resp), 10000) == ESP_OK) {
        /* +COPS? reports "<mode>,<format>,\"<name>\",<act>"; it carries no
         * registration status, so only the operator name is taken here. */
        update_operator_from(resp);
        if (!query_radio_info(5000)) {
            update_act_from_cops(resp);
        }
    } else {
        query_radio_info(5000);
    }
    if (at_direct("AT+CREG?", resp, sizeof(resp), 5000) == ESP_OK) {
        update_registration_from(resp);
    }
    if (at_direct("AT+CGSN", resp, sizeof(resp), 5000) == ESP_OK) {
        for (size_t i = 0; resp[i]; i++) {
            if (resp[i] >= '0' && resp[i] <= '9') {
                char imei[24];
                size_t j = 0;
                while (resp[i] >= '0' && resp[i] <= '9' && j + 1 < sizeof(imei)) {
                    imei[j++] = resp[i++];
                }
                imei[j] = '\0';
                info_lock();
                util_strlcpy(s_imei, imei, sizeof(s_imei));
                info_unlock();
                break;
            }
        }
    }
    if (at_direct("AT+CGMM", resp, sizeof(resp), 5000) == ESP_OK) {
        char *nl = strchr(resp, '\n');
        if (nl) *nl = '\0';
        info_lock();
        util_strlcpy(s_model, resp, sizeof(s_model));
        info_unlock();
    }
    refresh_own_number(5000);
}

/* Signal/operator/SMSC can change at runtime (network re-registration, SIM
 * insertion).  Called from the idle path so a missing or slow answer only
 * delays the queue by a few seconds. */
static void refresh_live_info(void)
{
    char resp[512];
    char cops[160] = "";

    if (at_direct("AT+CSQ", resp, sizeof(resp), MODEM_INFO_TIMEOUT_MS) == ESP_OK) {
        update_rssi_from(resp);
    }
    if (at_direct("AT+COPS?", cops, sizeof(cops), MODEM_INFO_TIMEOUT_MS) == ESP_OK) {
        update_operator_from(cops);
    }
    if (at_direct("AT+CREG?", resp, sizeof(resp), MODEM_INFO_TIMEOUT_MS) == ESP_OK) {
        update_registration_from(resp);
    }
    if (!query_radio_info(MODEM_INFO_TIMEOUT_MS) && cops[0]) {
        update_act_from_cops(cops);
    }

    modem_config_t mc;
    store_lock();
    mc = store_config()->modem;
    store_unlock();
    bool auto_mode = mc.smsc_auto || !mc.smsc[0];

    bool need_smsc;
    info_lock();
    need_smsc = s_smsc[0] == '\0' || (auto_mode && !s_smsc_settled);
    info_unlock();
    if (need_smsc) {
        /* Re-apply a configured SMSC, or read the SIM's default again. */
        apply_smsc_setting(MODEM_INFO_TIMEOUT_MS);
    }
    refresh_own_number(MODEM_INFO_TIMEOUT_MS);
}

/* Re-read the SIM state so insertion/removal shows up without a reboot.
 * Returns true when the card is ready. */
static bool refresh_sim_state(uint32_t timeout_ms)
{
    char resp[512] = "";
    esp_err_t e = at_direct("AT+CPIN?", resp, sizeof(resp), timeout_ms);

    bool pin_locked = strcasestr(resp, "sim pin") != NULL ||
                      strstr(resp, "CME ERROR: 11") != NULL;
    bool puk_locked = strcasestr(resp, "sim puk") != NULL ||
                      strstr(resp, "CME ERROR: 12") != NULL;
    if (pin_locked || puk_locked) {
        mark_sim_lock(puk_locked ? "puk" : "pin",
                      puk_locked ? "SIM PUK required" : "SIM PIN required");
        set_sim_state(false);
        return false;
    }

    if (e == ESP_OK) {
        info_lock();
        bool ready = s_sim_ready;
        info_unlock();
        return ready;
    }

    if (strcasestr(resp, "sim not inserted") || strstr(resp, "CME ERROR: 10") ||
        strcasestr(resp, "sim failure") || strstr(resp, "CME ERROR: 13") ||
        strcasestr(resp, "sim wrong") || strstr(resp, "CME ERROR: 15")) {
        /* At runtime these are definitive: the card is unusable.  "SIM busy"
         * (14) and a pure timeout stay transient instead. */
        info_lock();
        s_sim_recoverable = true;
        info_unlock();
        set_sim_state(false);
        sim_recover_arm();
        return false;
    }

    /* Transient failure: keep the last known state and try again later. */
    info_lock();
    bool ready = s_sim_ready;
    bool recoverable = s_sim_recoverable;
    bool locked = s_sim_lock[0] != '\0';
    info_unlock();
    if (!ready && recoverable && !locked) {
        sim_recover_arm();
    }
    return ready;
}

static void sim_poll(void)
{
    uint64_t now = util_now_ms();
    if (now < s_sim_next_ms) {
        return;
    }
    s_sim_next_ms = now + MODEM_SIM_POLL_MS;

    modem_state_t st = modem_state();
    if (st != MODEM_READY && st != MODEM_NO_SMS) {
        return;
    }
    refresh_sim_state(MODEM_INFO_TIMEOUT_MS);
}

static void info_refresh_poll(void)
{
    uint64_t now = util_now_ms();
    if (now < s_info_next_ms) {
        return;
    }
    s_info_next_ms = now + MODEM_INFO_INTERVAL_MS;

    modem_state_t st = modem_state();
    if (st != MODEM_READY && st != MODEM_NO_SMS) {
        return;
    }
    if (!modem_sim_ready()) {
        return;
    }
    refresh_live_info();
    /* set_sim_state() may have asked for an immediate refresh; it has just
     * happened, so schedule the next one normally. */
    s_info_next_ms = util_now_ms() + MODEM_INFO_INTERVAL_MS;
}

static void apply_config_direct(void)
{
    /* No PDP context is configured: SMS uses the network's signalling path,
     * so this gateway never activates a data connection.  Only the SMSC and
     * the preferred radio mode need to be applied (or read back) here. */
    apply_network_mode_direct();
    apply_smsc_setting(10000);
}

static void apply_pin_direct(void)
{
    char resp[512] = "";
    esp_err_t e = at_direct("AT+CPIN?", resp, sizeof(resp), 10000);

    bool puk = strcasestr(resp, "sim puk") != NULL ||
               strstr(resp, "CME ERROR: 12") != NULL;
    bool pin = strcasestr(resp, "sim pin") != NULL ||
               strstr(resp, "CME ERROR: 11") != NULL;
    if (puk) {
        mark_sim_lock("puk", "SIM PUK required");
        return;
    }
    if (!pin) {
        return;
    }
    if (e == ESP_OK && strcasestr(resp, "ready")) {
        return;
    }

    char pinbuf[20];
    info_lock();
    bool have_runtime = s_have_runtime_pin;
    util_strlcpy(pinbuf, s_runtime_pin, sizeof(pinbuf));
    info_unlock();
    if (!have_runtime) {
        store_lock();
        util_strlcpy(pinbuf, store_config()->modem.pin, sizeof(pinbuf));
        store_unlock();
    }
    if (pinbuf[0]) {
        char cmd[40];
        snprintf(cmd, sizeof(cmd), "AT+CPIN=\"%s\"", pinbuf);
        if (at_direct(cmd, resp, sizeof(resp), 20000) == ESP_OK) {
            ALOGI(TAG, "SIM PIN accepted");
        } else {
            mark_sim_lock("pin", "SIM PIN rejected");
        }
    } else {
        mark_sim_lock("pin", "SIM is PIN locked and no PIN is configured");
    }
}

static bool modem_answers(uint32_t timeout_ms)
{
    return at_direct("AT", NULL, 0, timeout_ms) == ESP_OK;
}

static void log_error_line(const char *what, const char *resp)
{
    char line[96];
    size_t j = 0;
    for (const char *p = resp; *p && *p != '\r' && *p != '\n' && j + 1 < sizeof(line); p++) {
        line[j++] = *p;
    }
    line[j] = '\0';
    ALOGW(TAG, "%s: %s", what, line[0] ? line : "unknown");
}

/* The SIM state is reported asynchronously.  Poll briefly so a SIM that is
 * still initialising does not look like a missing one, but stop as soon as
 * the answer is conclusive.
 *
 * "SIM not inserted" is final.  "SIM failure", "SIM busy" and "NOT READY"
 * are commonly transient during card initialisation, so those keep polling
 * until the deadline instead of giving up on the first attempt. */
static bool wait_sim_ready(uint32_t timeout_ms)
{
    uint64_t start = util_now_ms();
    char resp[512] = "";
    for (;;) {
        resp[0] = '\0';
        esp_err_t e = at_direct("AT+CPIN?", resp, sizeof(resp), 5000);
        if (e == ESP_OK) {
            info_lock();
            bool ready = s_sim_ready;
            info_unlock();
            if (ready) {
                set_sim_state(true);
                return true;
            }
            /* NOT READY / SIM busy: keep polling. */
        } else if (strcasestr(resp, "sim not inserted") ||
                   strstr(resp, "CME ERROR: 10")) {
            log_error_line("SIM not usable", resp);
            set_sim_state(false);
            return false;
        }
        if (util_now_ms() - start >= timeout_ms) {
            char what[64];
            snprintf(what, sizeof(what), "SIM not ready after %u ms",
                     (unsigned)(util_now_ms() - start));
            log_error_line(what, resp);
            set_sim_state(false);
            return false;
        }
        vTaskDelay(pdMS_TO_TICKS(1000));
    }
}

static bool is_cold_reset(void)
{
    esp_reset_reason_t rr = esp_reset_reason();
    return rr == ESP_RST_POWERON || rr == ESP_RST_BROWNOUT;
}

static bool boot_modem(bool cold_patience)
{
    set_state(MODEM_BOOTING);
    set_last_error("");
    uint64_t boot_start = util_now_ms();

    char resp[1024];
    uint32_t listen_ms = cold_patience ? MODEM_BOOT_LISTEN_MS : MODEM_BOOT_LISTEN_WARM_MS;
    uint32_t quiet_ms = cold_patience ? MODEM_BOOT_QUIET_MS : MODEM_BOOT_QUIET_WARM_MS;

    /* A PWRKEY pulse issued before the shield's supply has settled is simply
     * ignored, so a cold boot waits before touching PWRKEY.  On this hardware
     * the module never starts by itself: cold boots show zero UART activity
     * until the pulse, and one pulse then brings it up in about 7 s.  A warm
     * reset only has to distinguish "already running" from "left off" and can
     * pulse early.
     *
     * Measured: a 6.3 s pulse was ignored, 18 s always worked; 12 s keeps a
     * margin.  If a cold boot ever prints "cold listen: no activity" and then
     * fails attempt 1, raise MODEM_BOOT_QUIET_MS. */
    bool alive = false;
    bool activity = false;
    uint64_t listen_start = util_now_ms();
    while (util_now_ms() - listen_start < listen_ms) {
        resp[0] = '\0';
        esp_err_t e = at_direct("AT", resp, sizeof(resp), MODEM_BOOT_LISTEN_PROBE_MS);
        if (e == ESP_OK) {
            alive = true;
            ALOGI(TAG, "modem answered after %u ms; no power cycle",
                  (unsigned)(util_now_ms() - boot_start));
            break;
        }
        if (resp[0]) {
            if (!activity) {
                ALOGI(TAG, "modem first activity after %u ms",
                      (unsigned)(util_now_ms() - boot_start));
            }
            activity = true;
        }
        if (!activity && util_now_ms() - listen_start >= quiet_ms) {
            ALOGI(TAG, "%s listen: no activity after %u ms; power-cycling",
                  cold_patience ? "cold" : "warm",
                  (unsigned)(util_now_ms() - boot_start));
            break;
        }
    }

    if (!alive) {
        if (activity) {
            /* It is talking but not accepting commands yet; the pulse may
             * interrupt a start, but the probe loop below catches it when it
             * comes back. */
            ALOGI(TAG, "modem active but not answering after %u ms; power-cycling",
                  (unsigned)(util_now_ms() - boot_start));
        }
        power_cycle();
        vTaskDelay(pdMS_TO_TICKS(3000));
        for (unsigned i = 0; i < MODEM_BOOT_PROBES_RETRY; i++) {
            if (modem_answers(MODEM_BOOT_PROBE_TIMEOUT_MS)) {
                alive = true;
                break;
            }
            vTaskDelay(pdMS_TO_TICKS(MODEM_BOOT_PROBE_GAP_MS));
        }
    }
    if (!alive) {
        set_state(MODEM_ERROR);
        set_last_error("modem does not answer AT");
        ALOGE(TAG, "modem boot failed after %u ms",
              (unsigned)(util_now_ms() - boot_start));
        return false;
    }

    uint64_t phase = util_now_ms();
    at_direct("ATE0", NULL, 0, 3000);
    wait_sms_done(1000);

    at_direct("AT+CMEE=2", resp, sizeof(resp), 5000);
    apply_pin_direct();
    at_direct("AT+CPMS=\"SM\",\"SM\",\"SM\"", resp, sizeof(resp), 10000);

    bool sms_ok = at_direct("AT+CMGF=0", resp, sizeof(resp), 10000) == ESP_OK;
    info_lock();
    s_sms_supported = sms_ok;
    s_sms_support_checked = true;
    info_unlock();

    if (sms_ok) {
        at_direct("AT+CNMI=2,1,0,0,0", resp, sizeof(resp), 10000);
    } else {
        set_last_error("modem firmware does not support SMS (AT+CMGF=0 failed)");
    }

    uint64_t setup_done = util_now_ms();

    /* The SIM needs time to initialise after the module answers.  Wait for it
     * before querying the SMSC, signal and operator: those commands return
     * nothing useful while the card is still coming up. */
    info_lock();
    bool sim = s_sim_ready;
    info_unlock();
    if (!sim) {
        sim = wait_sim_ready(MODEM_SIM_WAIT_MS);
    } else {
        set_sim_state(true);
    }
    info_lock();
    /* AT+CPIN? either returned a status or the wait timed out; either way the
     * result is now known rather than merely "not probed yet". */
    s_sim_state_checked = true;
    info_unlock();
    uint64_t sim_done = util_now_ms();

    query_network_caps();
    apply_config_direct();
    uint64_t cfg_done = util_now_ms();
    refresh_info();
    uint64_t info_done = util_now_ms();
    /* A refresh shortly after boot catches a SIM that finished initialising
     * while the queries above were running. */
    s_info_next_ms = info_done + 5000;
    s_sim_next_ms = info_done + MODEM_SIM_POLL_MS;
    ALOGI(TAG, "modem init: setup=%u ms sim=%u ms cfg=%u ms info=%u ms",
          (unsigned)(setup_done - phase), (unsigned)(sim_done - setup_done),
          (unsigned)(cfg_done - sim_done), (unsigned)(info_done - cfg_done));

    /* The card may have finished initialising while the config/info queries
     * were running, so report the live value rather than the wait result. */
    info_lock();
    sim = s_sim_ready;
    info_unlock();

    set_state(sms_ok ? MODEM_READY : MODEM_NO_SMS);
    ALOGI(TAG, "modem ready=%d sms=%d sim=%d after %u ms", 1, sms_ok, sim,
          (unsigned)(util_now_ms() - boot_start));
    if (!sim) {
        sim_recover_arm();
    }
    return true;
}

static void reinit_modem(void)
{
    ALOGI(TAG, "modem restarting");
    set_state(MODEM_BOOTING);
    char resp[256];
    bool cf = at_direct("AT+CFUN=1,1", resp, sizeof(resp), 5000) == ESP_OK;
    if (!cf) {
        /* Force the module off with a long power-key press, then boot again. */
        gpio_set_level(MODEM_PWRKEY_GPIO, 1);
        vTaskDelay(pdMS_TO_TICKS(1500));
        gpio_set_level(MODEM_PWRKEY_GPIO, 0);
        vTaskDelay(pdMS_TO_TICKS(2500));
    }
    vTaskDelay(pdMS_TO_TICKS(12000));
    boot_modem(false);
}

static void sim_recover_manual_reset(bool clear_lock)
{
    info_lock();
    s_sim_recover_stopped = false;
    s_last_error[0] = '\0';
    if (clear_lock) {
        s_sim_lock[0] = '\0';
        s_sim_recoverable = true;
    }
    info_unlock();
    s_sim_recover_active = false;
    s_sim_recover_full_done = false;
    s_sim_recover_attempts = 0;
    s_sim_recover_since_ms = 0;
    s_sim_recover_next_ms = 0;
    s_sim_recover_last_full_ms = 0;
}

static void format_elapsed(uint64_t ms, char *out, size_t out_len)
{
    if (ms < 60000) {
        snprintf(out, out_len, "%llu s", (unsigned long long)(ms / 1000));
    } else {
        snprintf(out, out_len, "%llu min", (unsigned long long)(ms / 60000));
    }
}

/* Soft SIM-interface reset: this is less disruptive than restarting the whole
 * module and may be enough to make the module notice a reinserted card. */
static bool soft_sim_reinit(void)
{
    char resp[512] = "";
    bool cf0 = at_direct("AT+CFUN=0", resp, sizeof(resp), 10000) == ESP_OK;
    vTaskDelay(pdMS_TO_TICKS(1000));
    resp[0] = '\0';
    bool cf1 = at_direct("AT+CFUN=1", resp, sizeof(resp), 20000) == ESP_OK;
    if (!cf0 || !cf1) {
        ALOGW(TAG, "SIM recovery: CFUN cycle was rejected");
    }
    vTaskDelay(pdMS_TO_TICKS(2000));

    apply_pin_direct();
    if (!wait_sim_ready(MODEM_SIM_WAIT_MS)) {
        return false;
    }

    /* A CFUN cycle can drop the SMS configuration, so re-apply it. */
    at_direct("AT+CMEE=2", resp, sizeof(resp), 5000);
    bool sms_ok = at_direct("AT+CMGF=0", resp, sizeof(resp), 10000) == ESP_OK;
    info_lock();
    s_sms_supported = sms_ok;
    s_sms_support_checked = true;
    info_unlock();
    if (sms_ok) {
        at_direct("AT+CNMI=2,1,0,0,0", resp, sizeof(resp), 10000);
    } else {
        set_last_error("modem firmware does not support SMS (AT+CMGF=0 failed)");
    }
    at_direct("AT+CPMS=\"SM\",\"SM\",\"SM\"", resp, sizeof(resp), 10000);
    apply_config_direct();
    refresh_info();
    s_info_next_ms = util_now_ms() + MODEM_INFO_INTERVAL_MS;
    set_state(sms_ok ? MODEM_READY : MODEM_NO_SMS);
    return true;
}

/* Bounded recovery for the latched-SIM problem: retry quickly for the first
 * minutes, slow down, then stop and require manual intervention. */
static void sim_recover_poll(void)
{
    if (!s_sim_recover_active || s_sim_recover_stopped) {
        return;
    }
    modem_state_t st = modem_state();
    if (st != MODEM_READY && st != MODEM_NO_SMS) {
        return;
    }
    if (modem_sim_ready()) {
        return;
    }

    info_lock();
    bool recoverable = s_sim_recoverable;
    bool locked = s_sim_lock[0] != '\0';
    bool stopped = s_sim_recover_stopped;
    info_unlock();
    if (!recoverable || locked || stopped) {
        return;
    }

    uint64_t now = util_now_ms();
    if (now < s_sim_recover_next_ms) {
        return;
    }
    uint64_t since = s_sim_recover_since_ms;
    uint64_t elapsed = now - since;
    if (elapsed >= MODEM_SIM_RECOVER_GIVEUP_MS) {
        info_lock();
        s_sim_recover_stopped = true;
        info_unlock();
        s_sim_recover_active = false;
        ALOGE(TAG, "SIM recovery stopped after 24 h: SIM not detected, manual modem restart required");
        set_last_error("SIM recovery stopped after 24 h: SIM not detected, manual modem restart required");
        return;
    }

    int attempt = ++s_sim_recover_attempts;
    bool full_due = elapsed >= MODEM_SIM_RECOVER_SWAP_MS &&
                    (!s_sim_recover_full_done ||
                     now - s_sim_recover_last_full_ms >= MODEM_SIM_RECOVER_FULL_MS);
    bool ok;
    const char *method;
    if (full_due) {
        method = "full restart";
        s_sim_recover_full_done = true;
        s_sim_recover_last_full_ms = now;
        reinit_modem();
        ok = modem_sim_ready();
    } else {
        method = "soft reset";
        ok = soft_sim_reinit();
    }

    uint64_t done = util_now_ms();
    char age[24];
    format_elapsed(done - since, age, sizeof(age));
    if (ok && modem_sim_ready()) {
        ALOGI(TAG, "SIM recovery %d after %s: %s recovered the SIM", attempt, age, method);
        return;
    }

    info_lock();
    locked = s_sim_lock[0] != '\0';
    recoverable = s_sim_recoverable;
    char err[96];
    util_strlcpy(err, s_last_error, sizeof(err));
    info_unlock();
    if (locked || !recoverable) {
        s_sim_recover_active = false;
        ALOGI(TAG, "SIM recovery %d after %s: %s, SIM locked (%s)",
              attempt, age, method, locked ? "PIN/PUK" : "unknown");
        return;
    }

    if (err[0]) {
        ALOGI(TAG, "SIM recovery %d after %s: %s, still not ready (%s)",
              attempt, age, method, err);
    } else {
        ALOGI(TAG, "SIM recovery %d after %s: %s, still not ready",
              attempt, age, method);
    }

    uint64_t phase_elapsed = done - since;
    uint64_t interval;
    if (phase_elapsed < MODEM_SIM_RECOVER_SWAP_MS) {
        interval = MODEM_SIM_RECOVER_FAST_MS;
    } else if (phase_elapsed < MODEM_SIM_RECOVER_HOUR_MS) {
        interval = MODEM_SIM_RECOVER_MID_MS;
    } else {
        interval = MODEM_SIM_RECOVER_LATE_MS;
    }
    s_sim_recover_next_ms = done + interval;
}

/* Periodic health check while the request queue is empty.  A modem that stops
 * answering AT is reinitialized, with a cooldown so a missing modem does not
 * get power-cycled in a loop. */
static void watchdog_poll(void)
{
    uint64_t now = util_now_ms();
    if (s_state == MODEM_BOOTING) {
        return;
    }
    if (now < s_wd_cooldown_until_ms || now < s_wd_next_probe_ms) {
        return;
    }
    s_wd_next_probe_ms = now + MODEM_WD_INTERVAL_MS;

    if (at_direct("AT", NULL, 0, MODEM_WD_TIMEOUT_MS) == ESP_OK) {
        if (s_wd_misses > 0) {
            ALOGI(TAG, "modem watchdog: responding again");
        }
        s_wd_misses = 0;
        if (s_state == MODEM_ERROR) {
            /* The module came up after the boot window expired.  It is alive
             * now, so rerun the init sequence instead of staying in "error"
             * until someone manually restarts it. */
            ALOGI(TAG, "modem watchdog: module is alive, retrying boot sequence");
            boot_modem(false);
            s_wd_cooldown_until_ms = util_now_ms() + MODEM_WD_COOLDOWN_MS;
            s_wd_next_probe_ms = s_wd_cooldown_until_ms;
        }
        return;
    }

    s_wd_misses++;
    ALOGW(TAG, "modem watchdog: AT miss %d/%d", s_wd_misses, MODEM_WD_MAX_MISSES);
    if (s_wd_misses >= MODEM_WD_MAX_MISSES) {
        ALOGE(TAG, "modem watchdog: no response after %d probes, restarting modem",
              MODEM_WD_MAX_MISSES);
        s_wd_misses = 0;
        reinit_modem();
        s_wd_cooldown_until_ms = util_now_ms() + MODEM_WD_COOLDOWN_MS;
        s_wd_next_probe_ms = s_wd_cooldown_until_ms;
    }
}

/* ------------------------------- modem task ------------------------------- */

static void modem_task(void *arg)
{
    (void)arg;

    uart_config_t uc = {
        .baud_rate = MODEM_BAUD,
        .data_bits = UART_DATA_8_BITS,
        .parity = UART_PARITY_DISABLE,
        .stop_bits = UART_STOP_BITS_1,
        .flow_ctrl = UART_HW_FLOWCTRL_DISABLE,
        .source_clk = UART_SCLK_DEFAULT,
    };
    uart_driver_install(MODEM_UART_NUM, MODEM_UART_BUF_SIZE * 2, 0, 0, NULL, 0);
    uart_param_config(MODEM_UART_NUM, &uc);
    uart_set_pin(MODEM_UART_NUM, MODEM_TX_GPIO, MODEM_RX_GPIO, UART_PIN_NO_CHANGE,
                 UART_PIN_NO_CHANGE);

    gpio_config_t ring = {
        .pin_bit_mask = 1ULL << MODEM_RING_GPIO,
        .mode = GPIO_MODE_INPUT,
        .pull_up_en = GPIO_PULLUP_ENABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type = GPIO_INTR_DISABLE,
    };
    gpio_config(&ring);

    bool cold = is_cold_reset();
    ALOGI(TAG, "modem booting (%s, reset %d)", cold ? "cold start" : "warm reset",
          (int)esp_reset_reason());
    bool booted = false;
    for (int attempt = 1; attempt <= MODEM_BOOT_ATTEMPTS; attempt++) {
        if (attempt > 1) {
            ALOGI(TAG, "modem boot attempt %d/%d", attempt, MODEM_BOOT_ATTEMPTS);
        }
        /* Only the first attempt gets the long cold-boot patience: once we have
         * pulsed, the module is known off and retries must not wait again. */
        if (boot_modem(cold && attempt == 1)) {
            booted = true;
            break;
        }
        if (attempt < MODEM_BOOT_ATTEMPTS) {
            ALOGW(TAG, "modem boot attempt %d/%d failed; retrying in %u s",
                  attempt, MODEM_BOOT_ATTEMPTS, (unsigned)(MODEM_BOOT_RETRY_DELAY_MS / 1000));
            set_state(MODEM_BOOTING);
            vTaskDelay(pdMS_TO_TICKS(MODEM_BOOT_RETRY_DELAY_MS));
        }
    }
    if (!booted) {
        ALOGE(TAG, "modem failed to boot after %d attempts", MODEM_BOOT_ATTEMPTS);
        s_wd_cooldown_until_ms = util_now_ms() + MODEM_WD_COOLDOWN_MS;
        s_wd_next_probe_ms = s_wd_cooldown_until_ms;
    }

    for (;;) {
        at_req_t *req = NULL;
        if (xQueueReceive(s_queue, &req, pdMS_TO_TICKS(200)) != pdTRUE) {
            drain_urcs();
            watchdog_poll();
            sim_poll();
            sim_recover_poll();
            info_refresh_poll();
            continue;
        }
        if (!req) {
            continue;
        }
        if (req->kind == REQ_REINIT) {
            sim_recover_manual_reset(true);
            reinit_modem();
            req->result = ESP_OK;
        } else if (req->kind == REQ_APPLY) {
            sim_recover_manual_reset(false);
            apply_pin_direct();
            apply_config_direct();
            /* Re-read the card so a newly supplied PIN clears the lock state
             * immediately instead of waiting for the next 15 s poll. */
            refresh_sim_state(MODEM_INFO_TIMEOUT_MS);
            if (!modem_sim_ready()) {
                sim_recover_arm();
            }
            req->result = ESP_OK;
        } else if (req->kind == REQ_SMS) {
            char cmd[40];
            /* Length = TPDU octets excluding SMSC field. */
            size_t hexlen = strlen(req->pdu);
            size_t bytes = hexlen / 2;
            size_t smsc = 0;
            if (bytes > 0) {
                char first[3] = { req->pdu[0], req->pdu[1], 0 };
                smsc = (size_t)strtoul(first, NULL, 16);
            }
            if (bytes > 1 + smsc) {
                snprintf(cmd, sizeof(cmd), "AT+CMGS=%u", (unsigned)(bytes - 1 - smsc));
                uart_write_bytes(MODEM_UART_NUM, cmd, strlen(cmd));
                uart_write_bytes(MODEM_UART_NUM, "\r", 1);
                uart_wait_tx_done(MODEM_UART_NUM, pdMS_TO_TICKS(1000));
                pump(req, req->timeout_ms);
            } else {
                req->result = ESP_ERR_INVALID_ARG;
            }
        } else {
            uart_write_bytes(MODEM_UART_NUM, req->cmd, strlen(req->cmd));
            uart_write_bytes(MODEM_UART_NUM, "\r", 1);
            uart_wait_tx_done(MODEM_UART_NUM, pdMS_TO_TICKS(1000));
            pump(req, req->timeout_ms);
        }
        if (req->done) {
            xSemaphoreGive(req->done);
        }
        req_release(req);
    }
}

esp_err_t modem_init(void)
{
    s_info_lock = xSemaphoreCreateMutex();
    s_queue = xQueueCreate(12, sizeof(at_req_t *));
    if (!s_info_lock || !s_queue) {
        return ESP_ERR_NO_MEM;
    }
    if (xTaskCreate(modem_task, "modem", 8192, NULL, 5, NULL) != pdPASS) {
        return ESP_ERR_NO_MEM;
    }
    return ESP_OK;
}

void modem_set_sms_cb(modem_sms_cb_t cb)
{
    s_sms_cb = cb;
}

static esp_err_t enqueue_and_wait(at_req_t *req, uint32_t extra_ms, char *resp, size_t resp_len)
{
    req->done = xSemaphoreCreateBinary();
    if (!req->done) {
        free(req);
        return ESP_ERR_NO_MEM;
    }
    req_ref(req); /* the modem task owns a reference while it processes */
    if (xQueueSend(s_queue, &req, pdMS_TO_TICKS(20000)) != pdTRUE) {
        req_release(req); /* drop the modem reference */
        req_release(req); /* drop our reference (frees the request) */
        return ESP_ERR_TIMEOUT;
    }
    BaseType_t ok = xSemaphoreTake(req->done, pdMS_TO_TICKS(req->timeout_ms + extra_ms));
    if (ok != pdTRUE) {
        /* The modem task still owns a reference and will free the request
         * once it finishes; we simply stop waiting. */
        req_release(req);
        return ESP_ERR_TIMEOUT;
    }
    esp_err_t e = req->result;
    if (resp && resp_len) {
        util_strlcpy(resp, req->resp, resp_len);
    }
    req_release(req);
    return e;
}

esp_err_t modem_command(const char *cmd, char *resp, size_t resp_len, uint32_t timeout_ms)
{
    if (!cmd || !cmd[0]) {
        return ESP_ERR_INVALID_ARG;
    }
    at_req_t *r = req_new(REQ_AT, cmd, timeout_ms ? timeout_ms : 5000);
    if (!r) {
        return ESP_ERR_NO_MEM;
    }
    return enqueue_and_wait(r, 2000, resp, resp_len);
}

esp_err_t modem_send_pdu(const char *pdu_hex, char *resp, size_t resp_len)
{
    if (!pdu_hex || strlen(pdu_hex) < 2) {
        return ESP_ERR_INVALID_ARG;
    }
    at_req_t *r = req_new(REQ_SMS, NULL, 90000);
    if (!r) {
        return ESP_ERR_NO_MEM;
    }
    util_strlcpy(r->pdu, pdu_hex, sizeof(r->pdu));
    return enqueue_and_wait(r, 5000, resp, resp_len);
}

esp_err_t modem_apply_config(void)
{
    at_req_t *r = req_new(REQ_APPLY, NULL, 30000);
    if (!r) {
        return ESP_ERR_NO_MEM;
    }
    return enqueue_and_wait(r, 3000, NULL, 0);
}

esp_err_t modem_reinit(void)
{
    at_req_t *r = req_new(REQ_REINIT, NULL, 120000);
    if (!r) {
        return ESP_ERR_NO_MEM;
    }
    return enqueue_and_wait(r, 5000, NULL, 0);
}

esp_err_t modem_set_pin(const char *pin, bool remember)
{
    (void)remember;
    info_lock();
    if (pin && pin[0]) {
        util_strlcpy(s_runtime_pin, pin, sizeof(s_runtime_pin));
        s_have_runtime_pin = true;
    } else {
        s_runtime_pin[0] = '\0';
        s_have_runtime_pin = false;
    }
    info_unlock();
    return modem_apply_config();
}

void modem_status_json(cJSON *out)
{
    info_lock();
    cJSON_AddStringToObject(out, "state", state_str(s_state));
    cJSON_AddBoolToObject(out, "ready", s_state == MODEM_READY || s_state == MODEM_NO_SMS);
    cJSON_AddBoolToObject(out, "smsSupported", s_sms_supported);
    cJSON_AddBoolToObject(out, "smsSupportChecked", s_sms_support_checked);
    cJSON_AddBoolToObject(out, "simReady", s_sim_ready);
    cJSON_AddBoolToObject(out, "simStateChecked", s_sim_state_checked);
    cJSON_AddStringToObject(out, "simLock", s_sim_lock);
    cJSON_AddBoolToObject(out, "simRecoveryStopped", s_sim_recover_stopped);
    cJSON_AddNumberToObject(out, "rssi", s_rssi);
    cJSON_AddNumberToObject(out, "ber", s_ber);
    cJSON_AddNumberToObject(out, "registration", s_reg);
    cJSON_AddStringToObject(out, "operator", s_operator);
    cJSON_AddStringToObject(out, "radio", s_radio);
    cJSON_AddStringToObject(out, "band", s_band);
    cJSON_AddBoolToObject(out, "supports2g", s_supports_2g);
    cJSON_AddBoolToObject(out, "supportsLte", s_supports_lte);
    cJSON_AddBoolToObject(out, "supportsChecked", s_net_caps_checked);
    cJSON_AddNumberToObject(out, "networkMode", s_net_mode);
    cJSON_AddBoolToObject(out, "networkModeChecked", s_net_mode_checked);
    cJSON_AddStringToObject(out, "ownNumber", s_own_number);
    cJSON_AddStringToObject(out, "imei", s_imei);
    cJSON_AddStringToObject(out, "model", s_model);
    cJSON_AddStringToObject(out, "smsc", s_smsc);
    cJSON_AddStringToObject(out, "lastError", s_last_error);

    int bars = 0;
    if (s_rssi >= 0 && s_rssi <= 31) {
        bars = (s_rssi * 5 + 15) / 31;
        if (bars > 5) bars = 5;
    }
    cJSON_AddNumberToObject(out, "signalBars", bars);
    info_unlock();
}
