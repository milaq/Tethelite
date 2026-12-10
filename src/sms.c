#include "sms.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "nvs.h"

#include "app_log.h"
#include "auth.h"
#include "billing.h"
#include "config.h"
#include "forward.h"
#include "modem.h"
#include "pdu.h"
#include "store.h"
#include "util.h"

static const char *TAG = "sms";

typedef enum {
    ST_QUEUED = 0,
    ST_SENDING,
    ST_SENT,
    ST_FAILED,
    ST_REJECTED,
    ST_ERR,
} job_state_t;

typedef struct {
    bool used;
    char id[13];
    char user[33];
    char to[32];
    char *text;
    job_state_t state;
    int parts;
    bool system;
    bool quota;
    uint64_t created;
    uint64_t updated;
    char error[96];
    /* Forwarding completion tag; copied to the callback outside the lock. */
    bool fwd_tagged;
    uint32_t fwd_inbox;
    uint16_t fwd_seq;
    char fwd_rule[16];
} job_t;

typedef struct {
    uint32_t id;
    char from[32];
    char ts[24];
    char *text;
    uint32_t received;
    int parts;
    int forward_state;
    bool forwarding_retry;      /* transient; never saved to NVS */
} inbox_rec_t;

typedef struct {
    int index;
    char pdu[720];
} rx_item_t;

typedef struct {
    bool used;
    char from[32];
    char ts[24];
    int ref;
    int total;
    int have;
    char *seg[MAX_SMS_PARTS + 1];
    uint64_t last_ms;
} asm_entry_t;

static SemaphoreHandle_t s_inbox_lock;
static SemaphoreHandle_t s_jobs_lock;
static inbox_rec_t s_inbox[MAX_SMS_STORE];
static int s_inbox_count;
static uint32_t s_next_id;
/* Opaque 32-bit revision.  Deliberately NOT a counter: the UI only needs to
 * know whether the (heavy) /api/inbox response changed, not how many
 * mutations happened.  Count alone is not enough either: it stays at
 * MAX_SMS_STORE when the oldest message is evicted, and forward-state changes
 * do not change it. */
static uint32_t s_inbox_rev;
/* Forward-state badge changes only need to survive a reboot eventually; the
 * whole inbox blob used to be rewritten on every transition while holding
 * s_inbox_lock.  New messages, deletes and clears still save immediately. */
static bool s_inbox_dirty;

static void inbox_rev_bump_locked(void)
{
    uint32_t prev = s_inbox_rev;
    /* esp_fill_random() is the ESP32 hardware RNG; one cheap draw per
     * mutation, never on the status-poll path. */
    util_random_bytes((uint8_t *)&s_inbox_rev, sizeof(s_inbox_rev));
    if (s_inbox_rev == prev) {
        s_inbox_rev = prev + 1; /* broken/zero RNG fallback; ~2^-32 */
    }
}

static job_t s_jobs[MAX_JOBS];
static QueueHandle_t s_job_queue;
static QueueHandle_t s_rx_queue;

static asm_entry_t s_asm[4];

static uint32_t s_system_times[FORWARD_MAX_PER_HOUR];

static const char *state_name(job_state_t st)
{
    switch (st) {
    case ST_QUEUED: return SMS_JOB_QUEUED;
    case ST_SENDING: return SMS_JOB_SENDING;
    case ST_SENT: return SMS_JOB_SENT;
    case ST_FAILED: return SMS_JOB_FAILED;
    case ST_REJECTED: return SMS_JOB_REJECTED;
    case ST_ERR: return SMS_JOB_ERR;
    }
    return SMS_JOB_ERR;
}

/* -------------------------------- Inbox ---------------------------------- */

static esp_err_t inbox_save_locked(void)
{
    cJSON *arr = cJSON_CreateArray();
    if (!arr) {
        ALOGW(TAG, "inbox save: out of memory");
        return ESP_ERR_NO_MEM;
    }
    for (int i = 0; i < s_inbox_count; i++) {
        inbox_rec_t *r = &s_inbox[i];
        cJSON *o = cJSON_CreateObject();
        cJSON_AddNumberToObject(o, "id", r->id);
        cJSON_AddStringToObject(o, "from", r->from);
        cJSON_AddStringToObject(o, "ts", r->ts);
        cJSON_AddStringToObject(o, "text", r->text ? r->text : "");
        cJSON_AddNumberToObject(o, "received", r->received);
        cJSON_AddNumberToObject(o, "parts", r->parts);
        cJSON_AddNumberToObject(o, "forward", r->forward_state);
        cJSON_AddItemToArray(arr, o);
    }
    char *text = cJSON_PrintUnformatted(arr);
    cJSON_Delete(arr);
    if (!text) {
        ALOGW(TAG, "inbox save: could not serialize %d message(s)", s_inbox_count);
        return ESP_ERR_NO_MEM;
    }
    esp_err_t e = store_nvs_set_blob("inbox", text, strlen(text));
    free(text);
    if (e != ESP_OK) {
        ALOGW(TAG, "inbox save failed (%d message(s)): %s", s_inbox_count,
              esp_err_to_name(e));
    } else {
        s_inbox_dirty = false;
    }
    return e;
}

/* Flush a deferred forward-state change.  Called from the periodic task; a
 * failure is not retried in a loop (the next mutation or message arrival
 * saves the current state anyway). */
void sms_inbox_periodic(void)
{
    xSemaphoreTake(s_inbox_lock, portMAX_DELAY);
    if (s_inbox_dirty) {
        if (inbox_save_locked() != ESP_OK) {
            s_inbox_dirty = false;
        }
    }
    xSemaphoreGive(s_inbox_lock);
}

static void inbox_load(void)
{
    s_inbox_rev = 0;
    inbox_rev_bump_locked();
    s_inbox_count = 0;
    char *text = NULL;
    size_t len = 0;
    esp_err_t le = store_nvs_get_alloc("inbox", &text, &len);
    if (le == ESP_OK) {
        cJSON *arr = cJSON_Parse(text);
        free(text);
        if (arr) {
            const cJSON *o;
            cJSON_ArrayForEach(o, arr) {
                if (s_inbox_count >= MAX_SMS_STORE) {
                    break;
                }
                inbox_rec_t *r = &s_inbox[s_inbox_count];
                memset(r, 0, sizeof(*r));
                r->id = (uint32_t)util_json_int(o, "id", 0);
                util_strlcpy(r->from, util_json_str(o, "from", ""), sizeof(r->from));
                util_strlcpy(r->ts, util_json_str(o, "ts", ""), sizeof(r->ts));
                r->text = util_strdup(util_json_str(o, "text", ""));
                r->received = (uint32_t)util_json_int(o, "received", 0);
                r->parts = util_json_int(o, "parts", 1);
                r->forward_state = util_json_int(o, "forward", 0);
                if (!r->text) {
                    continue;
                }
                s_inbox_count++;
            }
            cJSON_Delete(arr);
        } else {
            ALOGW(TAG, "stored inbox (%u bytes) is not valid JSON; starting empty",
                  (unsigned)len);
        }
    } else if (le != ESP_ERR_NVS_NOT_FOUND) {
        ALOGW(TAG, "could not load stored inbox: %s", esp_err_to_name(le));
    }

    size_t nl = 0;
    if (store_nvs_get_blob("inbox_next", &s_next_id, &nl) != ESP_OK || nl != sizeof(s_next_id)) {
        s_next_id = 0;
        for (int i = 0; i < s_inbox_count; i++) {
            if (s_inbox[i].id > s_next_id) {
                s_next_id = s_inbox[i].id;
            }
        }
        s_next_id++;
    } else {
        for (int i = 0; i < s_inbox_count; i++) {
            if (s_inbox[i].id >= s_next_id) {
                s_next_id = s_inbox[i].id + 1;
            }
        }
    }
}

static bool inbox_duplicate_locked(const char *from, const char *ts, const char *text)
{
    for (int i = s_inbox_count - 1; i >= 0 && i >= s_inbox_count - 8; i--) {
        inbox_rec_t *r = &s_inbox[i];
        if (strcmp(r->from, from) == 0 && strcmp(r->ts, ts) == 0 &&
            r->text && strcmp(r->text, text) == 0) {
            return true;
        }
    }
    return false;
}

static uint32_t inbox_add(const char *from, const char *text, const char *ts, int parts)
{
    xSemaphoreTake(s_inbox_lock, portMAX_DELAY);
    if (inbox_duplicate_locked(from, ts, text)) {
        xSemaphoreGive(s_inbox_lock);
        return 0;
    }
    if (s_inbox_count >= MAX_SMS_STORE) {
        free(s_inbox[0].text);
        memmove(&s_inbox[0], &s_inbox[1], sizeof(s_inbox[0]) * (MAX_SMS_STORE - 1));
        s_inbox_count--;
    }
    inbox_rec_t *r = &s_inbox[s_inbox_count];
    memset(r, 0, sizeof(*r));
    r->id = s_next_id++;
    util_strlcpy(r->from, from, sizeof(r->from));
    util_strlcpy(r->ts, ts, sizeof(r->ts));
    r->text = util_strdup(text);
    if (!r->text) {
        ALOGW(TAG, "inbox add: could not store message text (%u chars)",
              (unsigned)strlen(text));
        xSemaphoreGive(s_inbox_lock);
        return 0;
    }
    r->received = (uint32_t)time(NULL);
    r->parts = parts > 0 ? parts : 1;
    r->forward_state = 0;
    s_inbox_count++;
    inbox_rev_bump_locked();

    esp_err_t ne = store_nvs_set_blob("inbox_next", &s_next_id, sizeof(s_next_id));
    if (ne != ESP_OK) {
        ALOGW(TAG, "could not save next inbox id: %s", esp_err_to_name(ne));
    }
    inbox_save_locked();
    uint32_t id = r->id;
    xSemaphoreGive(s_inbox_lock);
    return id;
}

int sms_inbox_count(void)
{
    xSemaphoreTake(s_inbox_lock, portMAX_DELAY);
    int n = s_inbox_count;
    xSemaphoreGive(s_inbox_lock);
    return n;
}

uint32_t sms_inbox_rev(void)
{
    xSemaphoreTake(s_inbox_lock, portMAX_DELAY);
    uint32_t rev = s_inbox_rev;
    xSemaphoreGive(s_inbox_lock);
    return rev;
}

bool sms_inbox_emit_json(sms_inbox_write_fn write_fn, void *ctx)
{
    uint32_t ids[MAX_SMS_STORE];
    int count = 0;
    uint32_t rev;

    xSemaphoreTake(s_inbox_lock, portMAX_DELAY);
    rev = s_inbox_rev;
    for (int i = s_inbox_count - 1; i >= 0 && count < MAX_SMS_STORE; i--) {
        ids[count++] = s_inbox[i].id;
    }
    xSemaphoreGive(s_inbox_lock);

    char head[64];
    int n = snprintf(head, sizeof(head),
                     "{\"count\":%d,\"rev\":%lu,\"messages\":[",
                     count, (unsigned long)rev);
    if (n <= 0 || (size_t)n >= sizeof(head) || !write_fn(head, (size_t)n, ctx)) {
        return false;
    }

    /* Reused for every record; the longest stored text is MAX_SMS_TEXT_LEN. */
    char *text = malloc(MAX_SMS_TEXT_LEN + 1);
    if (!text) {
        return false;
    }

    bool ok = true;
    bool first = true;
    for (int k = 0; k < count && ok; k++) {
        uint32_t id = 0;
        uint32_t received = 0;
        int parts = 1;
        int forward_state = 0;
        bool retrying = false;
        char from[sizeof(s_inbox[0].from)];
        char ts[sizeof(s_inbox[0].ts)];
        bool found = false;

        xSemaphoreTake(s_inbox_lock, portMAX_DELAY);
        for (int i = 0; i < s_inbox_count; i++) {
            if (s_inbox[i].id != ids[k]) {
                continue;
            }
            id = s_inbox[i].id;
            util_strlcpy(from, s_inbox[i].from, sizeof(from));
            util_strlcpy(ts, s_inbox[i].ts, sizeof(ts));
            util_strlcpy(text, s_inbox[i].text ? s_inbox[i].text : "",
                         MAX_SMS_TEXT_LEN + 1);
            received = s_inbox[i].received;
            parts = s_inbox[i].parts;
            forward_state = s_inbox[i].forward_state;
            retrying = s_inbox[i].forwarding_retry;
            found = true;
            break;
        }
        xSemaphoreGive(s_inbox_lock);
        if (!found) {
            continue;   /* deleted while the response was streaming */
        }

        cJSON *o = cJSON_CreateObject();
        if (!o) {
            ok = false;
            break;
        }
        cJSON_AddNumberToObject(o, "id", id);
        cJSON_AddStringToObject(o, "from", from);
        cJSON_AddStringToObject(o, "ts", ts);
        cJSON_AddStringToObject(o, "text", text);
        cJSON_AddNumberToObject(o, "received", received);
        cJSON_AddNumberToObject(o, "parts", parts);
        cJSON_AddNumberToObject(o, "forward", forward_state);
        cJSON_AddBoolToObject(o, "retrying", retrying);
        char *json = cJSON_PrintUnformatted(o);
        cJSON_Delete(o);
        if (!json) {
            ok = false;
            break;
        }

        if (!first) {
            ok = write_fn(",", 1, ctx);
        }
        if (ok) {
            ok = write_fn(json, strlen(json), ctx);
        }
        free(json);
        first = false;
    }

    free(text);
    if (ok) {
        ok = write_fn("]}", 2, ctx);
    }
    return ok;
}

esp_err_t sms_inbox_delete(uint32_t id)
{
    xSemaphoreTake(s_inbox_lock, portMAX_DELAY);
    esp_err_t e = ESP_ERR_NOT_FOUND;
    for (int i = 0; i < s_inbox_count; i++) {
        if (s_inbox[i].id == id) {
            free(s_inbox[i].text);
            memmove(&s_inbox[i], &s_inbox[i + 1],
                    sizeof(s_inbox[0]) * (s_inbox_count - i - 1));
            s_inbox_count--;
            inbox_rev_bump_locked();
            e = inbox_save_locked();
            break;
        }
    }
    xSemaphoreGive(s_inbox_lock);
    return e;
}

void sms_inbox_clear(void)
{
    xSemaphoreTake(s_inbox_lock, portMAX_DELAY);
    for (int i = 0; i < s_inbox_count; i++) {
        free(s_inbox[i].text);
    }
    s_inbox_count = 0;
    inbox_rev_bump_locked();
    inbox_save_locked();
    xSemaphoreGive(s_inbox_lock);
}

bool sms_inbox_get_text(uint32_t id, char *out, size_t outlen)
{
    bool ok = false;
    xSemaphoreTake(s_inbox_lock, portMAX_DELAY);
    for (int i = 0; i < s_inbox_count; i++) {
        if (s_inbox[i].id == id) {
            util_strlcpy(out, s_inbox[i].text ? s_inbox[i].text : "", outlen);
            ok = true;
            break;
        }
    }
    xSemaphoreGive(s_inbox_lock);
    return ok;
}

bool sms_inbox_copy(uint32_t id, char *from, size_t fromlen,
                    char *ts, size_t tslen, char *text, size_t textlen)
{
    bool ok = false;
    xSemaphoreTake(s_inbox_lock, portMAX_DELAY);
    for (int i = 0; i < s_inbox_count; i++) {
        if (s_inbox[i].id == id) {
            util_strlcpy(from, s_inbox[i].from, fromlen);
            util_strlcpy(ts, s_inbox[i].ts, tslen);
            util_strlcpy(text, s_inbox[i].text ? s_inbox[i].text : "", textlen);
            ok = true;
            break;
        }
    }
    xSemaphoreGive(s_inbox_lock);
    return ok;
}

uint32_t sms_inbox_last_id(void)
{
    xSemaphoreTake(s_inbox_lock, portMAX_DELAY);
    uint32_t id = s_inbox_count ? s_inbox[s_inbox_count - 1].id : 0;
    xSemaphoreGive(s_inbox_lock);
    return id;
}

void sms_inbox_set_forward_state(uint32_t id, int state)
{
    xSemaphoreTake(s_inbox_lock, portMAX_DELAY);
    for (int i = 0; i < s_inbox_count; i++) {
        if (s_inbox[i].id == id) {
            if (s_inbox[i].forward_state != state) {
                s_inbox[i].forward_state = state;
                inbox_rev_bump_locked();
                /* Deferred: the badge is cosmetic and the UI gets the new rev
                 * immediately; sms_inbox_periodic() persists it. */
                s_inbox_dirty = true;
            }
            break;
        }
    }
    xSemaphoreGive(s_inbox_lock);
}

void sms_inbox_set_forward_retrying(uint32_t id, bool retrying)
{
    xSemaphoreTake(s_inbox_lock, portMAX_DELAY);
    for (int i = 0; i < s_inbox_count; i++) {
        if (s_inbox[i].id == id) {
            if (s_inbox[i].forwarding_retry != retrying) {
                s_inbox[i].forwarding_retry = retrying;
                /* Bump only, no NVS write: the flag is transient by design. */
                inbox_rev_bump_locked();
            }
            break;
        }
    }
    xSemaphoreGive(s_inbox_lock);
}

/* ------------------------------ Job engine -------------------------------- */

static void job_free_locked(job_t *j)
{
    free(j->text);
    memset(j, 0, sizeof(*j));
}

static job_t *job_find_locked(const char *id)
{
    for (int i = 0; i < MAX_JOBS; i++) {
        if (s_jobs[i].used && strcmp(s_jobs[i].id, id) == 0) {
            return &s_jobs[i];
        }
    }
    return NULL;
}

static bool system_rate_ok_locked(void)
{
    uint32_t now = (uint32_t)(util_now_ms() / 1000);
    for (int i = 0; i < FORWARD_MAX_PER_HOUR; i++) {
        if (s_system_times[i] == 0 || now - s_system_times[i] > 3600) {
            s_system_times[i] = now;
            return true;
        }
    }
    return false;
}

static int job_alloc_locked(void)
{
    for (int i = 0; i < MAX_JOBS; i++) {
        if (!s_jobs[i].used) {
            return i;
        }
    }
    /* Evict the oldest finished job. */
    int best = -1;
    uint64_t oldest = UINT64_MAX;
    for (int i = 0; i < MAX_JOBS; i++) {
        job_state_t st = s_jobs[i].state;
        if (st == ST_QUEUED || st == ST_SENDING) {
            continue;
        }
        if (s_jobs[i].updated < oldest) {
            oldest = s_jobs[i].updated;
            best = i;
        }
    }
    if (best >= 0) {
        job_free_locked(&s_jobs[best]);
        return best;
    }
    return -1;
}

/* Pull the modem's final error code out of the accumulated response.  The
 * last matching line wins: URCs can appear before the final result.  CME/CMS
 * lines are compacted to "CME 10" / "CMS 500"; anything else keeps its raw
 * line so no detail is lost. */
static void modem_error_reason(const char *resp, char *out, size_t out_len)
{
    if (!out || out_len == 0) {
        return;
    }
    out[0] = '\0';
    const char *p = resp;
    while (p && *p) {
        const char *nl = strchr(p, '\n');
        size_t n = nl ? (size_t)(nl - p) : strlen(p);
        while (n && (p[n - 1] == '\r' || p[n - 1] == ' ')) {
            n--;
        }
        if (n) {
            bool cme = n >= 10 && strncmp(p, "+CME ERROR", 10) == 0;
            bool cms = n >= 10 && strncmp(p, "+CMS ERROR", 10) == 0;
            if (cme || cms) {
                const char *digits = NULL;
                for (size_t i = 10; i < n; i++) {
                    if (p[i] >= '0' && p[i] <= '9') {
                        digits = p + i;
                        break;
                    }
                }
                if (digits) {
                    size_t dlen = 0;
                    while (digits + dlen < p + n &&
                           digits[dlen] >= '0' && digits[dlen] <= '9') {
                        dlen++;
                    }
                    snprintf(out, out_len, "%s %.*s", cme ? "CME" : "CMS",
                             (int)dlen, digits);
                } else {
                    /* No numeric code: keep the raw line instead of dropping it. */
                    size_t c = (n < out_len - 1) ? n : out_len - 1;
                    memcpy(out, p, c);
                    out[c] = '\0';
                }
            } else if ((n == 5 && strncmp(p, "ERROR", 5) == 0) ||
                       (n == 10 && strncmp(p, "NO CARRIER", 10) == 0) ||
                       (n == 4 && strncmp(p, "BUSY", 4) == 0)) {
                size_t c = (n < out_len - 1) ? n : out_len - 1;
                memcpy(out, p, c);
                out[c] = '\0';
            }
        }
        p = nl ? nl + 1 : NULL;
    }
}

/* Convert the monotonic job timestamp to Unix seconds for the API.  Before
 * SNTP has set the clock, return 0 so the UI shows a dash instead of 1970. */
static uint64_t job_epoch_seconds(uint64_t mono_ms, time_t now, uint64_t now_mono)
{
    if (now < 1600000000) {
        return 0;
    }
    uint64_t age_s = (now_mono > mono_ms ? now_mono - mono_ms : 0) / 1000;
    uint64_t now_s = (uint64_t)now;
    return now_s > age_s ? now_s - age_s : 0;
}

static void job_worker(void *arg)
{
    (void)arg;
    for (;;) {
        int slot = -1;
        if (xQueueReceive(s_job_queue, &slot, portMAX_DELAY) != pdTRUE) {
            continue;
        }
        if (slot < 0 || slot >= MAX_JOBS) {
            continue;
        }
        char id[13], user[33], to[32], error[96];
        char *text = NULL;
        int parts = 0;
        bool quota = false;
        bool fwd_tagged = false;
        uint32_t fwd_inbox = 0;
        uint16_t fwd_seq = 0;
        char fwd_rule[16] = "";

        xSemaphoreTake(s_jobs_lock, portMAX_DELAY);
        job_t *j = &s_jobs[slot];
        if (!j->used || j->state != ST_QUEUED) {
            xSemaphoreGive(s_jobs_lock);
            continue;
        }
        j->state = ST_SENDING;
        j->updated = util_now_ms();
        util_strlcpy(id, j->id, sizeof(id));
        util_strlcpy(user, j->user, sizeof(user));
        util_strlcpy(to, j->to, sizeof(to));
        parts = j->parts;
        quota = j->quota;
        fwd_tagged = j->fwd_tagged;
        fwd_inbox = j->fwd_inbox;
        fwd_seq = j->fwd_seq;
        util_strlcpy(fwd_rule, j->fwd_rule, sizeof(fwd_rule));
        text = util_strdup(j->text ? j->text : "");
        xSemaphoreGive(s_jobs_lock);

        error[0] = '\0';
        esp_err_t result = ESP_FAIL;
        int sent_parts = 0;

        if (!text) {
            snprintf(error, sizeof(error), "out of memory");
        } else if (!modem_ready()) {
            uint64_t start = util_now_ms();
            while (!modem_ready() && util_now_ms() - start < 60000) {
                vTaskDelay(pdMS_TO_TICKS(1000));
            }
        }

        if (text && modem_ready()) {
            pdu_part_t *pp = calloc(MAX_SMS_PARTS, sizeof(*pp));
            if (!pp) {
                snprintf(error, sizeof(error), "out of memory");
            } else {
                char smsc[40];
                modem_smsc_effective(smsc, sizeof(smsc));
                int n = pdu_encode_submit(to, smsc, text, pp, MAX_SMS_PARTS);
                if (n <= 0) {
                    snprintf(error, sizeof(error), "cannot encode message");
                } else {
                    result = ESP_OK;
                    for (int i = 0; i < n; i++) {
                        char hex[760];
                        char resp[512] = "";
                        size_t hl = (size_t)pp[i].len * 2 + 1;
                        if (hl > sizeof(hex)) {
                            result = ESP_FAIL;
                            snprintf(error, sizeof(error), "PDU too large");
                            break;
                        }
                        util_hex(pp[i].data, pp[i].len, hex, sizeof(hex));
                        esp_err_t e = modem_send_pdu(hex, resp, sizeof(resp));
                        if (e != ESP_OK) {
                            result = ESP_FAIL;
                            char reason[64];
                            modem_error_reason(resp, reason, sizeof(reason));
                            if (e == ESP_ERR_TIMEOUT) {
                                snprintf(error, sizeof(error), "modem timeout part %d/%d",
                                         i + 1, n);
                            } else if (e == ESP_ERR_NO_MEM) {
                                snprintf(error, sizeof(error), "out of memory");
                            } else if (reason[0]) {
                                snprintf(error, sizeof(error),
                                         "modem rejected part %d/%d: %s",
                                         i + 1, n, reason);
                            } else {
                                snprintf(error, sizeof(error),
                                         "modem rejected part %d/%d", i + 1, n);
                            }
                            break;
                        }
                        sent_parts++;
                        if (n > 1) {
                            ALOGI(TAG, "job %s part %d/%d sent", id, i + 1, n);
                        }
                    }
                }
                free(pp);
            }
        } else if (text && !modem_ready()) {
            snprintf(error, sizeof(error), "modem not ready");
        }

        /* Count only parts the carrier actually accepted, for the informational
         * billing counter.  This never blocks or rejects a send. */
        if (sent_parts > 0) {
            billing_record_sent(sent_parts);
        }

        xSemaphoreTake(s_jobs_lock, portMAX_DELAY);
        job_t *jj = &s_jobs[slot];
        if (jj->used) {
            jj->state = result == ESP_OK ? ST_SENT : ST_FAILED;
            jj->updated = util_now_ms();
            util_strlcpy(jj->error, error, sizeof(jj->error));
        }
        xSemaphoreGive(s_jobs_lock);

        if (result != ESP_OK && quota) {
            /* Refund only the parts the carrier did not accept: earlier parts
             * of a multipart message may already have been delivered. */
            auth_user_quota_refund(user, parts - sent_parts);
        }
        if (result == ESP_OK) {
            ALOGI(TAG, "Sent message to %s via job %s by %s (%d part(s))",
                  to, id, user, parts);
        } else {
            ALOGW(TAG, "Failed to send message to %s via job %s by %s: %s",
                  to, id, user, error);
        }
        /* Report outside s_jobs_lock: forward.c takes its own lock and may
         * touch the inbox/store. */
        if (fwd_tagged) {
            forward_delivery_done(fwd_inbox, fwd_seq, fwd_rule, result == ESP_OK);
        }
        free(text);
    }
}

/* Log a submission that never became a job.  The recipient is attacker-
 * controlled on the API path, so keep it printable and bounded.  Forwarded
 * sends are already logged by forward.c when sms_submit() fails. */
static esp_err_t submit_reject(bool system, const char *user, const char *to,
                               char *err, size_t errlen, esp_err_t code,
                               const char *reason)
{
    char recipient[32];
    if (!to || !to[0]) {
        util_strlcpy(recipient, "(none)", sizeof(recipient));
    } else {
        size_t o = 0;
        for (const char *p = to; *p && o + 1 < sizeof(recipient); p++) {
            unsigned char c = (unsigned char)*p;
            recipient[o++] = (c >= 0x20 && c < 0x7f) ? (char)c : '?';
        }
        recipient[o] = '\0';
    }
    if (!system) {
        ALOGW(TAG, "Rejected message to %s by %s: %s", recipient,
              (user && user[0]) ? user : "(unknown)", reason);
    }
    if (err && errlen) {
        snprintf(err, errlen, "%s", reason);
    }
    return code;
}

esp_err_t sms_submit_tagged(const char *user, const char *to, const char *text,
                            bool system, const sms_forward_tag_t *tag,
                            char *job_id, size_t job_id_len,
                            char *err, size_t errlen)
{
    if (!user || !to || !text || !text[0]) {
        return submit_reject(system, user, to, err, errlen,
                             ESP_ERR_INVALID_ARG, "missing recipient or text");
    }
    char norm[24];
    if (!util_normalize_phone(to, norm, sizeof(norm))) {
        return submit_reject(system, user, to, err, errlen,
                             ESP_ERR_INVALID_ARG, "invalid phone number");
    }
    if (strlen(text) > MAX_SMS_TEXT_LEN) {
        return submit_reject(system, user, to, err, errlen,
                             ESP_ERR_INVALID_ARG, "message too long");
    }

    pdu_part_t *pp = calloc(MAX_SMS_PARTS, sizeof(*pp));
    if (!pp) {
        return submit_reject(system, user, to, err, errlen,
                             ESP_ERR_NO_MEM, "out of memory");
    }
    char smsc[40];
    modem_smsc_effective(smsc, sizeof(smsc));
    int parts = pdu_encode_submit(norm, smsc, text, pp, MAX_SMS_PARTS);
    free(pp);
    if (parts <= 0) {
        return submit_reject(system, user, to, err, errlen, ESP_ERR_INVALID_ARG,
                             parts == -3 ? "message too long" : "cannot encode message");
    }

    xSemaphoreTake(s_jobs_lock, portMAX_DELAY);

    if (system) {
        if (!system_rate_ok_locked()) {
            xSemaphoreGive(s_jobs_lock);
            return submit_reject(system, user, to, err, errlen,
                                 ESP_ERR_INVALID_STATE,
                                 "forward rate limit reached (20/hour)");
        }
    }

    int slot = job_alloc_locked();
    if (slot < 0) {
        xSemaphoreGive(s_jobs_lock);
        return submit_reject(system, user, to, err, errlen,
                             ESP_ERR_NO_MEM, "job queue is full, try again shortly");
    }

    if (!system && !auth_user_quota_check(user, parts)) {
        xSemaphoreGive(s_jobs_lock);
        return submit_reject(system, user, to, err, errlen,
                             ESP_ERR_INVALID_STATE, "monthly SMS quota exceeded");
    }

    job_t *j = &s_jobs[slot];
    memset(j, 0, sizeof(*j));
    j->used = true;
    util_random_hex(j->id, 6);
    bool unique = false;
    while (!unique) {
        unique = true;
        for (int i = 0; i < MAX_JOBS; i++) {
            if (i != slot && s_jobs[i].used && strcmp(s_jobs[i].id, j->id) == 0) {
                unique = false;
                break;
            }
        }
        if (!unique) {
            util_random_hex(j->id, 6);
        }
    }
    util_strlcpy(j->user, user, sizeof(j->user));
    util_strlcpy(j->to, norm, sizeof(j->to));
    j->text = util_strdup(text);
    j->state = ST_QUEUED;
    j->parts = parts;
    j->system = system;
    j->quota = !system;
    j->created = util_now_ms();
    j->updated = j->created;
    if (tag) {
        j->fwd_tagged = true;
        j->fwd_inbox = tag->inbox_id;
        j->fwd_seq = tag->seq;
        util_strlcpy(j->fwd_rule, tag->rule_id, sizeof(j->fwd_rule));
    }
    util_strlcpy(job_id, j->id, job_id_len);

    if (!j->text) {
        job_free_locked(j);
        xSemaphoreGive(s_jobs_lock);
        if (!system) {
            auth_user_quota_refund(user, parts);
        }
        return submit_reject(system, user, to, err, errlen,
                             ESP_ERR_NO_MEM, "out of memory");
    }
    xSemaphoreGive(s_jobs_lock);

    int send_slot = slot;
    if (xQueueSend(s_job_queue, &send_slot, 0) != pdTRUE) {
        xSemaphoreTake(s_jobs_lock, portMAX_DELAY);
        job_free_locked(&s_jobs[slot]);
        xSemaphoreGive(s_jobs_lock);
        if (!system) {
            auth_user_quota_refund(user, parts);
        }
        return submit_reject(system, user, to, err, errlen,
                             ESP_ERR_NO_MEM, "job queue is full, try again shortly");
    }
    return ESP_OK;
}

esp_err_t sms_submit(const char *user, const char *to, const char *text,
                     bool system, char *job_id, size_t job_id_len,
                     char *err, size_t errlen)
{
    return sms_submit_tagged(user, to, text, system, NULL, job_id, job_id_len,
                             err, errlen);
}

cJSON *sms_job_json(const char *id, const char *user, bool admin)
{
    cJSON *o = NULL;
    xSemaphoreTake(s_jobs_lock, portMAX_DELAY);
    job_t *j = job_find_locked(id);
    if (j && (admin || (user && strcmp(j->user, user) == 0))) {
        o = cJSON_CreateObject();
        if (o) {
            time_t now = time(NULL);
            uint64_t now_ms = util_now_ms();
            cJSON_AddStringToObject(o, "id", j->id);
            cJSON_AddStringToObject(o, "to", j->to);
            cJSON_AddStringToObject(o, "user", j->user);
            cJSON_AddStringToObject(o, "state", state_name(j->state));
            cJSON_AddStringToObject(o, "error", j->error);
            cJSON_AddNumberToObject(o, "parts", j->parts);
            cJSON_AddBoolToObject(o, "forwarded", j->system);
            cJSON_AddNumberToObject(o, "created",
                                    (double)job_epoch_seconds(j->created, now, now_ms));
            cJSON_AddNumberToObject(o, "updated",
                                    (double)job_epoch_seconds(j->updated, now, now_ms));
        }
    }
    xSemaphoreGive(s_jobs_lock);
    return o;
}

bool sms_job_state_text(const char *id, const char *user, bool admin,
                        char *out, size_t outlen)
{
    bool found = false;
    if (!out || outlen == 0) {
        return false;
    }
    out[0] = '\0';
    xSemaphoreTake(s_jobs_lock, portMAX_DELAY);
    job_t *j = job_find_locked(id);
    if (j && (admin || (user && strcmp(j->user, user) == 0))) {
        util_strlcpy(out, state_name(j->state), outlen);
        found = true;
    }
    xSemaphoreGive(s_jobs_lock);
    return found;
}

/* ----------------------------- Receive path ------------------------------- */

static void process_pdu(const char *hex)
{
    pdu_deliver_t d;
    if (pdu_decode_hex(hex, &d) != 0) {
        ALOGW(TAG, "could not decode PDU: %.32s", hex);
        return;
    }
    char ts[24];
    if (d.ts[0]) {
        util_strlcpy(ts, d.ts, sizeof(ts));
    } else {
        util_iso8601_now(ts, sizeof(ts));
    }
    ALOGI(TAG, "Incoming message from %s (%d part(s))", d.from,
          d.concatenated ? d.parts : 1);

    if (d.concatenated && d.parts > 1 && d.parts <= MAX_SMS_PARTS) {
        uint64_t now = util_now_ms();
        asm_entry_t *slot = NULL;
        asm_entry_t *free_slot = NULL;
        for (int i = 0; i < (int)ARRAY_SIZE(s_asm); i++) {
            if (s_asm[i].used && strcmp(s_asm[i].from, d.from) == 0 &&
                s_asm[i].ref == d.ref) {
                slot = &s_asm[i];
                break;
            }
            if (!s_asm[i].used && !free_slot) {
                free_slot = &s_asm[i];
            }
            if (s_asm[i].used && now - s_asm[i].last_ms > 120000) {
                for (int k = 1; k <= s_asm[i].total; k++) free(s_asm[i].seg[k]);
                memset(&s_asm[i], 0, sizeof(s_asm[i]));
                if (!free_slot) {
                    free_slot = &s_asm[i];
                }
            }
        }
        if (!slot) {
            slot = free_slot;
            if (!slot) {
                ALOGW(TAG, "too many partial multipart messages, dropping part");
                return;
            }
            memset(slot, 0, sizeof(*slot));
            slot->used = true;
            slot->ref = d.ref;
            slot->total = d.parts;
            util_strlcpy(slot->from, d.from, sizeof(slot->from));
        }
        slot->last_ms = now;
        if (d.seq >= 1 && d.seq <= slot->total && !slot->seg[d.seq]) {
            slot->seg[d.seq] = util_strdup(d.text);
            if (slot->seg[d.seq]) {
                slot->have++;
            }
        }
        if (slot->have >= slot->total) {
            size_t total = 1;
            for (int k = 1; k <= slot->total; k++) {
                total += slot->seg[k] ? strlen(slot->seg[k]) : 0;
            }
            char *full = calloc(1, total);
            if (full) {
                for (int k = 1; k <= slot->total; k++) {
                    if (slot->seg[k]) {
                        util_strlcat(full, slot->seg[k], total);
                    }
                }
                uint32_t id = inbox_add(d.from, full, ts, slot->total);
                if (id) {
                    forward_on_sms(id);
                }
                free(full);
            }
            for (int k = 1; k <= slot->total; k++) free(slot->seg[k]);
            memset(slot, 0, sizeof(*slot));
        }
        return;
    }

    uint32_t id = inbox_add(d.from, d.text, ts, 1);
    if (id) {
        forward_on_sms(id);
    }
}

static void delete_message(int index)
{
    if (index < 0) {
        return;
    }
    char cmd[32];
    char resp[128];
    snprintf(cmd, sizeof(cmd), "AT+CMGD=%d", index);
    modem_command(cmd, resp, sizeof(resp), 10000);
}

static void process_cmgr_response(int index, const char *resp)
{
    char *copy = util_strdup(resp);
    if (!copy) {
        return;
    }
    bool next_pdu = false;
    char *save = NULL;
    char *line = strtok_r(copy, "\n", &save);
    while (line) {
        size_t n = strlen(line);
        while (n && (line[n - 1] == '\r' || line[n - 1] == ' ')) line[--n] = '\0';
        if (strncmp(line, "+CMGR:", 6) == 0) {
            next_pdu = true;
        } else if (next_pdu && line[0] && isxdigit((unsigned char)line[0])) {
            process_pdu(line);
            next_pdu = false;
        }
        line = strtok_r(NULL, "\n", &save);
    }
    free(copy);
    delete_message(index);
}

static void handle_cmti(int index)
{
    char cmd[32];
    char *resp = malloc(4096);
    if (!resp) {
        return;
    }
    resp[0] = '\0';
    snprintf(cmd, sizeof(cmd), "AT+CMGR=%d", index);
    if (modem_command(cmd, resp, 4096, 20000) == ESP_OK) {
        process_cmgr_response(index, resp);
    }
    free(resp);
}

static void poll_messages(void)
{
    const size_t bufsz = 24576;
    char *resp = malloc(bufsz);
    if (!resp) {
        return;
    }
    resp[0] = '\0';
    if (modem_command("AT+CMGL=4", resp, bufsz, 30000) != ESP_OK) {
        free(resp);
        return;
    }

    int index = -1;
    char *save = NULL;
    char *line = strtok_r(resp, "\n", &save);
    while (line) {
        size_t n = strlen(line);
        while (n && (line[n - 1] == '\r' || line[n - 1] == ' ')) line[--n] = '\0';
        if (strncmp(line, "+CMGL:", 6) == 0) {
            index = atoi(line + 6);
        } else if (index >= 0 && line[0] && isxdigit((unsigned char)line[0])) {
            process_pdu(line);
            delete_message(index);
            index = -1;
        }
        line = strtok_r(NULL, "\n", &save);
    }
    free(resp);
}

static void rx_task(void *arg)
{
    (void)arg;
    uint64_t last_poll = util_now_ms();
    for (;;) {
        rx_item_t item;
        if (xQueueReceive(s_rx_queue, &item, pdMS_TO_TICKS(2000)) == pdTRUE) {
            if (item.pdu[0]) {
                process_pdu(item.pdu);
            } else {
                handle_cmti(item.index);
            }
        }
        if (util_now_ms() - last_poll > 60000 && modem_ready()) {
            last_poll = util_now_ms();
            poll_messages();
        }
    }
}

void sms_rx_submit_pdu(const char *pdu_hex, int index)
{
    if (!s_rx_queue) {
        return;
    }
    rx_item_t item;
    memset(&item, 0, sizeof(item));
    item.index = index;
    if (pdu_hex) {
        util_strlcpy(item.pdu, pdu_hex, sizeof(item.pdu));
    }
    xQueueSend(s_rx_queue, &item, pdMS_TO_TICKS(1000));
}

static void modem_sms_cb(const char *pdu_hex, int index)
{
    sms_rx_submit_pdu(pdu_hex, index);
}

esp_err_t sms_init(void)
{
    s_inbox_lock = xSemaphoreCreateMutex();
    s_jobs_lock = xSemaphoreCreateMutex();
    s_job_queue = xQueueCreate(MAX_JOBS, sizeof(int));
    s_rx_queue = xQueueCreate(16, sizeof(rx_item_t));
    if (!s_inbox_lock || !s_jobs_lock || !s_job_queue || !s_rx_queue) {
        return ESP_ERR_NO_MEM;
    }
    inbox_load();
    ALOGI(TAG, "%d stored message(s)", s_inbox_count);
    modem_set_sms_cb(modem_sms_cb);
    xTaskCreate(job_worker, "smsjob", 8192, NULL, 5, NULL);
    xTaskCreate(rx_task, "smsrx", 8192, NULL, 4, NULL);
    return ESP_OK;
}
