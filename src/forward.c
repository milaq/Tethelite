#include "forward.h"

#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_memory_utils.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

#include "app_log.h"
#include "config.h"
#include "mailer.h"
#include "modem.h"
#include "net.h"
#include "sms.h"
#include "store.h"
#include "util.h"

static const char *TAG = "fwd";

#define FWD_RETRY_ID_LEN 16

/* One received message, rebuilt from the inbox when it is processed.  Only the
 * single forward task touches this buffer, so one instance is enough. */
typedef struct {
    uint32_t id;
    char from[32];
    char ts[24];
    char text[MAX_SMS_TEXT_LEN + 1];
} fwd_msg_t;

/* Inbound notification: just the inbox id.  Keeping the text out of the queue
 * turns an 8 x ~4 KB internal-DRAM queue into a few dozen bytes. */
typedef struct {
    uint32_t inbox_id;
} fwd_evt_t;

/* One inbox message's forwarding round(s).  RAM-only: a reboot simply stops
 * any outstanding retries.  All fields are protected by s_lock. */
typedef struct {
    bool used;
    uint32_t inbox_id;
    uint16_t seq;               /* round generation, checked by callbacks */
    uint8_t outstanding;        /* deliveries reserved but not terminal */
    bool open;                  /* dispatch loop still running */
    bool any_ok;                /* sticky success across retry rounds */
    uint8_t failed_count;       /* retryable failures this round */
    uint8_t dropped;            /* rules vanished/disabled this round */
    char failed[MAX_FORWARD_RULES][FWD_RETRY_ID_LEN];
    uint64_t first_fail_ms;     /* window origin */
    uint64_t next_ms;           /* 0 = no retry scheduled */
    bool retrying;              /* yellow pill */
} fwd_job_t;

/* Email delivery request.  The payload is expanded in the forward task so the
 * mail worker cannot race a rule edit; the worker owns and frees the strings. */
typedef struct {
    uint32_t inbox_id;
    uint16_t seq;
    char rule_id[FWD_RETRY_ID_LEN];
    char address[128];
    char *subject;
    char *body;
} fwd_mail_t;

typedef struct {
    char *buf;
    size_t len;
    size_t cap;
} sbuf_t;

static QueueHandle_t s_queue;
static QueueHandle_t s_mail_q;
static SemaphoreHandle_t s_lock;
static fwd_job_t *s_jobs;
static fwd_msg_t *s_msg;

/* Expand into PSRAM when possible: a 4 KB message body would otherwise
 * occupy internal DRAM for the lifetime of the delivery request (and again
 * for the email copy).  free() releases either kind of block. */
static bool sbuf_reserve(sbuf_t *b, size_t need)
{
    if (need <= b->cap) {
        return true;
    }
    size_t cap = b->cap ? b->cap : 512;
    while (cap < need) {
        cap *= 2;
    }
    char *nb;
    if (b->buf && !esp_ptr_external_ram(b->buf)) {
        /* Already on the internal heap (no PSRAM, or fallback): keep it there. */
        nb = realloc(b->buf, cap);
    } else {
        nb = heap_caps_realloc(b->buf, cap, MALLOC_CAP_SPIRAM);
        if (!nb) {
            nb = realloc(b->buf, cap);
        }
    }
    if (!nb) {
        return false;
    }
    b->buf = nb;
    b->cap = cap;
    return true;
}

static bool sbuf_append(sbuf_t *b, const char *s)
{
    size_t n = strlen(s);
    if (!sbuf_reserve(b, b->len + n + 1)) {
        return false;
    }
    memcpy(b->buf + b->len, s, n + 1);
    b->len += n;
    return true;
}

static char *template_expand(const char *tpl, const fwd_msg_t *m)
{
    sbuf_t b = { 0 };
    if (!sbuf_append(&b, "")) {
        return NULL;
    }
    const char *p = tpl;
    while (*p) {
        const char *open = strchr(p, '{');
        if (!open) {
            if (!sbuf_append(&b, p)) {
                free(b.buf);
                return NULL;
            }
            break;
        }
        if ((size_t)(open - p) > 0) {
            char *chunk = strndup(p, (size_t)(open - p));
            if (!chunk) {
                free(b.buf);
                return NULL;
            }
            bool ok = sbuf_append(&b, chunk);
            free(chunk);
            if (!ok) {
                free(b.buf);
                return NULL;
            }
        }
        const char *close = strchr(open, '}');
        if (!close) {
            if (!sbuf_append(&b, open)) {
                free(b.buf);
                return NULL;
            }
            break;
        }
        size_t tl = (size_t)(close - open - 1);
        const char *val = NULL;
        char idbuf[16];
        char tbuf[32];
        if (tl == 4 && strncmp(open + 1, "from", 4) == 0) {
            val = m->from;
        } else if (tl == 4 && strncmp(open + 1, "text", 4) == 0) {
            val = m->text;
        } else if (tl == 2 && strncmp(open + 1, "ts", 2) == 0) {
            val = m->ts;
        } else if (tl == 4 && strncmp(open + 1, "time", 4) == 0) {
            /* {ts} stays raw UTC ISO; {time} is the same instant in a more
             * readable form (see util_pretty_utc). */
            util_pretty_utc(m->ts, tbuf, sizeof(tbuf));
            val = tbuf;
        } else if (tl == 8 && strncmp(open + 1, "hostname", 8) == 0) {
            val = net_hostname();
        } else if (tl == 2 && strncmp(open + 1, "id", 2) == 0) {
            snprintf(idbuf, sizeof(idbuf), "%u", (unsigned)m->id);
            val = idbuf;
        }
        if (val) {
            if (!sbuf_append(&b, val)) {
                free(b.buf);
                return NULL;
            }
        } else {
            char *tok = strndup(open, (size_t)(close - open + 1));
            if (!tok) {
                free(b.buf);
                return NULL;
            }
            bool ok = sbuf_append(&b, tok);
            free(tok);
            if (!ok) {
                free(b.buf);
                return NULL;
            }
        }
        p = close + 1;
    }
    return b.buf;
}

static bool contains_ci(const char *hay, const char *needle)
{
    size_t nl = strlen(needle);
    if (nl == 0) {
        return true;
    }
    for (const char *p = hay; *p; p++) {
        if (strncasecmp(p, needle, nl) == 0) {
            return true;
        }
    }
    return false;
}

static bool from_matches(const char *pattern, const char *from)
{
    if (!pattern[0]) {
        return true;
    }
    char np[24], nf[24];
    if (!util_normalize_phone(pattern, np, sizeof(np)) ||
        !util_normalize_phone(from, nf, sizeof(nf))) {
        return contains_ci(from, pattern);
    }
    const char *pd = strchr(np, '+');
    if (pd) pd++; else pd = np;
    const char *fd = strchr(nf, '+');
    if (fd) fd++; else fd = nf;
    return strstr(fd, pd) != NULL;
}

static bool rule_matches(const forward_rule_t *r, const fwd_msg_t *m)
{
    if (!r->enabled) {
        return false;
    }
    if (!from_matches(r->match_from, m->from)) {
        return false;
    }
    if (r->match_text[0] && !contains_ci(m->text, r->match_text)) {
        return false;
    }
    return true;
}

static const char *default_body(const forward_rule_t *r)
{
    return strcmp(r->target, "sms") == 0 ? "{from}: {text}"
                                         : "SMS from {from} at {time}:\n{text}";
}

static const char *default_subject(const forward_rule_t *r)
{
    (void)r;
    return "SMS from {from}";
}

/* ------------------------- tracker (all under s_lock) --------------------- */

static fwd_job_t *fwd_find_locked(uint32_t inbox_id)
{
    for (int i = 0; i < FWD_RETRY_MAX_JOBS; i++) {
        if (s_jobs[i].used && s_jobs[i].inbox_id == inbox_id) {
            return &s_jobs[i];
        }
    }
    return NULL;
}

static void fwd_finalize_final_locked(fwd_job_t *j)
{
    uint32_t id = j->inbox_id;
    bool any_ok = j->any_ok;
    char c;
    if (sms_inbox_get_text(id, &c, 1)) {
        sms_inbox_set_forward_retrying(id, false);
        sms_inbox_set_forward_state(id, any_ok ? 4 : 3);
        ALOGI(TAG, "message %u forwarding finished: %s", (unsigned)id,
              any_ok ? "partial" : "failed");
    }
    memset(j, 0, sizeof(*j));
}

/* A round finished.  Decide between "done", "schedule a retry" and "give up". */
static void fwd_finalize_locked(fwd_job_t *j)
{
    uint32_t id = j->inbox_id;
    char c;
    if (!sms_inbox_get_text(id, &c, 1)) {
        /* Deleted or evicted while a delivery was in flight. */
        memset(j, 0, sizeof(*j));
        return;
    }

    if (j->failed_count == 0) {
        if (j->dropped > 0) {
            /* Some matched rules disappeared; nothing to retry. */
            fwd_finalize_final_locked(j);
            return;
        }
        sms_inbox_set_forward_retrying(id, false);
        store_lock();
        bool del = store_config()->delete_after_forward;
        store_unlock();
        if (del) {
            sms_inbox_delete(id);
            ALOGI(TAG, "message %u forwarded and deleted", (unsigned)id);
        } else {
            sms_inbox_set_forward_state(id, 2);
            ALOGI(TAG, "message %u forwarded", (unsigned)id);
        }
        memset(j, 0, sizeof(*j));
        return;
    }

    store_lock();
    bool enabled = store_config()->forward_retry_enabled;
    uint32_t window = store_config()->forward_retry_window_s;
    uint32_t interval = store_config()->forward_retry_interval_s;
    store_unlock();

    uint64_t now = util_now_ms();
    if (j->first_fail_ms == 0) {
        j->first_fail_ms = now;
    }
    uint64_t deadline = j->first_fail_ms + (uint64_t)window * 1000ULL;
    if (enabled && now < deadline) {
        if (interval == 0) {
            /* Defensive only; config validation enforces the real minimum. */
            interval = FWD_RETRY_INTERVAL_MIN_S;
        }
        uint64_t next = now + (uint64_t)interval * 1000ULL;
        if (next > deadline) {
            next = deadline;
        }
        j->next_ms = next;
        j->retrying = true;
        sms_inbox_set_forward_state(id, j->any_ok ? 4 : 3);
        sms_inbox_set_forward_retrying(id, true);
        ALOGI(TAG, "message %u: %u failed rule(s) queued for retry (window %u s)",
              (unsigned)id, (unsigned)j->failed_count, (unsigned)window);
        return;
    }
    fwd_finalize_final_locked(j);
}

static void fwd_record_failure_locked(fwd_job_t *j, const char *rule_id)
{
    if (j->failed_count < MAX_FORWARD_RULES && rule_id && rule_id[0]) {
        util_strlcpy(j->failed[j->failed_count++], rule_id, FWD_RETRY_ID_LEN);
    }
    if (j->first_fail_ms == 0) {
        j->first_fail_ms = util_now_ms();
    }
}

/* A delivery (sync submit failure or async completion) reached a terminal
 * state.  `ok=false` means the rule is retryable. */
static void fwd_settle(uint32_t inbox_id, uint16_t seq, const char *rule_id, bool ok)
{
    xSemaphoreTake(s_lock, portMAX_DELAY);
    fwd_job_t *j = fwd_find_locked(inbox_id);
    if (j && j->seq == seq) {
        if (j->outstanding > 0) {
            j->outstanding--;
        }
        if (ok) {
            j->any_ok = true;
        } else {
            fwd_record_failure_locked(j, rule_id);
        }
        if (!j->open && j->outstanding == 0) {
            fwd_finalize_locked(j);
        }
    }
    xSemaphoreGive(s_lock);
}

void forward_delivery_done(uint32_t inbox_id, uint16_t seq, const char *rule_id, bool ok)
{
    if (!s_lock) {
        return;
    }
    fwd_settle(inbox_id, seq, rule_id, ok);
}

/* A matched rule no longer exists or was disabled before dispatch.  It counts
 * as not delivered but is not retried. */
static void fwd_note_dropped(uint32_t inbox_id, uint16_t seq)
{
    xSemaphoreTake(s_lock, portMAX_DELAY);
    fwd_job_t *j = fwd_find_locked(inbox_id);
    if (j && j->seq == seq) {
        if (j->dropped < 255) {
            j->dropped++;
        }
        if (!j->open && j->outstanding == 0) {
            fwd_finalize_locked(j);
        }
    }
    xSemaphoreGive(s_lock);
}

static bool fwd_job_start(uint32_t inbox_id, uint16_t *seq)
{
    bool ok = false;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    fwd_job_t *j = fwd_find_locked(inbox_id);
    if (!j) {
        for (int i = 0; i < FWD_RETRY_MAX_JOBS; i++) {
            if (!s_jobs[i].used) {
                j = &s_jobs[i];
                break;
            }
        }
    }
    if (!j) {
        /* Table full: give up the oldest idle retry rather than refusing to
         * forward a new message.  Its inbox state is finalised as failed or
         * partial, so nothing points at the discarded entry. */
        fwd_job_t *oldest = NULL;
        uint64_t oldest_ms = UINT64_MAX;
        for (int i = 0; i < FWD_RETRY_MAX_JOBS; i++) {
            fwd_job_t *c = &s_jobs[i];
            if (!c->used || c->open || c->outstanding > 0) {
                continue;
            }
            if (c->first_fail_ms < oldest_ms) {
                oldest_ms = c->first_fail_ms;
                oldest = c;
            }
        }
        if (oldest) {
            ALOGW(TAG, "tracker full, dropping retry for message %u",
                  (unsigned)oldest->inbox_id);
            fwd_finalize_final_locked(oldest);
            j = oldest;
        }
    }
    if (j) {
        memset(j, 0, sizeof(*j));
        j->used = true;
        j->inbox_id = inbox_id;
        j->seq = 1;
        j->open = true;
        *seq = j->seq;
        ok = true;
    }
    xSemaphoreGive(s_lock);
    return ok;
}

static bool fwd_reserve(uint32_t inbox_id, uint16_t seq)
{
    bool ok = false;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    fwd_job_t *j = fwd_find_locked(inbox_id);
    if (j && j->seq == seq && j->outstanding < 255) {
        j->outstanding++;
        ok = true;
    }
    xSemaphoreGive(s_lock);
    return ok;
}

static void fwd_close_round(uint32_t inbox_id, uint16_t seq)
{
    xSemaphoreTake(s_lock, portMAX_DELAY);
    fwd_job_t *j = fwd_find_locked(inbox_id);
    if (j && j->seq == seq) {
        j->open = false;
        if (j->outstanding == 0) {
            fwd_finalize_locked(j);
        }
    }
    xSemaphoreGive(s_lock);
}

/* ------------------------------ dispatching ------------------------------ */

static bool rule_lookup(const char *id, forward_rule_t *out)
{
    bool found = false;
    store_lock();
    app_config_t *cfg = store_config();
    for (int i = 0; i < cfg->rule_count; i++) {
        if (strcmp(cfg->rules[i].id, id) == 0) {
            *out = cfg->rules[i];
            found = out->enabled;
            break;
        }
    }
    store_unlock();
    return found;
}

static void dispatch_sms(const char *rule_id, const forward_rule_t *rule,
                         fwd_msg_t *m, uint16_t seq)
{
    char *body = template_expand(rule->body[0] ? rule->body : default_body(rule), m);
    if (!body) {
        fwd_settle(m->id, seq, rule_id, false);
        return;
    }

    sms_forward_tag_t tag;
    tag.inbox_id = m->id;
    tag.seq = seq;
    util_strlcpy(tag.rule_id, rule_id, sizeof(tag.rule_id));

    char job[16];
    char err[128];
    esp_err_t e = sms_submit_tagged("__forward__", rule->address, body, true,
                                    &tag, job, sizeof(job), err, sizeof(err));
    free(body);
    if (e == ESP_OK) {
        ALOGI(TAG, "message %u queued SMS forward to %s (job %s)",
              (unsigned)m->id, rule->address, job);
    } else {
        ALOGW(TAG, "message %u forward SMS to %s failed: %s",
              (unsigned)m->id, rule->address, err);
        fwd_settle(m->id, seq, rule_id, false);
    }
}

static void dispatch_email(const char *rule_id, const forward_rule_t *rule,
                           fwd_msg_t *m, uint16_t seq)
{
    char *body = template_expand(rule->body[0] ? rule->body : default_body(rule), m);
    char *subject = template_expand(rule->subject[0] ? rule->subject : default_subject(rule), m);
    if (!body || !subject) {
        free(body);
        free(subject);
        fwd_settle(m->id, seq, rule_id, false);
        return;
    }

    fwd_mail_t req;
    memset(&req, 0, sizeof(req));
    req.inbox_id = m->id;
    req.seq = seq;
    util_strlcpy(req.rule_id, rule_id, sizeof(req.rule_id));
    util_strlcpy(req.address, rule->address, sizeof(req.address));
    req.subject = subject;
    req.body = body;

    if (xQueueSend(s_mail_q, &req, 0) != pdTRUE) {
        free(subject);
        free(body);
        ALOGW(TAG, "message %u email queue full", (unsigned)m->id);
        fwd_settle(m->id, seq, rule_id, false);
        return;
    }
    ALOGI(TAG, "message %u queued email forward to %s", (unsigned)m->id, rule->address);
}

static void dispatch_rule(const char *rule_id, fwd_msg_t *m, uint16_t seq)
{
    forward_rule_t rule;
    if (!rule_lookup(rule_id, &rule)) {
        ALOGI(TAG, "message %u: rule %s inactive, dropped", (unsigned)m->id, rule_id);
        fwd_note_dropped(m->id, seq);
        return;
    }
    if (!fwd_reserve(m->id, seq)) {
        ALOGW(TAG, "message %u: forwarding tracker full", (unsigned)m->id);
        fwd_note_dropped(m->id, seq);
        return;
    }
    if (strcmp(rule.target, "sms") == 0) {
        dispatch_sms(rule_id, &rule, m, seq);
    } else {
        dispatch_email(rule_id, &rule, m, seq);
    }
}

static void process_event(const fwd_evt_t *ev)
{
    fwd_msg_t *m = s_msg;
    if (!sms_inbox_copy(ev->inbox_id, m->from, sizeof(m->from), m->ts, sizeof(m->ts),
                        m->text, sizeof(m->text))) {
        ALOGI(TAG, "message %u deleted before forwarding", (unsigned)ev->inbox_id);
        return;
    }
    m->id = ev->inbox_id;

    char own[24];
    modem_own_number_copy(own, sizeof(own));
    if (own[0] && util_phone_equal(m->from, own)) {
        ALOGI(TAG, "not forwarding SMS from own number");
        return;
    }

    char ids[MAX_FORWARD_RULES][FWD_RETRY_ID_LEN];
    int matched = 0;
    store_lock();
    app_config_t *cfg = store_config();
    for (int i = 0; i < cfg->rule_count && matched < MAX_FORWARD_RULES; i++) {
        if (rule_matches(&cfg->rules[i], m)) {
            util_strlcpy(ids[matched], cfg->rules[i].id, sizeof(ids[matched]));
            matched++;
        }
    }
    store_unlock();

    if (matched == 0) {
        return;
    }

    uint16_t seq;
    if (!fwd_job_start(m->id, &seq)) {
        ALOGW(TAG, "message %u: forwarding tracker full, not forwarded",
              (unsigned)m->id);
        return;
    }
    for (int i = 0; i < matched; i++) {
        dispatch_rule(ids[i], m, seq);
    }
    fwd_close_round(m->id, seq);
    ALOGI(TAG, "message %u forwarding started: %d rule(s)", (unsigned)m->id, matched);
}

/* -------------------------------- retries -------------------------------- */

static void retry_process_due(void)
{
    uint64_t now = util_now_ms();
    uint32_t id = 0;
    uint16_t seq = 0;
    char ids[MAX_FORWARD_RULES][FWD_RETRY_ID_LEN];
    int n = 0;
    bool attempt = false;

    xSemaphoreTake(s_lock, portMAX_DELAY);
    for (int i = 0; i < FWD_RETRY_MAX_JOBS; i++) {
        fwd_job_t *j = &s_jobs[i];
        if (!j->used || j->open || j->outstanding > 0) {
            continue;
        }
        if (j->next_ms == 0 || now < j->next_ms) {
            continue;
        }

        store_lock();
        bool enabled = store_config()->forward_retry_enabled;
        store_unlock();
        if (!enabled) {
            /* Disabled while a retry was pending. */
            fwd_finalize_final_locked(j);
            continue;
        }

        id = j->inbox_id;
        n = j->failed_count;
        for (int k = 0; k < n && k < MAX_FORWARD_RULES; k++) {
            util_strlcpy(ids[k], j->failed[k], sizeof(ids[k]));
        }
        j->seq++;
        if (j->seq == 0) {
            j->seq = 1;
        }
        j->outstanding = 0;
        j->failed_count = 0;
        j->dropped = 0;
        j->open = true;
        j->next_ms = 0;
        seq = j->seq;
        attempt = true;
        break;
    }
    xSemaphoreGive(s_lock);

    if (!attempt || !id) {
        return;
    }
    if (n == 0) {
        fwd_close_round(id, seq);
        return;
    }

    fwd_msg_t *m = s_msg;
    if (!sms_inbox_copy(id, m->from, sizeof(m->from), m->ts, sizeof(m->ts),
                        m->text, sizeof(m->text))) {
        ALOGI(TAG, "message %u deleted; retry cancelled", (unsigned)id);
        xSemaphoreTake(s_lock, portMAX_DELAY);
        fwd_job_t *j = fwd_find_locked(id);
        if (j && j->seq == seq) {
            memset(j, 0, sizeof(*j));
        }
        xSemaphoreGive(s_lock);
        return;
    }
    m->id = id;

    for (int k = 0; k < n; k++) {
        dispatch_rule(ids[k], m, seq);
    }
    fwd_close_round(id, seq);
    ALOGI(TAG, "message %u retry round: %d rule(s)", (unsigned)id, n);
}

/* ------------------------------- workers --------------------------------- */

static void mail_worker(void *arg)
{
    (void)arg;
    for (;;) {
        fwd_mail_t req;
        if (xQueueReceive(s_mail_q, &req, portMAX_DELAY) != pdTRUE) {
            continue;
        }
        char err[160];
        esp_err_t e = mailer_send(req.address, req.subject ? req.subject : "",
                                  req.body ? req.body : "", err, sizeof(err));
        free(req.subject);
        free(req.body);
        if (e == ESP_OK) {
            ALOGI(TAG, "message %u forwarded via email to %s",
                  (unsigned)req.inbox_id, req.address);
        } else {
            ALOGW(TAG, "message %u email forward to %s failed: %s",
                  (unsigned)req.inbox_id, req.address, err);
        }
        forward_delivery_done(req.inbox_id, req.seq, req.rule_id, e == ESP_OK);
    }
}

static void forward_task(void *arg)
{
    (void)arg;
    for (;;) {
        fwd_evt_t ev;
        if (xQueueReceive(s_queue, &ev, pdMS_TO_TICKS(1000)) == pdTRUE) {
            process_event(&ev);
            continue;
        }
        retry_process_due();
    }
}

esp_err_t forward_init(void)
{
    /* The tracker (~10 KB) and the per-message buffer (~4 KB) stay out of
     * internal DRAM like the config blob. */
    s_jobs = heap_caps_calloc(FWD_RETRY_MAX_JOBS, sizeof(*s_jobs), MALLOC_CAP_SPIRAM);
    if (!s_jobs) {
        s_jobs = calloc(FWD_RETRY_MAX_JOBS, sizeof(*s_jobs));
    }
    s_msg = heap_caps_calloc(1, sizeof(*s_msg), MALLOC_CAP_SPIRAM);
    if (!s_msg) {
        s_msg = calloc(1, sizeof(*s_msg));
    }
    if (!s_jobs || !s_msg) {
        return ESP_ERR_NO_MEM;
    }

    s_lock = xSemaphoreCreateMutex();
    s_queue = xQueueCreate(FWD_INBOUND_QUEUE, sizeof(fwd_evt_t));
    s_mail_q = xQueueCreate(FWD_MAIL_QUEUE_LEN, sizeof(fwd_mail_t));
    if (!s_lock || !s_queue || !s_mail_q) {
        return ESP_ERR_NO_MEM;
    }

    if (xTaskCreate(forward_task, "fwd", 8192, NULL, 3, NULL) != pdPASS) {
        return ESP_ERR_NO_MEM;
    }
    /* SMTP/TLS work happens here, off the inbound-matching task. */
    if (xTaskCreate(mail_worker, "fwdmail", 24576, NULL, 3, NULL) != pdPASS) {
        return ESP_ERR_NO_MEM;
    }
    return ESP_OK;
}

void forward_on_sms(uint32_t inbox_id)
{
    if (!s_queue) {
        return;
    }
    fwd_evt_t ev = { .inbox_id = inbox_id };
    if (xQueueSend(s_queue, &ev, pdMS_TO_TICKS(1000)) != pdTRUE) {
        ALOGW(TAG, "forward queue full, dropping message %u", (unsigned)inbox_id);
    }
}

void forward_status_json(cJSON *out)
{
    store_lock();
    app_config_t *cfg = store_config();
    int enabled = 0;
    for (int i = 0; i < cfg->rule_count; i++) {
        if (cfg->rules[i].enabled) {
            enabled++;
        }
    }
    cJSON_AddNumberToObject(out, "rules", cfg->rule_count);
    cJSON_AddNumberToObject(out, "enabled", enabled);
    cJSON_AddBoolToObject(out, "deleteAfter", cfg->delete_after_forward);
    cJSON_AddBoolToObject(out, "retryEnabled", cfg->forward_retry_enabled);
    store_unlock();
}
