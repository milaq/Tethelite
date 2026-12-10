#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "cJSON.h"
#include "esp_err.h"

#define SMS_JOB_QUEUED   "QUEUED"
#define SMS_JOB_SENDING  "SENDING"
#define SMS_JOB_SENT     "SENT"
#define SMS_JOB_FAILED   "FAILED"
#define SMS_JOB_REJECTED "REJECTED"
#define SMS_JOB_ERR      "ERR"

esp_err_t sms_init(void);

/* Optional completion tag for a system (forwarded) SMS.  When set, job_worker
 * reports the real terminal result through forward_delivery_done(), so the
 * forwarder can distinguish "queued" from "sent". */
typedef struct {
    uint32_t inbox_id;
    uint16_t seq;
    char rule_id[16];
} sms_forward_tag_t;

esp_err_t sms_submit_tagged(const char *user, const char *to, const char *text,
                            bool system, const sms_forward_tag_t *tag,
                            char *job_id, size_t job_id_len,
                            char *err, size_t errlen);

/* Submit an SMS. Returns ESP_OK and fills job_id when the job was accepted.
 * `system` jobs (forwarded messages) bypass quota but are rate limited. */
esp_err_t sms_submit(const char *user, const char *to, const char *text,
                     bool system, char *job_id, size_t job_id_len,
                     char *err, size_t errlen);

cJSON *sms_job_json(const char *id, const char *user, bool admin);
bool sms_job_state_text(const char *id, const char *user, bool admin,
                        char *out, size_t outlen);

/* Received messages */
int sms_inbox_count(void);
uint32_t sms_inbox_rev(void);
/* Streams {"count":N,"rev":R,"messages":[...]} through write_fn one message at
 * a time, so the whole inbox never has to exist as a cJSON tree in RAM.  The
 * lock is held only while one record is copied.  Returns false if the writer
 * fails or memory runs out. */
typedef bool (*sms_inbox_write_fn)(const char *data, size_t len, void *ctx);
bool sms_inbox_emit_json(sms_inbox_write_fn write_fn, void *ctx);

/* Persist a deferred forward-state change; called from the periodic task. */
void sms_inbox_periodic(void);

esp_err_t sms_inbox_delete(uint32_t id);
void sms_inbox_clear(void);
bool sms_inbox_get_text(uint32_t id, char *out, size_t outlen);
bool sms_inbox_copy(uint32_t id, char *from, size_t fromlen,
                    char *ts, size_t tslen, char *text, size_t textlen);
uint32_t sms_inbox_last_id(void);

/* Called by the forwarder after delivery attempts. */
void sms_inbox_set_forward_state(uint32_t id, int state);
/* Transient, RAM-only marker; not persisted across reboot. */
void sms_inbox_set_forward_retrying(uint32_t id, bool retrying);

/* Internal: called by the modem callback and the poller. */
void sms_rx_submit_pdu(const char *pdu_hex, int index);
