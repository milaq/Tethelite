#pragma once

#include "cJSON.h"
#include "esp_err.h"

esp_err_t forward_init(void);

/* Queue a received inbox message for forwarding.  Only the id is passed; the
 * text is re-read from the inbox when the message is matched, which keeps the
 * inbound queue tiny (internal DRAM). */
void forward_on_sms(uint32_t inbox_id);

/* Terminal result of one delivery attempt (SMS job or email worker).
 * `seq` identifies the forwarding round so a stale callback cannot update a
 * newer round for the same message. */
void forward_delivery_done(uint32_t inbox_id, uint16_t seq,
                           const char *rule_id, bool ok);

void forward_status_json(cJSON *out);
