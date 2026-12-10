#pragma once

#include "cJSON.h"
#include "esp_err.h"

/* Tracks outgoing SMS parts for informational carrier-billing purposes.  This
 * is not a quota: it never rejects a send. */

esp_err_t billing_init(void);
void billing_record_sent(int parts);
void billing_status_json(cJSON *out);
