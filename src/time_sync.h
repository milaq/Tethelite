#pragma once

#include <stdbool.h>

#include "cJSON.h"
#include "esp_err.h"

esp_err_t time_sync_init(void);
esp_err_t time_sync_apply_config(void);
bool time_sync_synced(void);
void time_sync_status_json(cJSON *out);
