#pragma once

#include <stddef.h>

#include "esp_err.h"

#include "config_model.h"

esp_err_t store_init(void);

void store_lock(void);
void store_unlock(void);
app_config_t *store_config(void);
esp_err_t store_save_config(void);
esp_err_t store_replace_config(const app_config_t *cfg);
void store_config_snapshot(app_config_t *out);

esp_err_t store_request_factory_reset(void);
esp_err_t store_cancel_factory_reset(void);

esp_err_t store_nvs_get_str(const char *key, char *out, size_t *len);
esp_err_t store_nvs_set_str(const char *key, const char *val);
esp_err_t store_nvs_get_blob(const char *key, void *out, size_t *len);
esp_err_t store_nvs_set_blob(const char *key, const void *data, size_t len);
esp_err_t store_nvs_get_alloc(const char *key, char **out, size_t *len);
esp_err_t store_nvs_erase(const char *key);

esp_err_t store_mac_hostname(char *out, size_t len);
