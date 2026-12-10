#include "store.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cJSON.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_memory_utils.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "nvs.h"
#include "nvs_flash.h"

#include "app_log.h"
#include "util.h"

static const char *TAG = "store";
static const char *NVS_NS = "smsgw";
static const char *KEY_CFG = "cfg";
static const char *KEY_FACTORY = "factory_reset";

static nvs_handle_t s_nvs;
static SemaphoreHandle_t s_mutex;
/* app_config_t is ~30 KB.  Keeping it in internal DRAM starves the heap on
 * this board, so back it with PSRAM when available.  A pointer keeps the
 * public store_config() API unchanged. */
static app_config_t *s_cfg;
static bool s_ready;

esp_err_t store_init(void)
{
    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_LOGW(TAG, "erasing NVS and retrying init");
        ESP_ERROR_CHECK(nvs_flash_erase());
        err = nvs_flash_init();
    }
    if (err != ESP_OK) {
        return err;
    }
    err = nvs_open(NVS_NS, NVS_READWRITE, &s_nvs);
    if (err != ESP_OK) {
        return err;
    }
    char factory[8] = { 0 };
    size_t factory_len = sizeof(factory);
    if (nvs_get_str(s_nvs, KEY_FACTORY, factory, &factory_len) == ESP_OK &&
        strcmp(factory, "1") == 0) {
        ESP_LOGW(TAG, "factory reset: erasing NVS");
        nvs_close(s_nvs);
        err = nvs_flash_erase();
        if (err != ESP_OK) {
            ESP_LOGE(TAG, "factory reset: erase failed: %s", esp_err_to_name(err));
            return err;
        }
        err = nvs_flash_init();
        if (err != ESP_OK) {
            ESP_LOGE(TAG, "factory reset: init after erase failed: %s", esp_err_to_name(err));
            return err;
        }
        err = nvs_open(NVS_NS, NVS_READWRITE, &s_nvs);
        if (err != ESP_OK) {
            ESP_LOGE(TAG, "factory reset: reopen failed: %s", esp_err_to_name(err));
            return err;
        }
        ALOGI(TAG, "factory reset complete; NVS erased");
    }
    if (!s_mutex) {
        s_mutex = xSemaphoreCreateRecursiveMutex();
    }
    if (!s_cfg) {
        s_cfg = heap_caps_calloc(1, sizeof(*s_cfg), MALLOC_CAP_SPIRAM);
        if (!s_cfg) {
            s_cfg = calloc(1, sizeof(*s_cfg));
        }
        if (!s_cfg) {
            return ESP_ERR_NO_MEM;
        }
        ALOGI(TAG, "config storage: %s (%u bytes)",
              esp_ptr_external_ram(s_cfg) ? "PSRAM" : "internal",
              (unsigned)sizeof(*s_cfg));
    }

    char hostname[64];
    store_mac_hostname(hostname, sizeof(hostname));

    size_t len = 0;
    bool loaded = false;
    if (nvs_get_blob(s_nvs, KEY_CFG, NULL, &len) == ESP_OK && len > 0) {
        char *buf = malloc(len + 1);
        if (buf) {
            if (nvs_get_blob(s_nvs, KEY_CFG, buf, &len) == ESP_OK) {
                buf[len] = '\0';
                cJSON *root = cJSON_Parse(buf);
                if (root) {
                    /* app_config_t is ~30 KB (forward rules + SMTP CA PEM), far
                     * larger than any task stack. Keep it off the stack. */
                    app_config_t *tmp = malloc(sizeof(*tmp));
                    char err[128];
                    if (tmp) {
                        config_defaults(tmp, hostname);
                        if (config_from_json(tmp, root, err, sizeof(err))) {
                            *s_cfg = *tmp;
                            loaded = true;
                        } else {
                            ESP_LOGW(TAG, "stored config invalid (%s), using defaults", err);
                        }
                        free(tmp);
                    }
                    cJSON_Delete(root);
                }
            }
            free(buf);
        }
    }
    if (!loaded) {
        config_defaults(s_cfg, hostname);
        s_ready = true;
        esp_err_t se = store_save_config();
        if (se != ESP_OK) {
            ESP_LOGE(TAG, "could not save default config: %s", esp_err_to_name(se));
        }
    }
    s_ready = true;
    ALOGI(TAG, "config loaded, hostname=%s", s_cfg->hostname);
    return ESP_OK;
}

void store_lock(void)
{
    if (s_mutex) {
        xSemaphoreTakeRecursive(s_mutex, portMAX_DELAY);
    }
}

void store_unlock(void)
{
    if (s_mutex) {
        xSemaphoreGiveRecursive(s_mutex);
    }
}

app_config_t *store_config(void)
{
    return s_cfg;
}

void store_config_snapshot(app_config_t *out)
{
    store_lock();
    *out = *s_cfg;
    store_unlock();
}

static esp_err_t save_config_blob(const app_config_t *cfg)
{
    cJSON *root = cJSON_CreateObject();
    if (!root) {
        return ESP_ERR_NO_MEM;
    }
    config_to_json(cfg, root, false);
    char *text = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    if (!text) {
        return ESP_ERR_NO_MEM;
    }
    esp_err_t err = nvs_set_blob(s_nvs, KEY_CFG, text, strlen(text));
    if (err == ESP_OK) {
        err = nvs_commit(s_nvs);
    }
    free(text);
    return err;
}

/* Persist cfg and, only if the write succeeded, make it the live config.
 * Keeping the two steps under one lock means a reported success always means
 * "saved and applied", and a failed write leaves the live config untouched. */
esp_err_t store_replace_config(const app_config_t *cfg)
{
    if (!s_ready || !cfg) {
        return ESP_ERR_INVALID_STATE;
    }
    store_lock();
    esp_err_t err = save_config_blob(cfg);
    if (err == ESP_OK) {
        *s_cfg = *cfg;
    }
    store_unlock();
    return err;
}

esp_err_t store_save_config(void)
{
    if (!s_ready) {
        return ESP_ERR_INVALID_STATE;
    }
    store_lock();
    esp_err_t err = save_config_blob(s_cfg);
    store_unlock();
    return err;
}

esp_err_t store_nvs_get_str(const char *key, char *out, size_t *len)
{
    return nvs_get_str(s_nvs, key, out, len);
}

esp_err_t store_nvs_set_str(const char *key, const char *val)
{
    esp_err_t err = nvs_set_str(s_nvs, key, val);
    if (err == ESP_OK) {
        err = nvs_commit(s_nvs);
    }
    return err;
}

esp_err_t store_nvs_get_blob(const char *key, void *out, size_t *len)
{
    return nvs_get_blob(s_nvs, key, out, len);
}

esp_err_t store_nvs_set_blob(const char *key, const void *data, size_t len)
{
    esp_err_t err = nvs_set_blob(s_nvs, key, data, len);
    if (err == ESP_OK) {
        err = nvs_commit(s_nvs);
    }
    return err;
}

esp_err_t store_nvs_erase(const char *key)
{
    esp_err_t err = nvs_erase_key(s_nvs, key);
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        return ESP_OK;
    }
    if (err == ESP_OK) {
        err = nvs_commit(s_nvs);
    }
    return err;
}

esp_err_t store_request_factory_reset(void)
{
    return store_nvs_set_str(KEY_FACTORY, "1");
}

esp_err_t store_cancel_factory_reset(void)
{
    return store_nvs_erase(KEY_FACTORY);
}

esp_err_t store_nvs_get_alloc(const char *key, char **out, size_t *len)
{
    size_t need = 0;
    esp_err_t err = nvs_get_blob(s_nvs, key, NULL, &need);
    if (err != ESP_OK) {
        return err;
    }
    char *buf = malloc(need + 1);
    if (!buf) {
        return ESP_ERR_NO_MEM;
    }
    err = nvs_get_blob(s_nvs, key, buf, &need);
    if (err != ESP_OK) {
        free(buf);
        return err;
    }
    buf[need] = '\0';
    *out = buf;
    if (len) {
        *len = need;
    }
    return ESP_OK;
}

esp_err_t store_mac_hostname(char *out, size_t len)
{
    uint8_t mac[6] = { 0 };
    if (esp_read_mac(mac, ESP_MAC_BASE) != ESP_OK) {
        snprintf(out, len, "smsgw-000000");
        return ESP_FAIL;
    }
    snprintf(out, len, "smsgw-%02x%02x%02x", mac[3], mac[4], mac[5]);
    return ESP_OK;
}
