#include "billing.h"

#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "nvs.h"

#include "store.h"
#include "util.h"

static const char *TAG = "billing";

#define KEY_BILLING "billing"

static SemaphoreHandle_t s_lock;
static char s_period[8];
static uint32_t s_used;

static uint8_t reset_day(void)
{
    uint8_t day = store_config()->modem.billing_reset_day;
    return (day >= 1 && day <= 28) ? day : 1;
}

/* Carrier billing period key.  The cycle turns over at 00:00 UTC on the
 * configured day; before that day it still belongs to the previous month. */
static void period_key(char out[8])
{
    time_t now = time(NULL);
    struct tm tm;
    gmtime_r(&now, &tm);
    if (tm.tm_year + 1900 < 2020) {
        strcpy(out, "0000-00");
        return;
    }
    int year = tm.tm_year + 1900;
    int month = tm.tm_mon + 1;
    if (tm.tm_mday < reset_day()) {
        if (--month == 0) {
            month = 12;
            year--;
        }
    }
    char tmp[16];
    snprintf(tmp, sizeof(tmp), "%04d-%02d", year, month);
    memcpy(out, tmp, 7);
    out[7] = '\0';
}

/* Epoch of the next carrier billing turnover (00:00 UTC on the reset day).
 * Mirrors period_key(): before the reset day the boundary is this month's
 * reset day, otherwise it is next month's.  Returns 0 without a valid clock. */
static time_t next_reset_epoch(void)
{
    time_t now = time(NULL);
    struct tm tm;
    gmtime_r(&now, &tm);
    if (tm.tm_year + 1900 < 2020) {
        return 0;
    }
    int year = tm.tm_year + 1900;
    int month = tm.tm_mon + 1;
    if (tm.tm_mday >= reset_day()) {
        if (++month == 13) {
            month = 1;
            year++;
        }
    }
    return util_epoch_from_utc(year, month, reset_day(), 0, 0, 0);
}

static bool refresh_locked(void)
{
    char key[8];
    period_key(key);
    /* With no valid clock, keep the stored period so a reboot before NTP does
     * not discard the current counter. */
    if (strcmp(key, "0000-00") != 0 && strcmp(key, s_period) != 0) {
        strcpy(s_period, key);
        s_used = 0;
        return true;
    }
    return false;
}

static void save_locked(void)
{
    char buf[48];
    snprintf(buf, sizeof(buf), "%s,%lu", s_period, (unsigned long)s_used);
    esp_err_t e = store_nvs_set_str(KEY_BILLING, buf);
    if (e != ESP_OK) {
        ESP_LOGW(TAG, "could not save billing counter: %s", esp_err_to_name(e));
    }
}

esp_err_t billing_init(void)
{
    if (!s_lock) {
        s_lock = xSemaphoreCreateMutex();
    }
    if (!s_lock) {
        return ESP_ERR_NO_MEM;
    }

    s_period[0] = '\0';
    s_used = 0;

    char buf[48] = "";
    size_t len = sizeof(buf);
    esp_err_t e = store_nvs_get_str(KEY_BILLING, buf, &len);
    if (e == ESP_OK) {
        char period[8] = "";
        unsigned long used = 0;
        if (sscanf(buf, "%7[^,],%lu", period, &used) == 2 && strlen(period) == 7) {
            strcpy(s_period, period);
            s_used = (uint32_t)used;
        }
    } else if (e != ESP_ERR_NVS_NOT_FOUND) {
        ESP_LOGW(TAG, "could not load billing counter: %s", esp_err_to_name(e));
    }

    if (!s_period[0]) {
        period_key(s_period);
    }
    return ESP_OK;
}

void billing_record_sent(int parts)
{
    if (parts <= 0 || !s_lock) {
        return;
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    refresh_locked();
    if (s_used > UINT32_MAX - (uint32_t)parts) {
        s_used = UINT32_MAX;
    } else {
        s_used += (uint32_t)parts;
    }
    save_locked();
    xSemaphoreGive(s_lock);
}

void billing_status_json(cJSON *out)
{
    if (!s_lock) {
        return;
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    bool rolled = refresh_locked();
    cJSON_AddNumberToObject(out, "used", s_used);
    cJSON_AddStringToObject(out, "period", s_period[0] ? s_period : "0000-00");
    cJSON_AddNumberToObject(out, "resetDay", reset_day());
    cJSON_AddNumberToObject(out, "nextReset", (double)next_reset_epoch());
    if (rolled) {
        save_locked();
    }
    xSemaphoreGive(s_lock);
}
