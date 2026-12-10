#include "app_log.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_memory_utils.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"

#include "config.h"
#include "util.h"

typedef struct {
    char time[24];
    char level;
    char tag[20];
    char msg[200];
} log_entry_t;

/* ~31 KB in internal DRAM when static.  Put the ring in PSRAM so the scarce
 * internal RAM can serve DMA/TLS/stacks instead. */
static log_entry_t *s_ring;
static int s_head;
static int s_count;
static SemaphoreHandle_t s_mutex;

void app_log_init(void)
{
    if (!s_mutex) {
        s_mutex = xSemaphoreCreateMutex();
    }
    if (!s_ring) {
        s_ring = heap_caps_calloc(MAX_LOG_LINES, sizeof(log_entry_t), MALLOC_CAP_SPIRAM);
        if (!s_ring) {
            s_ring = calloc(MAX_LOG_LINES, sizeof(log_entry_t));
        }
        ALOGI("applog", "log ring: %s (%u bytes)",
              !s_ring ? "disabled" : (esp_ptr_external_ram(s_ring) ? "PSRAM" : "internal"),
              (unsigned)(MAX_LOG_LINES * sizeof(log_entry_t)));
    }
    s_head = 0;
    s_count = 0;
}

static esp_log_level_t level_to_esp(char level)
{
    switch (level) {
    case 'E':
        return ESP_LOG_ERROR;
    case 'W':
        return ESP_LOG_WARN;
    case 'D':
        return ESP_LOG_DEBUG;
    default:
        return ESP_LOG_INFO;
    }
}

void app_log_printf(char level, const char *tag, const char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    esp_log_writev(level_to_esp(level), tag ? tag : "app", fmt, ap);
    va_end(ap);

    if (!s_mutex) {
        return;
    }
    if (!s_ring) {
        return;
    }

    log_entry_t e;
    memset(&e, 0, sizeof(e));
    util_iso8601_now(e.time, sizeof(e.time));
    e.level = level;
    util_strlcpy(e.tag, tag ? tag : "app", sizeof(e.tag));

    va_start(ap, fmt);
    vsnprintf(e.msg, sizeof(e.msg), fmt, ap);
    va_end(ap);

    if (xSemaphoreTake(s_mutex, pdMS_TO_TICKS(50)) != pdTRUE) {
        return;
    }
    s_ring[s_head] = e;
    s_head = (s_head + 1) % MAX_LOG_LINES;
    if (s_count < MAX_LOG_LINES) {
        s_count++;
    }
    xSemaphoreGive(s_mutex);
}

cJSON *app_log_json(int limit)
{
    cJSON *arr = cJSON_CreateArray();
    if (!arr) {
        return NULL;
    }
    if (!s_mutex) {
        return arr;
    }
    if (!s_ring) {
        return arr;
    }
    if (limit <= 0 || limit > s_count) {
        limit = s_count;
    }
    if (xSemaphoreTake(s_mutex, pdMS_TO_TICKS(100)) != pdTRUE) {
        return arr;
    }
    /* Oldest first so the list reads chronologically top to bottom.  Only the
     * last `limit` entries are returned. */
    int idx = ((s_head - limit) % MAX_LOG_LINES + MAX_LOG_LINES) % MAX_LOG_LINES;
    for (int i = 0; i < limit; i++) {
        log_entry_t *e = &s_ring[idx];
        idx = (idx + 1) % MAX_LOG_LINES;
        cJSON *o = cJSON_CreateObject();
        if (!o) {
            break;
        }
        cJSON_AddStringToObject(o, "t", e->time);
        char lv[2] = { e->level, '\0' };
        cJSON_AddStringToObject(o, "l", lv);
        cJSON_AddStringToObject(o, "tag", e->tag);
        cJSON_AddStringToObject(o, "msg", e->msg);
        cJSON_AddItemToArray(arr, o);
    }
    xSemaphoreGive(s_mutex);
    return arr;
}

void app_log_clear(void)
{
    if (!s_mutex) {
        return;
    }
    if (xSemaphoreTake(s_mutex, pdMS_TO_TICKS(100)) == pdTRUE) {
        s_head = 0;
        s_count = 0;
        xSemaphoreGive(s_mutex);
    }
}
