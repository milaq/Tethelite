#pragma once

#include <stdarg.h>

#include "cJSON.h"

void app_log_init(void);
void app_log_printf(char level, const char *tag, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
cJSON *app_log_json(int limit);
void app_log_clear(void);

#define ALOGI(tag, fmt, ...) app_log_printf('I', tag, fmt, ##__VA_ARGS__)
#define ALOGW(tag, fmt, ...) app_log_printf('W', tag, fmt, ##__VA_ARGS__)
#define ALOGE(tag, fmt, ...) app_log_printf('E', tag, fmt, ##__VA_ARGS__)
