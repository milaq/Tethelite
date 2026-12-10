#pragma once

#include <stdbool.h>
#include <stddef.h>

#include "esp_err.h"

bool mailer_configured(void);
esp_err_t mailer_send(const char *to, const char *subject, const char *body,
                      char *err, size_t errlen);
esp_err_t mailer_test(const char *to, char *err, size_t errlen);
