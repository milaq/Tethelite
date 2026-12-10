#pragma once

#include <stdbool.h>
#include <stddef.h>

#include "cJSON.h"
#include "esp_err.h"

esp_err_t certs_init(void);
bool certs_loaded(void);
/* Duplicate both PEM blobs atomically; caller frees them. */
esp_err_t certs_dup_pems(char **cert_out, char **key_out);

esp_err_t certs_ensure(const char *hostname, const char *ip);
esp_err_t certs_generate(const char *hostname, const char *ip, char *err, size_t errlen);
esp_err_t certs_set(const char *cert_pem, const char *key_pem, char *err, size_t errlen);
void certs_status_json(cJSON *out);
