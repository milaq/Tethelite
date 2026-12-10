#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

#include "cJSON.h"

#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))

void util_strlcpy(char *dst, const char *src, size_t size);
void util_strlcat(char *dst, const char *src, size_t size);
char *util_strdup(const char *s);
void util_trim(char *s);

bool util_parse_ipv4(const char *s, uint32_t *out);
bool util_is_valid_ipv4(const char *s);
bool util_is_valid_hostname(const char *s);
bool util_is_valid_email(const char *s);
bool util_is_valid_phone(const char *s);
bool util_normalize_phone(const char *in, char *out, size_t outlen);
bool util_phone_equal(const char *a, const char *b);

uint64_t util_fnv1a(const void *data, size_t len);
void util_hex(const uint8_t *in, size_t len, char *out, size_t outlen);
int util_unhex(const char *in, uint8_t *out, size_t outlen);
uint64_t util_now_ms(void);
void util_random_bytes(uint8_t *out, size_t len);
void util_random_hex(char *out, size_t bytes);
void util_random_b64url(char *out, size_t bytes);
bool util_ct_equal(const void *a, const void *b, size_t len);
void util_sha256(const void *data, size_t len, uint8_t out[32]);
void util_sha256_hex(const void *data, size_t len, char out[65]);

void util_iso8601_from_epoch(time_t t, char *out, size_t len);
void util_iso8601_now(char *out, size_t len);
/* Turn "YYYY-MM-DDTHH:MM:SSZ" into "YYYY-MM-DD HH:MM:SS UTC".  Anything that
 * does not match that exact shape is copied through unchanged. */
void util_pretty_utc(const char *iso, char *out, size_t len);
time_t util_epoch_from_utc(int year, int mon, int day, int hour, int min, int sec);
time_t util_epoch_from_local(int year, int mon, int day, int hour, int min, int sec, int tz_quarters);

const char *util_json_str(const cJSON *obj, const char *key, const char *def);
int util_json_int(const cJSON *obj, const char *key, int def);
bool util_json_bool(const cJSON *obj, const char *key, bool def);
double util_json_num(const cJSON *obj, const char *key, double def);

char *util_url_decode(const char *s);
void util_http_date(char *out, size_t len);
