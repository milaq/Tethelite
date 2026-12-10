#include "util.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp_log.h"
#include "esp_mac.h"
#include "esp_netif.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "mbedtls/base64.h"
#include "mbedtls/md.h"

void util_strlcpy(char *dst, const char *src, size_t size)
{
    if (size == 0) {
        return;
    }
    while (*src && --size) {
        *dst++ = *src++;
    }
    *dst = '\0';
}

void util_strlcat(char *dst, const char *src, size_t size)
{
    size_t dlen = strnlen(dst, size);
    if (dlen == size) {
        return;
    }
    util_strlcpy(dst + dlen, src, size - dlen);
}

char *util_strdup(const char *s)
{
    if (!s) {
        return NULL;
    }
    size_t n = strlen(s) + 1;
    char *p = malloc(n);
    if (p) {
        memcpy(p, s, n);
    }
    return p;
}

void util_trim(char *s)
{
    if (!s) {
        return;
    }
    char *p = s;
    while (*p && isspace((unsigned char)*p)) {
        p++;
    }
    if (p != s) {
        memmove(s, p, strlen(p) + 1);
    }
    size_t n = strlen(s);
    while (n > 0 && isspace((unsigned char)s[n - 1])) {
        s[--n] = '\0';
    }
}

bool util_parse_ipv4(const char *s, uint32_t *out)
{
    esp_ip4_addr_t addr;
    if (!s || esp_netif_str_to_ip4(s, &addr) != ESP_OK) {
        return false;
    }
    if (out) {
        *out = addr.addr;
    }
    return true;
}

bool util_is_valid_ipv4(const char *s)
{
    return util_parse_ipv4(s, NULL);
}

bool util_is_valid_hostname(const char *s)
{
    if (!s || !*s) {
        return false;
    }
    size_t total = strlen(s);
    if (total > 253) {
        return false;
    }
    const char *p = s;
    while (*p) {
        size_t label = 0;
        if (*p == '-') {
            return false;
        }
        while (*p && *p != '.') {
            if (!(isalnum((unsigned char)*p) || *p == '-')) {
                return false;
            }
            label++;
            p++;
        }
        if (label == 0 || label > 63) {
            return false;
        }
        if (p[-1] == '-') {
            return false;
        }
        if (*p == '.') {
            p++;
            if (!*p) {
                return false;
            }
        }
    }
    return true;
}

bool util_is_valid_email(const char *s)
{
    if (!s || strlen(s) > 254) {
        return false;
    }
    const char *at = strchr(s, '@');
    if (!at || at == s || strchr(at + 1, '@')) {
        return false;
    }
    if (at - s > 64) {
        return false;
    }
    for (const char *p = s; p < at; p++) {
        if (isspace((unsigned char)*p) || *p == '<' || *p == '>' || *p == ',') {
            return false;
        }
    }
    return util_is_valid_hostname(at + 1);
}

bool util_is_valid_phone(const char *s)
{
    if (!s) {
        return false;
    }
    int digits = 0;
    const char *p = s;
    if (*p == '+') {
        p++;
    }
    for (; *p; p++) {
        if (isdigit((unsigned char)*p)) {
            digits++;
        } else if (*p == ' ' || *p == '-' || *p == '(' || *p == ')' || *p == '.') {
            continue;
        } else {
            return false;
        }
    }
    return digits >= 3 && digits <= 20;
}

bool util_normalize_phone(const char *in, char *out, size_t outlen)
{
    if (!util_is_valid_phone(in) || outlen < 2) {
        return false;
    }
    bool intl = false;
    const char *p = in;
    while (*p == ' ' || *p == '-') {
        p++;
    }
    if (*p == '+') {
        intl = true;
        p++;
    } else if (p[0] == '0' && p[1] == '0') {
        intl = true;
        p += 2;
    }
    size_t o = 0;
    if (intl && o + 1 < outlen) {
        out[o++] = '+';
    }
    for (; *p && o + 1 < outlen; p++) {
        if (isdigit((unsigned char)*p)) {
            out[o++] = *p;
        }
    }
    out[o] = '\0';
    return o >= 3;
}

bool util_phone_equal(const char *a, const char *b)
{
    char na[24], nb[24];
    if (!util_normalize_phone(a, na, sizeof(na)) || !util_normalize_phone(b, nb, sizeof(nb))) {
        return false;
    }
    const char *pa = na;
    const char *pb = nb;
    if (*pa == '+') pa++;
    if (*pb == '+') pb++;
    /* Compare from the least significant end to tolerate country-code prefix
     * differences when one side is stored without '+'. */
    size_t la = strlen(pa), lb = strlen(pb);
    size_t n = la < lb ? la : lb;
    return n >= 7 && strcmp(pa + la - n, pb + lb - n) == 0;
}

uint64_t util_fnv1a(const void *data, size_t len)
{
    const uint8_t *p = data;
    uint64_t h = 1469598103934665603ULL;
    for (size_t i = 0; i < len; i++) {
        h ^= p[i];
        h *= 1099511628211ULL;
    }
    return h;
}

void util_hex(const uint8_t *in, size_t len, char *out, size_t outlen)
{
    static const char hex[] = "0123456789abcdef";
    if (outlen == 0) {
        return;
    }
    size_t o = 0;
    for (size_t i = 0; i < len && o + 2 < outlen; i++) {
        out[o++] = hex[in[i] >> 4];
        out[o++] = hex[in[i] & 0x0F];
    }
    out[o] = '\0';
}

static int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int util_unhex(const char *in, uint8_t *out, size_t outlen)
{
    if (!in) {
        return -1;
    }
    size_t n = strlen(in);
    if (n % 2 != 0 || n / 2 > outlen) {
        return -1;
    }
    for (size_t i = 0; i < n / 2; i++) {
        int hi = hexval(in[i * 2]);
        int lo = hexval(in[i * 2 + 1]);
        if (hi < 0 || lo < 0) {
            return -1;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return (int)(n / 2);
}

uint64_t util_now_ms(void)
{
    return (uint64_t)(esp_timer_get_time() / 1000);
}

void util_random_bytes(uint8_t *out, size_t len)
{
    esp_fill_random(out, len);
}

void util_random_hex(char *out, size_t bytes)
{
    uint8_t buf[64];
    if (bytes > sizeof(buf)) {
        bytes = sizeof(buf);
    }
    util_random_bytes(buf, bytes);
    util_hex(buf, bytes, out, bytes * 2 + 1);
}

void util_random_b64url(char *out, size_t bytes)
{
    uint8_t buf[64];
    if (bytes > sizeof(buf)) {
        bytes = sizeof(buf);
    }
    util_random_bytes(buf, bytes);
    uint8_t enc[128];
    size_t olen = 0;
    if (mbedtls_base64_encode(enc, sizeof(enc), &olen, buf, bytes) != 0) {
        out[0] = '\0';
        return;
    }
    size_t o = 0;
    for (size_t i = 0; i < olen; i++) {
        char c = (char)enc[i];
        if (c == '+') c = '-';
        else if (c == '/') c = '_';
        else if (c == '=') continue;
        out[o++] = c;
    }
    out[o] = '\0';
}

bool util_ct_equal(const void *a, const void *b, size_t len)
{
    const uint8_t *pa = a;
    const uint8_t *pb = b;
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff |= pa[i] ^ pb[i];
    }
    return diff == 0;
}

void util_sha256(const void *data, size_t len, uint8_t out[32])
{
    const mbedtls_md_info_t *info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (info) {
        mbedtls_md(info, data, len, out);
    }
}

void util_sha256_hex(const void *data, size_t len, char out[65])
{
    uint8_t digest[32];
    util_sha256(data, len, digest);
    util_hex(digest, sizeof(digest), out, 65);
}

static int64_t days_from_civil(int y, unsigned m, unsigned d)
{
    y -= m <= 2;
    const int era = (y >= 0 ? y : y - 399) / 400;
    const unsigned yoe = (unsigned)(y - era * 400);
    const unsigned doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return (int64_t)era * 146097 + (int64_t)doe - 719468;
}

time_t util_epoch_from_utc(int year, int mon, int day, int hour, int min, int sec)
{
    if (year < 1970) {
        return 0;
    }
    int64_t days = days_from_civil(year, (unsigned)mon, (unsigned)day);
    return (time_t)(days * 86400 + hour * 3600 + min * 60 + sec);
}

time_t util_epoch_from_local(int year, int mon, int day, int hour, int min, int sec, int tz_quarters)
{
    time_t utc = util_epoch_from_utc(year, mon, day, hour, min, sec);
    return utc - (time_t)tz_quarters * 900;
}

void util_iso8601_from_epoch(time_t t, char *out, size_t len)
{
    struct tm tm;
    gmtime_r(&t, &tm);
    strftime(out, len, "%Y-%m-%dT%H:%M:%SZ", &tm);
}

void util_iso8601_now(char *out, size_t len)
{
    util_iso8601_from_epoch(time(NULL), out, len);
}

void util_pretty_utc(const char *iso, char *out, size_t len)
{
    if (!out || !len) {
        return;
    }
    if (iso && strlen(iso) == 20 &&
        iso[4] == '-' && iso[7] == '-' && iso[10] == 'T' &&
        iso[13] == ':' && iso[16] == ':' && iso[19] == 'Z') {
        snprintf(out, len, "%.10s %.8s UTC", iso, iso + 11);
        return;
    }
    util_strlcpy(out, iso ? iso : "", len);
}

const char *util_json_str(const cJSON *obj, const char *key, const char *def)
{
    const cJSON *it = cJSON_GetObjectItemCaseSensitive(obj, key);
    if (cJSON_IsString(it) && it->valuestring) {
        return it->valuestring;
    }
    return def;
}

int util_json_int(const cJSON *obj, const char *key, int def)
{
    const cJSON *it = cJSON_GetObjectItemCaseSensitive(obj, key);
    if (cJSON_IsNumber(it)) {
        return it->valueint;
    }
    return def;
}

bool util_json_bool(const cJSON *obj, const char *key, bool def)
{
    const cJSON *it = cJSON_GetObjectItemCaseSensitive(obj, key);
    if (cJSON_IsBool(it)) {
        return cJSON_IsTrue(it);
    }
    return def;
}

double util_json_num(const cJSON *obj, const char *key, double def)
{
    const cJSON *it = cJSON_GetObjectItemCaseSensitive(obj, key);
    if (cJSON_IsNumber(it)) {
        return it->valuedouble;
    }
    return def;
}

char *util_url_decode(const char *s)
{
    if (!s) {
        return NULL;
    }
    size_t n = strlen(s);
    char *out = malloc(n + 1);
    if (!out) {
        return NULL;
    }
    size_t o = 0;
    for (size_t i = 0; i < n; i++) {
        if (s[i] == '%' && i + 2 < n) {
            int hi = hexval(s[i + 1]);
            int lo = hexval(s[i + 2]);
            if (hi >= 0 && lo >= 0) {
                out[o++] = (char)((hi << 4) | lo);
                i += 2;
                continue;
            }
        }
        if (s[i] == '+') {
            out[o++] = ' ';
        } else {
            out[o++] = s[i];
        }
    }
    out[o] = '\0';
    return out;
}

void util_http_date(char *out, size_t len)
{
    struct tm tm;
    time_t now = time(NULL);
    gmtime_r(&now, &tm);
    strftime(out, len, "%a, %d %b %Y %H:%M:%S +0000", &tm);
}
