#include "certs.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "esp_log.h"
#include "esp_random.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "lwip/sockets.h"
#include "mbedtls/pk.h"
#include "mbedtls/x509_crt.h"
#include "psa/crypto.h"

#include "app_log.h"
#include "config.h"
#include "store.h"
#include "util.h"

static const char *TAG = "certs";

#define KEY_CERT "tls_cert"
#define KEY_KEY  "tls_key"

static char *s_cert;
static char *s_key;
static bool s_generated;
static char s_san[512];
static mbedtls_x509_crt s_parsed;
static bool s_parsed_valid;
static SemaphoreHandle_t s_mutex;

static void certs_lock(void)
{
    if (!s_mutex) {
        s_mutex = xSemaphoreCreateMutex();
    }
    if (s_mutex) {
        xSemaphoreTake(s_mutex, portMAX_DELAY);
    }
}

static void certs_unlock(void)
{
    if (s_mutex) {
        xSemaphoreGive(s_mutex);
    }
}

static void format_x509_time(const mbedtls_x509_time *t, char *out, size_t len)
{
    snprintf(out, len, "%04d-%02d-%02d %02d:%02d:%02d UTC",
             t->year, t->mon, t->day, t->hour, t->min, t->sec);
}

static void san_append(char *out, size_t len, const char *label,
                       const char *text, const unsigned char *raw, size_t raw_len)
{
    if (!label || (!text && (!raw || raw_len == 0))) {
        return;
    }
    if (out[0]) {
        util_strlcat(out, ", ", len);
    }
    util_strlcat(out, label, len);
    size_t used = strlen(out);
    if (used + 1 >= len) {
        return;
    }
    size_t room = len - used - 1;
    if (text) {
        size_t n = strlen(text);
        if (n > room) n = room;
        memcpy(out + used, text, n);
        out[used + n] = '\0';
    } else {
        if (raw_len > room) raw_len = room;
        memcpy(out + used, raw, raw_len);
        out[used + raw_len] = '\0';
    }
}

/* Format the SAN extension of the loaded certificate for the status card.
 * The raw entries are kept in s_parsed.subject_alt_names by the parser; this
 * works for both generated and imported certificates. */
static void build_san_cache(void)
{
    char san[sizeof(s_san)];
    san[0] = '\0';

    const mbedtls_x509_sequence *cur = &s_parsed.subject_alt_names;
    while (cur && cur->buf.p) {
        mbedtls_x509_subject_alternative_name name;
        memset(&name, 0, sizeof(name));
        if (mbedtls_x509_parse_subject_alt_name(&cur->buf, &name) == 0) {
            char value[128];
            const unsigned char *raw = NULL;
            size_t raw_len = 0;
            const char *label = NULL;
            value[0] = '\0';
            switch (name.type) {
            case MBEDTLS_X509_SAN_DNS_NAME:
                label = "DNS:";
                raw = name.san.unstructured_name.p;
                raw_len = name.san.unstructured_name.len;
                break;
            case MBEDTLS_X509_SAN_UNIFORM_RESOURCE_IDENTIFIER:
                label = "URI:";
                raw = name.san.unstructured_name.p;
                raw_len = name.san.unstructured_name.len;
                break;
            case MBEDTLS_X509_SAN_RFC822_NAME:
                label = "email:";
                raw = name.san.unstructured_name.p;
                raw_len = name.san.unstructured_name.len;
                break;
            case MBEDTLS_X509_SAN_IP_ADDRESS:
                if (name.san.unstructured_name.len == 4 &&
                    inet_ntop(AF_INET, name.san.unstructured_name.p,
                              value, sizeof(value))) {
                    label = "IP:";
                } else if (name.san.unstructured_name.len == 16 &&
                           inet_ntop(AF_INET6, name.san.unstructured_name.p,
                                     value, sizeof(value))) {
                    label = "IP:";
                }
                break;
            case MBEDTLS_X509_SAN_DIRECTORY_NAME:
                if (mbedtls_x509_dn_gets(value, sizeof(value),
                                         &name.san.directory_name) > 0) {
                    label = "dir:";
                }
                break;
            default:
                break;
            }
            san_append(san, sizeof(san), label, value[0] ? value : NULL, raw, raw_len);
        }
        mbedtls_x509_free_subject_alt_name(&name);
        cur = cur->next;
    }
    if (san[0]) {
        util_strlcpy(s_san, san, sizeof(s_san));
    }
}

static void refresh_parsed(void)
{
    if (s_parsed_valid) {
        mbedtls_x509_crt_free(&s_parsed);
        s_parsed_valid = false;
    }
    s_san[0] = '\0';
    if (!s_cert) {
        return;
    }
    mbedtls_x509_crt_init(&s_parsed);
    int ret = mbedtls_x509_crt_parse(&s_parsed, (const unsigned char *)s_cert,
                                     strlen(s_cert) + 1);
    if (ret == 0) {
        s_parsed_valid = true;
        build_san_cache();
    } else {
        ALOGW(TAG, "stored certificate failed to parse: -0x%04x", -ret);
        mbedtls_x509_crt_free(&s_parsed);
    }
}

esp_err_t certs_init(void)
{
    certs_lock();
    psa_crypto_init();

    char *cert = NULL;
    char *key = NULL;
    size_t len = 0;
    if (store_nvs_get_alloc(KEY_CERT, &cert, &len) == ESP_OK &&
        store_nvs_get_alloc(KEY_KEY, &key, &len) == ESP_OK &&
        cert && key && strstr(cert, "BEGIN CERTIFICATE") &&
        strstr(key, "PRIVATE KEY")) {
        s_cert = cert;
        s_key = key;
        refresh_parsed();
        ALOGI(TAG, "loaded certificate from NVS");
    } else {
        free(cert);
        free(key);
        ALOGI(TAG, "no stored certificate");
    }
    certs_unlock();
    return ESP_OK;
}

bool certs_loaded(void)
{
    certs_lock();
    bool loaded = s_cert && s_key;
    certs_unlock();
    return loaded;
}

esp_err_t certs_dup_pems(char **cert_out, char **key_out)
{
    if (!cert_out || !key_out) {
        return ESP_ERR_INVALID_ARG;
    }
    *cert_out = NULL;
    *key_out = NULL;
    certs_lock();
    if (!s_cert || !s_key) {
        certs_unlock();
        return ESP_ERR_NOT_FOUND;
    }
    char *c = util_strdup(s_cert);
    char *k = util_strdup(s_key);
    certs_unlock();
    if (!c || !k) {
        free(c);
        free(k);
        return ESP_ERR_NO_MEM;
    }
    *cert_out = c;
    *key_out = k;
    return ESP_OK;
}

static bool san_add_ip(char *san, size_t len, const char *ip)
{
    if (!ip || !ip[0] || !util_is_valid_ipv4(ip)) {
        return false;
    }
    if (san[0]) {
        util_strlcat(san, ",", len);
    }
    util_strlcat(san, "IP:", len);
    util_strlcat(san, ip, len);
    return true;
}

esp_err_t certs_generate(const char *hostname, const char *ip, char *err, size_t errlen)
{
    if (!hostname || !util_is_valid_hostname(hostname)) {
        snprintf(err, errlen, "invalid hostname");
        return ESP_ERR_INVALID_ARG;
    }

    psa_crypto_init();

    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attr, 256);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_EXPORT | PSA_KEY_USAGE_SIGN_HASH);
    psa_set_key_algorithm(&attr, PSA_ALG_ECDSA(PSA_ALG_SHA_256));

    mbedtls_svc_key_id_t key_id = 0;
    psa_status_t st = psa_generate_key(&attr, &key_id);
    if (st != PSA_SUCCESS) {
        snprintf(err, errlen, "key generation failed (%d)", (int)st);
        return ESP_FAIL;
    }

    mbedtls_pk_context pk;
    mbedtls_pk_init(&pk);
    int ret = mbedtls_pk_copy_from_psa(key_id, &pk);
    psa_destroy_key(key_id);
    if (ret != 0) {
        mbedtls_pk_free(&pk);
        snprintf(err, errlen, "cannot import generated key (-0x%04x)", -ret);
        return ESP_FAIL;
    }

    char san[256];
    snprintf(san, sizeof(san), "DNS:%s,DNS:smsgateway.local", hostname);
    san_add_ip(san, sizeof(san), ip);

    /* mbedTLS 4 takes a structured SAN list. */
    uint8_t ip_bytes[4] = { 0 };
    bool have_ip = false;
    unsigned a0, a1, a2, a3;
    if (ip && sscanf(ip, "%u.%u.%u.%u", &a0, &a1, &a2, &a3) == 4 &&
        a0 < 256 && a1 < 256 && a2 < 256 && a3 < 256) {
        ip_bytes[0] = (uint8_t)a0;
        ip_bytes[1] = (uint8_t)a1;
        ip_bytes[2] = (uint8_t)a2;
        ip_bytes[3] = (uint8_t)a3;
        have_ip = true;
    }

    mbedtls_x509_san_list dns1 = { 0 };
    mbedtls_x509_san_list dns2 = { 0 };
    mbedtls_x509_san_list ip_san = { 0 };
    dns1.node.type = MBEDTLS_X509_SAN_DNS_NAME;
    dns1.node.san.unstructured_name.p = (unsigned char *)hostname;
    dns1.node.san.unstructured_name.len = strlen(hostname);
    dns1.next = &dns2;
    dns2.node.type = MBEDTLS_X509_SAN_DNS_NAME;
    dns2.node.san.unstructured_name.p = (unsigned char *)"smsgateway.local";
    dns2.node.san.unstructured_name.len = strlen("smsgateway.local");
    dns2.next = have_ip ? &ip_san : NULL;
    ip_san.node.type = MBEDTLS_X509_SAN_IP_ADDRESS;
    ip_san.node.san.unstructured_name.p = ip_bytes;
    ip_san.node.san.unstructured_name.len = 4;

    char subject[160];
    snprintf(subject, sizeof(subject), "CN=%s,O=%s", hostname, FW_PRODUCT);

    char not_before[16];
    char not_after[16];
    time_t now = time(NULL);
    if (now < 1600000000) {
        now = 1600000000; /* certificate generation before NTP still works */
    }
    struct tm tm;
    gmtime_r(&now, &tm);
    strftime(not_before, sizeof(not_before), "%Y%m%d%H%M%S", &tm);
    time_t later = now + (time_t)10 * 365 * 24 * 3600;
    gmtime_r(&later, &tm);
    strftime(not_after, sizeof(not_after), "%Y%m%d%H%M%S", &tm);

    uint8_t serial[8];
    for (int i = 0; i < (int)sizeof(serial); i++) {
        serial[i] = (uint8_t)(esp_random() & 0xFF);
    }
    serial[0] &= 0x7F;

    mbedtls_x509write_cert crt;
    mbedtls_x509write_crt_init(&crt);
    mbedtls_x509write_crt_set_version(&crt, MBEDTLS_X509_CRT_VERSION_3);
    mbedtls_x509write_crt_set_md_alg(&crt, MBEDTLS_MD_SHA256);
    mbedtls_x509write_crt_set_subject_key(&crt, &pk);
    mbedtls_x509write_crt_set_issuer_key(&crt, &pk);

    ret = mbedtls_x509write_crt_set_serial_raw(&crt, serial, sizeof(serial));
    if (ret == 0) ret = mbedtls_x509write_crt_set_subject_name(&crt, subject);
    if (ret == 0) ret = mbedtls_x509write_crt_set_issuer_name(&crt, subject);
    if (ret == 0) ret = mbedtls_x509write_crt_set_validity(&crt, not_before, not_after);
    if (ret == 0) ret = mbedtls_x509write_crt_set_basic_constraints(&crt, 0, 0);
    if (ret == 0) ret = mbedtls_x509write_crt_set_key_usage(&crt,
                       MBEDTLS_X509_KU_DIGITAL_SIGNATURE | MBEDTLS_X509_KU_KEY_ENCIPHERMENT);
    if (ret == 0) ret = mbedtls_x509write_crt_set_ns_cert_type(&crt,
                       MBEDTLS_X509_NS_CERT_TYPE_SSL_SERVER);
    if (ret == 0) ret = mbedtls_x509write_crt_set_subject_alternative_name(&crt, &dns1);

    char *cert_buf = malloc(4096);
    char *key_buf = malloc(2048);
    if (!cert_buf || !key_buf) {
        free(cert_buf);
        free(key_buf);
        mbedtls_x509write_crt_free(&crt);
        mbedtls_pk_free(&pk);
        snprintf(err, errlen, "out of memory");
        return ESP_ERR_NO_MEM;
    }
    cert_buf[0] = '\0';
    key_buf[0] = '\0';

    if (ret == 0) {
        ret = mbedtls_x509write_crt_pem(&crt, (unsigned char *)cert_buf, 4096);
    }
    if (ret == 0) {
        ret = mbedtls_pk_write_key_pem(&pk, (unsigned char *)key_buf, 2048);
    }
    mbedtls_x509write_crt_free(&crt);
    mbedtls_pk_free(&pk);

    if (ret != 0) {
        free(cert_buf);
        free(key_buf);
        snprintf(err, errlen, "certificate generation failed (-0x%04x)", -ret);
        return ESP_FAIL;
    }

    esp_err_t e = store_nvs_set_blob(KEY_CERT, cert_buf, strlen(cert_buf) + 1);
    if (e == ESP_OK) {
        e = store_nvs_set_blob(KEY_KEY, key_buf, strlen(key_buf) + 1);
    }
    if (e != ESP_OK) {
        free(cert_buf);
        free(key_buf);
        snprintf(err, errlen, "failed to store certificate");
        return e;
    }

    certs_lock();
    free(s_cert);
    free(s_key);
    s_cert = cert_buf;
    s_key = key_buf;
    s_generated = true;
    refresh_parsed();
    if (!s_san[0]) {
        /* Parsing produced no display SANs; fall back to the names we set. */
        util_strlcpy(s_san, san, sizeof(s_san));
    }
    certs_unlock();
    ALOGI(TAG, "generated self-signed certificate for %s (%s)", hostname, san);
    return ESP_OK;
}

esp_err_t certs_ensure(const char *hostname, const char *ip)
{
    if (certs_loaded()) {
        return ESP_OK;
    }
    char err[128];
    esp_err_t e = certs_generate(hostname, ip, err, sizeof(err));
    if (e != ESP_OK) {
        ALOGE(TAG, "auto certificate generation failed: %s", err);
    }
    return e;
}

/* mbedtls_pk_check_pair() needs pub_raw on both contexts.  PKCS#8 RSA keys
 * are imported straight into PSA by mbedTLS 4, which leaves pub_raw empty,
 * so a valid key is reported as a mismatch.  Compare the encoded public
 * keys instead; this works for PKCS#1, PKCS#8, RSA and EC keys. */
static bool pk_matches_cert(const mbedtls_x509_crt *crt, const mbedtls_pk_context *key)
{
    unsigned char cert_der[MBEDTLS_PK_MAX_PUBKEY_RAW_LEN + 64];
    unsigned char key_der[MBEDTLS_PK_MAX_PUBKEY_RAW_LEN + 64];
    int cert_len = mbedtls_pk_write_pubkey_der(&crt->pk, cert_der, sizeof(cert_der));
    int key_len = mbedtls_pk_write_pubkey_der(key, key_der, sizeof(key_der));
    if (cert_len <= 0 || key_len <= 0) {
        ALOGW(TAG, "public key export failed: certificate -0x%04x key -0x%04x",
              cert_len <= 0 ? -cert_len : 0, key_len <= 0 ? -key_len : 0);
        return false;
    }
    return cert_len == key_len &&
           memcmp(cert_der + sizeof(cert_der) - cert_len,
                  key_der + sizeof(key_der) - key_len,
                  (size_t)cert_len) == 0;
}

esp_err_t certs_set(const char *cert_pem, const char *key_pem, char *err, size_t errlen)
{
    if (!cert_pem || !key_pem || !strstr(cert_pem, "BEGIN CERTIFICATE")) {
        snprintf(err, errlen, "certificate PEM is required");
        return ESP_ERR_INVALID_ARG;
    }
    if (!strstr(key_pem, "PRIVATE KEY")) {
        snprintf(err, errlen, "private key PEM is required");
        return ESP_ERR_INVALID_ARG;
    }

    mbedtls_x509_crt crt;
    mbedtls_pk_context pk;
    mbedtls_x509_crt_init(&crt);
    mbedtls_pk_init(&pk);

    int ret = mbedtls_x509_crt_parse(&crt, (const unsigned char *)cert_pem,
                                     strlen(cert_pem) + 1);
    if (ret != 0) {
        mbedtls_x509_crt_free(&crt);
        mbedtls_pk_free(&pk);
        snprintf(err, errlen, "cannot parse certificate (-0x%04x)", -ret);
        return ESP_ERR_INVALID_ARG;
    }
    ret = mbedtls_pk_parse_key(&pk, (const unsigned char *)key_pem,
                               strlen(key_pem) + 1, NULL, 0);
    if (ret != 0) {
        mbedtls_x509_crt_free(&crt);
        mbedtls_pk_free(&pk);
        snprintf(err, errlen, "cannot parse private key (-0x%04x)", -ret);
        return ESP_ERR_INVALID_ARG;
    }
    bool match = pk_matches_cert(&crt, &pk);
    mbedtls_x509_crt_free(&crt);
    mbedtls_pk_free(&pk);
    if (!match) {
        snprintf(err, errlen, "certificate and key do not match");
        return ESP_ERR_INVALID_ARG;
    }

    char *cert_copy = util_strdup(cert_pem);
    char *key_copy = util_strdup(key_pem);
    if (!cert_copy || !key_copy) {
        free(cert_copy);
        free(key_copy);
        snprintf(err, errlen, "out of memory");
        return ESP_ERR_NO_MEM;
    }

    esp_err_t e = store_nvs_set_blob(KEY_CERT, cert_copy, strlen(cert_copy) + 1);
    if (e == ESP_OK) {
        e = store_nvs_set_blob(KEY_KEY, key_copy, strlen(key_copy) + 1);
    }
    if (e != ESP_OK) {
        free(cert_copy);
        free(key_copy);
        snprintf(err, errlen, "failed to store certificate");
        return e;
    }

    certs_lock();
    free(s_cert);
    free(s_key);
    s_cert = cert_copy;
    s_key = key_copy;
    s_generated = false;
    s_san[0] = '\0';
    refresh_parsed();
    certs_unlock();
    ALOGI(TAG, "uploaded certificate stored");
    return ESP_OK;
}

void certs_status_json(cJSON *out)
{
    certs_lock();
    cJSON_AddBoolToObject(out, "present", s_cert && s_key);
    cJSON_AddBoolToObject(out, "generated", s_generated);
    if (s_san[0]) {
        cJSON_AddStringToObject(out, "san", s_san);
    }
    if (s_parsed_valid) {
        char vf[32], vt[32];
        char subject[256], issuer[256];
        format_x509_time(&s_parsed.valid_from, vf, sizeof(vf));
        format_x509_time(&s_parsed.valid_to, vt, sizeof(vt));
        if (mbedtls_x509_dn_gets(subject, sizeof(subject), &s_parsed.subject) < 0) {
            subject[0] = '\0';
        }
        if (mbedtls_x509_dn_gets(issuer, sizeof(issuer), &s_parsed.issuer) < 0) {
            issuer[0] = '\0';
        }
        cJSON_AddStringToObject(out, "subject", subject);
        cJSON_AddStringToObject(out, "issuer", issuer);
        cJSON_AddStringToObject(out, "notBefore", vf);
        cJSON_AddStringToObject(out, "notAfter", vt);
    }
    cJSON_AddNumberToObject(out, "bytes", s_cert ? (double)strlen(s_cert) : 0);
    certs_unlock();
}
