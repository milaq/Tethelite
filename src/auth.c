/* PBKDF2-HMAC-SHA256 is the login bottleneck.  The software SHA-256 path is
 * correct but slow (~4 s for 100k iterations).  The PSA/hardware backend is
 * not usable as-is because it takes the shared SHA/AES lock, gates the
 * peripheral clock and round-trips the digest state for every 64-byte block.
 * Instead we drive the low-level SHA engine directly, keep the lock for a
 * batch of iterations and only pay for two block compressions per iteration.
 * The software path remains as a self-tested fallback. */
#define MBEDTLS_ALLOW_PRIVATE_ACCESS

#include "auth.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "sdkconfig.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "mbedtls/md.h"
#include "mbedtls/private/sha256.h"

#if CONFIG_MBEDTLS_HARDWARE_SHA
#include "soc/soc_caps.h"
#if defined(SOC_SHA_SUPPORT_RESUME) && SOC_SHA_SUPPORT_RESUME
#include "sha/sha_core.h"
#define PBKDF2_HAVE_HW_SHA 1
#endif
#endif

#include "app_log.h"
#include "config.h"
#include "store.h"
#include "util.h"

static const char *TAG = "auth";

typedef struct {
    char username[33];
    char role[8];
    uint8_t salt[16];
    uint8_t hash[32];
    uint32_t quota_limit;
    char quota_month[8];
    uint32_t quota_used;
    uint32_t created;
} user_rec_t;

typedef struct {
    char id[9];
    char user[33];
    uint8_t hash[32];
    uint32_t created;
    uint32_t last_used;
    bool enabled;
    uint32_t rate_window;
    uint16_t rate_count;
    bool dirty;
} apikey_rec_t;

typedef struct {
    char token[33];
    char csrf[33];
    char user[33];
    char role[8];
    uint64_t expires_ms;
    bool used;
} session_t;

static SemaphoreHandle_t s_mutex;
static user_rec_t s_users[MAX_USERS];
static int s_user_count;
static apikey_rec_t s_keys[MAX_API_KEYS];
static int s_key_count;
static session_t s_sessions[MAX_SESSIONS];
static bool s_keys_dirty;
static uint64_t s_keys_last_save_ms;
static bool s_users_dirty;
static uint64_t s_users_last_save_ms;

static void current_month(char out[8])
{
    time_t now = time(NULL);
    struct tm tm;
    gmtime_r(&now, &tm);
    if (tm.tm_year + 1900 < 2020) {
        util_strlcpy(out, "0000-00", 8);
    } else {
        strftime(out, 8, "%Y-%m", &tm);
    }
}

static int find_user(const char *username)
{
    for (int i = 0; i < s_user_count; i++) {
        if (strcmp(s_users[i].username, username) == 0) {
            return i;
        }
    }
    return -1;
}

static bool valid_username(const char *u)
{
    size_t n = strlen(u);
    if (n == 0 || n > 32) {
        return false;
    }
    for (size_t i = 0; i < n; i++) {
        char c = u[i];
        if (!(isalnum((unsigned char)c) || c == '_' || c == '-' || c == '.')) {
            return false;
        }
    }
    return true;
}

#define PBKDF2_ITERATIONS 100000

static bool s_pbkdf2_fast = true;
#ifdef PBKDF2_HAVE_HW_SHA
static bool s_pbkdf2_hw = false;
#endif

/* Last measured PBKDF2 duration.  Login uses it to keep failures for unknown
 * usernames and wrong passwords roughly the same duration, so timing does not
 * reveal whether an account exists.  Defaults to ~one hardware hash until the
 * first real measurement. */
static uint32_t s_last_hash_ms = 700;

/* Reference implementation: mbedTLS's public message-digest API.  On this
 * build that routes through PSA and the shared hardware SHA engine, so it is
 * only used to validate the software path and as a safety fallback. */
static void pbkdf2_sha256_legacy(const uint8_t *pw, size_t pwlen, const uint8_t *salt, size_t saltlen,
                                 uint32_t iterations, uint8_t *out, size_t outlen)
{
    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (!md) {
        memset(out, 0, outlen);
        return;
    }
    uint8_t key_block[64] = { 0 };
    if (pwlen > sizeof(key_block)) {
        uint8_t kd[32];
        mbedtls_md(md, pw, pwlen, kd);
        memcpy(key_block, kd, sizeof(kd));
    } else {
        memcpy(key_block, pw, pwlen);
    }
    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; i++) {
        ipad[i] = key_block[i] ^ 0x36;
        opad[i] = key_block[i] ^ 0x5C;
    }

    mbedtls_md_context_t ctx;
    mbedtls_md_init(&ctx);
    if (mbedtls_md_setup(&ctx, md, 0) != 0) {
        mbedtls_md_free(&ctx);
        memset(out, 0, outlen);
        return;
    }

    uint8_t u[32];
    uint8_t t[32];
    uint8_t inner[32];
    uint8_t msg[64];
    size_t done = 0;
    uint32_t block = 1;
    while (done < outlen) {
        size_t mlen = saltlen + 4;
        if (mlen > sizeof(msg)) {
            mlen = sizeof(msg);
        }
        memcpy(msg, salt, saltlen > sizeof(msg) - 4 ? sizeof(msg) - 4 : saltlen);
        msg[mlen - 4] = (uint8_t)(block >> 24);
        msg[mlen - 3] = (uint8_t)(block >> 16);
        msg[mlen - 2] = (uint8_t)(block >> 8);
        msg[mlen - 1] = (uint8_t)block;

        mbedtls_md_starts(&ctx);
        mbedtls_md_update(&ctx, ipad, sizeof(ipad));
        mbedtls_md_update(&ctx, msg, mlen);
        mbedtls_md_finish(&ctx, inner);
        mbedtls_md_starts(&ctx);
        mbedtls_md_update(&ctx, opad, sizeof(opad));
        mbedtls_md_update(&ctx, inner, sizeof(inner));
        mbedtls_md_finish(&ctx, u);
        memcpy(t, u, sizeof(t));

        for (uint32_t j = 1; j < iterations; j++) {
            mbedtls_md_starts(&ctx);
            mbedtls_md_update(&ctx, ipad, sizeof(ipad));
            mbedtls_md_update(&ctx, u, sizeof(u));
            mbedtls_md_finish(&ctx, inner);
            mbedtls_md_starts(&ctx);
            mbedtls_md_update(&ctx, opad, sizeof(opad));
            mbedtls_md_update(&ctx, inner, sizeof(inner));
            mbedtls_md_finish(&ctx, u);
            for (int k = 0; k < 32; k++) {
                t[k] ^= u[k];
            }
            if ((j & 0x3FF) == 0) {
                vTaskDelay(1);
            }
        }
        size_t n = outlen - done < 32 ? outlen - done : 32;
        memcpy(out + done, t, n);
        done += n;
        block++;
    }
    mbedtls_md_free(&ctx);
}

/* One HMAC-SHA256 using pre-hashed ipad/opad states.  Each call is only two
 * SHA-256 block compressions, with no PSA dispatch or hardware lock. */
static void hmac_sha256_sw(const mbedtls_sha256_context *inner_base,
                           const mbedtls_sha256_context *outer_base,
                           const uint8_t *msg, size_t len, uint8_t out[32])
{
    mbedtls_sha256_context ctx;
    uint8_t inner[32];

    mbedtls_sha256_clone(&ctx, inner_base);
    mbedtls_sha256_update(&ctx, msg, len);
    mbedtls_sha256_finish(&ctx, inner);   /* also frees ctx */

    mbedtls_sha256_clone(&ctx, outer_base);
    mbedtls_sha256_update(&ctx, inner, sizeof(inner));
    mbedtls_sha256_finish(&ctx, out);     /* also frees ctx */
}

/* PBKDF2-HMAC-SHA256 on the built-in software SHA-256 backend. */
static void pbkdf2_sha256_fast(const uint8_t *pw, size_t pwlen, const uint8_t *salt, size_t saltlen,
                               uint32_t iterations, uint8_t *out, size_t outlen)
{
    if (iterations == 0) {
        iterations = 1;
    }

    uint8_t key_block[64] = { 0 };
    if (pwlen > sizeof(key_block)) {
        uint8_t kd[32];
        mbedtls_sha256(pw, pwlen, kd, 0);
        memcpy(key_block, kd, sizeof(kd));
    } else {
        memcpy(key_block, pw, pwlen);
    }

    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; i++) {
        ipad[i] = key_block[i] ^ 0x36;
        opad[i] = key_block[i] ^ 0x5C;
    }

    mbedtls_sha256_context inner_base, outer_base;
    mbedtls_sha256_init(&inner_base);
    mbedtls_sha256_starts(&inner_base, 0);
    mbedtls_sha256_update(&inner_base, ipad, sizeof(ipad));

    mbedtls_sha256_init(&outer_base);
    mbedtls_sha256_starts(&outer_base, 0);
    mbedtls_sha256_update(&outer_base, opad, sizeof(opad));

    uint8_t u[32], t[32], msg[64];
    size_t done = 0;
    uint32_t block = 1;
    while (done < outlen) {
        size_t mlen = saltlen + 4;
        if (mlen > sizeof(msg)) {
            mlen = sizeof(msg);
        }
        memcpy(msg, salt, saltlen > sizeof(msg) - 4 ? sizeof(msg) - 4 : saltlen);
        msg[mlen - 4] = (uint8_t)(block >> 24);
        msg[mlen - 3] = (uint8_t)(block >> 16);
        msg[mlen - 2] = (uint8_t)(block >> 8);
        msg[mlen - 1] = (uint8_t)block;

        hmac_sha256_sw(&inner_base, &outer_base, msg, mlen, u);
        memcpy(t, u, sizeof(t));

        for (uint32_t j = 1; j < iterations; j++) {
            hmac_sha256_sw(&inner_base, &outer_base, u, sizeof(u), u);
            for (int k = 0; k < 32; k++) {
                t[k] ^= u[k];
            }
            if ((j & 0x3FF) == 0) {
                vTaskDelay(1);
            }
        }
        size_t n = outlen - done < 32 ? outlen - done : 32;
        memcpy(out + done, t, n);
        done += n;
        block++;
    }

    mbedtls_sha256_free(&inner_base);
    mbedtls_sha256_free(&outer_base);
}

#ifdef PBKDF2_HAVE_HW_SHA

/* Finish a single SHA-256 block: place the 0x80 marker, zero fill and the
 * 64-bit big-endian bit length.  `prefix_len` is the number of bytes already
 * absorbed into the running state (64 for the ipad/opad block). */
static void sha256_pad_block(uint8_t blk[64], size_t mlen, size_t prefix_len)
{
    blk[mlen] = 0x80;
    memset(blk + mlen + 1, 0, 64 - mlen - 1);
    uint64_t bits = (uint64_t)(prefix_len + mlen) * 8;
    for (int i = 0; i < 8; i++) {
        blk[63 - i] = (uint8_t)(bits >> (8 * i));
    }
}

/* PBKDF2-HMAC-SHA256 using the ESP SHA engine directly.  The ipad/opad
 * prefix states are computed once, then each iteration is exactly two block
 * compressions (inner and outer) with the engine locked for a whole batch. */
static void pbkdf2_sha256_hw(const uint8_t *pw, size_t pwlen, const uint8_t *salt, size_t saltlen,
                             uint32_t iterations, uint8_t *out, size_t outlen)
{
    if (iterations == 0) {
        iterations = 1;
    }
    if (saltlen > 51) {
        /* This fast path pads in a single block; the software path handles
         * the rare long-salt case.  Passwords always use a 16-byte salt. */
        pbkdf2_sha256_fast(pw, pwlen, salt, saltlen, iterations, out, outlen);
        return;
    }

    uint8_t key_block[64] = { 0 };
    if (pwlen > sizeof(key_block)) {
        uint8_t kd[32];
        mbedtls_sha256(pw, pwlen, kd, 0);
        memcpy(key_block, kd, sizeof(kd));
    } else {
        memcpy(key_block, pw, pwlen);
    }

    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; i++) {
        ipad[i] = key_block[i] ^ 0x36;
        opad[i] = key_block[i] ^ 0x5C;
    }

    uint32_t inner_state[8], outer_state[8];
    uint32_t u[8], t[8], inner[8];
    uint8_t blk[64] __attribute__((aligned(4)));

    esp_sha_acquire_hardware();
    esp_sha_set_mode(SHA2_256);
    esp_sha_block(SHA2_256, ipad, true);
    esp_sha_read_digest_state(SHA2_256, inner_state);
    esp_sha_block(SHA2_256, opad, true);
    esp_sha_read_digest_state(SHA2_256, outer_state);

    size_t done = 0;
    uint32_t block = 1;
    while (done < outlen) {
        size_t mlen = saltlen + 4;
        memcpy(blk, salt, saltlen);
        blk[mlen - 4] = (uint8_t)(block >> 24);
        blk[mlen - 3] = (uint8_t)(block >> 16);
        blk[mlen - 2] = (uint8_t)(block >> 8);
        blk[mlen - 1] = (uint8_t)block;
        sha256_pad_block(blk, mlen, 64);

        esp_sha_write_digest_state(SHA2_256, inner_state);
        esp_sha_block(SHA2_256, blk, false);
        esp_sha_read_digest_state(SHA2_256, inner);

        /* U1 = SHA256(opad || SHA256(ipad || salt || block)) */
        memcpy(blk, inner, 32);
        sha256_pad_block(blk, 32, 64);
        esp_sha_write_digest_state(SHA2_256, outer_state);
        esp_sha_block(SHA2_256, blk, false);
        esp_sha_read_digest_state(SHA2_256, u);
        memcpy(t, u, sizeof(t));

        for (uint32_t j = 1; j < iterations; j++) {
            /* inner = SHA256(ipad || U) */
            memcpy(blk, u, 32);
            sha256_pad_block(blk, 32, 64);
            esp_sha_write_digest_state(SHA2_256, inner_state);
            esp_sha_block(SHA2_256, blk, false);
            esp_sha_read_digest_state(SHA2_256, inner);

            /* U = SHA256(opad || inner) */
            memcpy(blk, inner, 32);
            sha256_pad_block(blk, 32, 64);
            esp_sha_write_digest_state(SHA2_256, outer_state);
            esp_sha_block(SHA2_256, blk, false);
            esp_sha_read_digest_state(SHA2_256, u);

            for (int k = 0; k < 8; k++) {
                t[k] ^= u[k];
            }

            /* Do not hold the shared SHA/AES lock for the whole hash; TLS
             * and the mailer need the engine too. */
            if ((j & 0xFFF) == 0) {
                esp_sha_release_hardware();
                vTaskDelay(1);
                esp_sha_acquire_hardware();
                esp_sha_set_mode(SHA2_256);
            }
        }

        size_t n = outlen - done < 32 ? outlen - done : 32;
        memcpy(out + done, t, n);
        done += n;
        block++;
    }

    esp_sha_release_hardware();
}

#endif /* PBKDF2_HAVE_HW_SHA */

static void pbkdf2_sha256_selftest(void)
{
    static const uint8_t salt[16] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
    };
    /* PBKDF2-HMAC-SHA256("selftest", 00..0f, 2, 32), from an independent
     * implementation.  Using a fixed vector keeps the check independent of
     * PSA initialization, which happens later in the boot. */
    static const uint8_t expected[32] = {
        0xc7, 0xac, 0x05, 0xa4, 0x9e, 0xf6, 0x27, 0xef,
        0xfd, 0xce, 0x87, 0x87, 0xf7, 0xf4, 0x13, 0x0d,
        0x58, 0x00, 0xd4, 0x1f, 0x51, 0x40, 0xd0, 0xc2,
        0xdf, 0x53, 0xd4, 0xd8, 0xcf, 0xf1, 0xd6, 0x8e
    };
    uint8_t fast[32];
    pbkdf2_sha256_fast((const uint8_t *)"selftest", 8, salt, sizeof(salt), 2, fast, sizeof(fast));
    s_pbkdf2_fast = util_ct_equal(fast, expected, sizeof(fast));
    if (!s_pbkdf2_fast) {
        ALOGE(TAG, "PBKDF2 software self-test FAILED; using reference path");
    }

#ifdef PBKDF2_HAVE_HW_SHA
    {
        static const uint8_t salt20[20] = {
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
            0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
            0x20, 0x21, 0x22, 0x23
        };
        static const uint8_t salt32[32] = {
            0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
            0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f,
            0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
            0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f
        };
        uint8_t hw[32], sw[32];
        bool ok;

        /* Known vector first, then cross-check against the already verified
         * software path with different salt lengths and iteration counts. */
        pbkdf2_sha256_hw((const uint8_t *)"selftest", 8, salt, sizeof(salt), 2, hw, sizeof(hw));
        ok = util_ct_equal(hw, expected, sizeof(hw));

        if (ok && s_pbkdf2_fast) {
            pbkdf2_sha256_hw((const uint8_t *)"selftest-2", 10, salt20, sizeof(salt20), 5,
                             hw, sizeof(hw));
            pbkdf2_sha256_fast((const uint8_t *)"selftest-2", 10, salt20, sizeof(salt20), 5,
                               sw, sizeof(sw));
            ok = util_ct_equal(hw, sw, sizeof(hw));

            pbkdf2_sha256_hw((const uint8_t *)"selftest-3", 10, salt32, sizeof(salt32), 3,
                             hw, sizeof(hw));
            pbkdf2_sha256_fast((const uint8_t *)"selftest-3", 10, salt32, sizeof(salt32), 3,
                               sw, sizeof(sw));
            ok = ok && util_ct_equal(hw, sw, sizeof(hw));

            /* Cross the batch boundary where the SHA/AES lock is released and
             * the engine is re-acquired, so that path is covered too. */
            pbkdf2_sha256_hw((const uint8_t *)"selftest-4", 10, salt, sizeof(salt), 5000,
                             hw, sizeof(hw));
            pbkdf2_sha256_fast((const uint8_t *)"selftest-4", 10, salt, sizeof(salt), 5000,
                               sw, sizeof(sw));
            ok = ok && util_ct_equal(hw, sw, sizeof(hw));
        }

        s_pbkdf2_hw = ok;
        if (!ok) {
            ALOGE(TAG, "PBKDF2 hardware self-test FAILED; using software path");
        }
    }
#endif
}

static void hash_password(const char *password, const uint8_t salt[16], uint8_t out[32])
{
    int64_t t0 = esp_timer_get_time();
#ifdef PBKDF2_HAVE_HW_SHA
    if (s_pbkdf2_hw) {
        pbkdf2_sha256_hw((const uint8_t *)password, strlen(password), salt, 16,
                         PBKDF2_ITERATIONS, out, 32);
    } else
#endif
    if (s_pbkdf2_fast) {
        pbkdf2_sha256_fast((const uint8_t *)password, strlen(password), salt, 16,
                           PBKDF2_ITERATIONS, out, 32);
    } else {
        pbkdf2_sha256_legacy((const uint8_t *)password, strlen(password), salt, 16,
                             PBKDF2_ITERATIONS, out, 32);
    }
    int64_t dt = esp_timer_get_time() - t0;
    s_last_hash_ms = (uint32_t)(dt / 1000);
}

uint32_t auth_hash_duration_ms(void)
{
    uint32_t ms = s_last_hash_ms;
    if (ms < 1) {
        ms = 1;
    }
    if (ms > 5000) {
        ms = 5000;
    }
    return ms;
}

static esp_err_t users_save_locked(void)
{
    cJSON *arr = cJSON_CreateArray();
    if (!arr) {
        return ESP_ERR_NO_MEM;
    }
    for (int i = 0; i < s_user_count; i++) {
        user_rec_t *u = &s_users[i];
        cJSON *o = cJSON_CreateObject();
        cJSON_AddStringToObject(o, "username", u->username);
        cJSON_AddStringToObject(o, "role", u->role);
        char salt_hex[33], hash_hex[65];
        util_hex(u->salt, sizeof(u->salt), salt_hex, sizeof(salt_hex));
        util_hex(u->hash, sizeof(u->hash), hash_hex, sizeof(hash_hex));
        cJSON_AddStringToObject(o, "salt", salt_hex);
        cJSON_AddStringToObject(o, "hash", hash_hex);
        cJSON_AddNumberToObject(o, "quotaLimit", u->quota_limit);
        cJSON_AddStringToObject(o, "quotaMonth", u->quota_month);
        cJSON_AddNumberToObject(o, "quotaUsed", u->quota_used);
        cJSON_AddNumberToObject(o, "created", u->created);
        cJSON_AddItemToArray(arr, o);
    }
    char *text = cJSON_PrintUnformatted(arr);
    cJSON_Delete(arr);
    if (!text) {
        return ESP_ERR_NO_MEM;
    }
    esp_err_t err = store_nvs_set_blob("users", text, strlen(text));
    free(text);
    if (err == ESP_OK) {
        s_users_dirty = false;
        s_users_last_save_ms = util_now_ms();
    }
    return err;
}

static void users_load(void)
{
    s_user_count = 0;
    char *text = NULL;
    size_t len = 0;
    if (store_nvs_get_alloc("users", &text, &len) != ESP_OK) {
        return;
    }
    cJSON *arr = cJSON_Parse(text);
    free(text);
    if (!arr) {
        return;
    }
    const cJSON *o;
    cJSON_ArrayForEach(o, arr) {
        if (s_user_count >= MAX_USERS) {
            break;
        }
        user_rec_t *u = &s_users[s_user_count];
        memset(u, 0, sizeof(*u));
        util_strlcpy(u->username, util_json_str(o, "username", ""), sizeof(u->username));
        util_strlcpy(u->role, util_json_str(o, "role", ROLE_USER), sizeof(u->role));
        const char *salt = util_json_str(o, "salt", "");
        const char *hash = util_json_str(o, "hash", "");
        if (!u->username[0] || util_unhex(salt, u->salt, sizeof(u->salt)) != 16 ||
            util_unhex(hash, u->hash, sizeof(u->hash)) != 32) {
            continue;
        }
        u->quota_limit = (uint32_t)util_json_int(o, "quotaLimit", 0);
        util_strlcpy(u->quota_month, util_json_str(o, "quotaMonth", ""), sizeof(u->quota_month));
        u->quota_used = (uint32_t)util_json_int(o, "quotaUsed", 0);
        u->created = (uint32_t)util_json_int(o, "created", 0);
        s_user_count++;
    }
    cJSON_Delete(arr);
}

static esp_err_t keys_save_locked(void)
{
    cJSON *arr = cJSON_CreateArray();
    if (!arr) {
        return ESP_ERR_NO_MEM;
    }
    for (int i = 0; i < s_key_count; i++) {
        apikey_rec_t *k = &s_keys[i];
        cJSON *o = cJSON_CreateObject();
        cJSON_AddStringToObject(o, "id", k->id);
        cJSON_AddStringToObject(o, "user", k->user);
        char hash_hex[65];
        util_hex(k->hash, sizeof(k->hash), hash_hex, sizeof(hash_hex));
        cJSON_AddStringToObject(o, "hash", hash_hex);
        cJSON_AddNumberToObject(o, "created", k->created);
        cJSON_AddNumberToObject(o, "lastUsed", k->last_used);
        cJSON_AddBoolToObject(o, "enabled", k->enabled);
        cJSON_AddItemToArray(arr, o);
    }
    char *text = cJSON_PrintUnformatted(arr);
    cJSON_Delete(arr);
    if (!text) {
        return ESP_ERR_NO_MEM;
    }
    esp_err_t err = store_nvs_set_blob("apikeys", text, strlen(text));
    free(text);
    if (err == ESP_OK) {
        s_keys_dirty = false;
        s_keys_last_save_ms = util_now_ms();
    }
    return err;
}

static void keys_load(void)
{
    s_key_count = 0;
    char *text = NULL;
    size_t len = 0;
    if (store_nvs_get_alloc("apikeys", &text, &len) != ESP_OK) {
        return;
    }
    cJSON *arr = cJSON_Parse(text);
    free(text);
    if (!arr) {
        return;
    }
    const cJSON *o;
    cJSON_ArrayForEach(o, arr) {
        if (s_key_count >= MAX_API_KEYS) {
            break;
        }
        apikey_rec_t *k = &s_keys[s_key_count];
        memset(k, 0, sizeof(*k));
        util_strlcpy(k->id, util_json_str(o, "id", ""), sizeof(k->id));
        util_strlcpy(k->user, util_json_str(o, "user", ""), sizeof(k->user));
        const char *hash = util_json_str(o, "hash", "");
        if (!k->id[0] || util_unhex(hash, k->hash, sizeof(k->hash)) != 32) {
            continue;
        }
        k->created = (uint32_t)util_json_int(o, "created", 0);
        k->last_used = (uint32_t)util_json_int(o, "lastUsed", 0);
        k->enabled = util_json_bool(o, "enabled", true);
        s_key_count++;
    }
    cJSON_Delete(arr);
}

esp_err_t auth_init(void)
{
    if (!s_mutex) {
        s_mutex = xSemaphoreCreateMutex();
    }
    if (!s_mutex) {
        return ESP_ERR_NO_MEM;
    }
    pbkdf2_sha256_selftest();
    const char *backend = s_pbkdf2_fast ? "software" : "reference";
#ifdef PBKDF2_HAVE_HW_SHA
    if (s_pbkdf2_hw) {
        backend = "hardware";
    }
#endif
    ALOGI(TAG, "PBKDF2 backend: %s, %u iters", backend, (unsigned)PBKDF2_ITERATIONS);
    users_load();
    keys_load();
    ALOGI(TAG, "%d user(s), %d API key(s)", s_user_count, s_key_count);
    return ESP_OK;
}

bool auth_need_setup(void)
{
    if (!s_mutex) {
        return s_user_count == 0;
    }
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    bool need = s_user_count == 0;
    xSemaphoreGive(s_mutex);
    return need;
}

int auth_user_count(void)
{
    return s_user_count;
}

bool auth_user_exists(const char *username)
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    bool ok = find_user(username) >= 0;
    xSemaphoreGive(s_mutex);
    return ok;
}

bool auth_user_is_admin(const char *username)
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    int i = find_user(username);
    bool ok = i >= 0 && strcmp(s_users[i].role, ROLE_ADMIN) == 0;
    xSemaphoreGive(s_mutex);
    return ok;
}

bool auth_user_check_password(const char *username, const char *password, bool *hashed)
{
    uint8_t salt[16];
    uint8_t expected[32];

    if (hashed) {
        *hashed = false;
    }
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    int i = find_user(username);
    if (i < 0) {
        xSemaphoreGive(s_mutex);
        return false;
    }
    memcpy(salt, s_users[i].salt, sizeof(salt));
    memcpy(expected, s_users[i].hash, sizeof(expected));
    xSemaphoreGive(s_mutex);

    uint8_t hash[32];
    if (hashed) {
        *hashed = true;
    }
    hash_password(password, salt, hash);
    return util_ct_equal(hash, expected, sizeof(hash));
}

esp_err_t auth_user_add(const char *username, const char *password, const char *role,
                        uint32_t quota, char *err, size_t errlen)
{
    if (!valid_username(username)) {
        snprintf(err, errlen, "username must be 1-32 chars: letters, digits, _ - .");
        return ESP_ERR_INVALID_ARG;
    }
    if (!password || strlen(password) < 8 || strlen(password) > 128) {
        snprintf(err, errlen, "password must be 8-128 characters");
        return ESP_ERR_INVALID_ARG;
    }
    if (strcmp(role, ROLE_ADMIN) != 0 && strcmp(role, ROLE_USER) != 0) {
        snprintf(err, errlen, "role must be admin or user");
        return ESP_ERR_INVALID_ARG;
    }

    uint8_t salt[16];
    uint8_t hash[32];
    util_random_bytes(salt, sizeof(salt));
    hash_password(password, salt, hash);

    xSemaphoreTake(s_mutex, portMAX_DELAY);
    if (find_user(username) >= 0) {
        snprintf(err, errlen, "user already exists");
        xSemaphoreGive(s_mutex);
        return ESP_ERR_INVALID_STATE;
    }
    if (s_user_count >= MAX_USERS) {
        snprintf(err, errlen, "user limit reached");
        xSemaphoreGive(s_mutex);
        return ESP_ERR_NO_MEM;
    }
    user_rec_t *u = &s_users[s_user_count];
    memset(u, 0, sizeof(*u));
    util_strlcpy(u->username, username, sizeof(u->username));
    util_strlcpy(u->role, role, sizeof(u->role));
    memcpy(u->salt, salt, sizeof(salt));
    memcpy(u->hash, hash, sizeof(hash));
    u->quota_limit = quota;
    current_month(u->quota_month);
    u->quota_used = 0;
    u->created = (uint32_t)time(NULL);
    s_user_count++;
    esp_err_t e = users_save_locked();
    if (e != ESP_OK) {
        s_user_count--;
        snprintf(err, errlen, "failed to save users");
    }
    xSemaphoreGive(s_mutex);
    return e;
}

esp_err_t auth_user_update(const char *username, const char *role, int quota,
                           const char *password, char *err, size_t errlen)
{
    bool change_password = password && password[0];
    uint8_t salt[16];
    uint8_t hash[32];
    if (change_password) {
        if (strlen(password) < 8 || strlen(password) > 128) {
            snprintf(err, errlen, "password must be 8-128 characters");
            return ESP_ERR_INVALID_ARG;
        }
        util_random_bytes(salt, sizeof(salt));
        hash_password(password, salt, hash);
    }

    xSemaphoreTake(s_mutex, portMAX_DELAY);
    int i = find_user(username);
    if (i < 0) {
        snprintf(err, errlen, "user not found");
        xSemaphoreGive(s_mutex);
        return ESP_ERR_NOT_FOUND;
    }
    user_rec_t *u = &s_users[i];
    bool role_changed = false;
    if (role && role[0] && strcmp(role, u->role) != 0) {
        if (strcmp(role, ROLE_ADMIN) != 0 && strcmp(role, ROLE_USER) != 0) {
            snprintf(err, errlen, "role must be admin or user");
            xSemaphoreGive(s_mutex);
            return ESP_ERR_INVALID_ARG;
        }
        if (strcmp(u->role, ROLE_ADMIN) == 0 && strcmp(role, ROLE_USER) == 0) {
            int admins = 0;
            for (int j = 0; j < s_user_count; j++) {
                if (strcmp(s_users[j].role, ROLE_ADMIN) == 0) {
                    admins++;
                }
            }
            if (admins <= 1) {
                snprintf(err, errlen, "cannot demote the last admin");
                xSemaphoreGive(s_mutex);
                return ESP_ERR_INVALID_STATE;
            }
        }
        util_strlcpy(u->role, role, sizeof(u->role));
        role_changed = true;
    }
    if (quota >= 0) {
        u->quota_limit = (uint32_t)quota;
    }
    if (change_password) {
        memcpy(u->salt, salt, sizeof(salt));
        memcpy(u->hash, hash, sizeof(hash));
    }
    esp_err_t e = users_save_locked();
    if (e != ESP_OK) {
        snprintf(err, errlen, "failed to save users");
    }
    if (role_changed) {
        /* A role change must not leave the old privilege level alive in an
         * existing session.  Invalidate under the lock instead of calling
         * auth_sessions_destroy_user(), which would re-take s_mutex. */
        for (int j = 0; j < MAX_SESSIONS; j++) {
            if (s_sessions[j].used && strcmp(s_sessions[j].user, username) == 0) {
                s_sessions[j].used = false;
            }
        }
    }
    xSemaphoreGive(s_mutex);
    return e;
}

esp_err_t auth_user_delete(const char *username, char *err, size_t errlen)
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    int i = find_user(username);
    if (i < 0) {
        snprintf(err, errlen, "user not found");
        xSemaphoreGive(s_mutex);
        return ESP_ERR_NOT_FOUND;
    }
    if (strcmp(s_users[i].role, ROLE_ADMIN) == 0) {
        int admins = 0;
        for (int j = 0; j < s_user_count; j++) {
            if (strcmp(s_users[j].role, ROLE_ADMIN) == 0) {
                admins++;
            }
        }
        if (admins <= 1) {
            snprintf(err, errlen, "cannot delete the last admin");
            xSemaphoreGive(s_mutex);
            return ESP_ERR_INVALID_STATE;
        }
    }
    for (int j = i; j < s_user_count - 1; j++) {
        s_users[j] = s_users[j + 1];
    }
    s_user_count--;
    /* Remove API keys owned by this user. */
    int w = 0;
    for (int j = 0; j < s_key_count; j++) {
        if (strcmp(s_keys[j].user, username) != 0) {
            if (w != j) {
                s_keys[w] = s_keys[j];
            }
            w++;
        }
    }
    s_key_count = w;
    esp_err_t ke = keys_save_locked();
    esp_err_t e = users_save_locked();
    if (ke != ESP_OK) {
        /* Without this the deleted user's keys would come back from NVS on the
         * next boot, even though they are already gone from RAM. */
        ALOGW(TAG, "failed to save API keys after deleting user: %s",
              esp_err_to_name(ke));
        snprintf(err, errlen, "failed to save API keys");
        e = ke;
    } else if (e != ESP_OK) {
        snprintf(err, errlen, "failed to save users");
    }
    xSemaphoreGive(s_mutex);
    auth_sessions_destroy_user(username);
    return e;
}

cJSON *auth_users_json(void)
{
    cJSON *arr = cJSON_CreateArray();
    if (!arr) {
        return NULL;
    }
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    for (int i = 0; i < s_user_count; i++) {
        user_rec_t *u = &s_users[i];
        cJSON *o = cJSON_CreateObject();
        cJSON_AddStringToObject(o, "username", u->username);
        cJSON_AddStringToObject(o, "role", u->role);
        cJSON_AddNumberToObject(o, "quotaLimit", u->quota_limit);
        cJSON_AddNumberToObject(o, "quotaUsed", u->quota_used);
        cJSON_AddStringToObject(o, "quotaMonth", u->quota_month);
        cJSON_AddNumberToObject(o, "created", u->created);
        cJSON_AddItemToArray(arr, o);
    }
    xSemaphoreGive(s_mutex);
    return arr;
}

bool auth_user_quota_check(const char *username, int parts)
{
    if (parts <= 0) {
        return true;
    }
    bool ok = false;
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    int i = find_user(username);
    if (i >= 0) {
        user_rec_t *u = &s_users[i];
        char month[8];
        current_month(month);
        if (strcmp(month, "0000-00") != 0 && strcmp(month, u->quota_month) != 0) {
            util_strlcpy(u->quota_month, month, sizeof(u->quota_month));
            u->quota_used = 0;
        }
        if (u->quota_limit == 0 || u->quota_used + (uint32_t)parts <= u->quota_limit) {
            u->quota_used += (uint32_t)parts;
            /* Persisted in the background by auth_periodic(): keep the flash
             * commit out of the /api/send request path. */
            s_users_dirty = true;
            ok = true;
        }
    }
    xSemaphoreGive(s_mutex);
    return ok;
}

void auth_user_quota_refund(const char *username, int parts)
{
    if (parts <= 0) {
        return;
    }
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    int i = find_user(username);
    if (i >= 0) {
        user_rec_t *u = &s_users[i];
        if ((uint32_t)parts >= u->quota_used) {
            u->quota_used = 0;
        } else {
            u->quota_used -= (uint32_t)parts;
        }
        s_users_dirty = true;
    }
    xSemaphoreGive(s_mutex);
}

void auth_user_quota_json(const char *username, cJSON *out)
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    int i = find_user(username);
    if (i < 0) {
        xSemaphoreGive(s_mutex);
        return;
    }
    user_rec_t *u = &s_users[i];
    char month[8];
    current_month(month);
    uint32_t used = u->quota_used;
    if (strcmp(month, "0000-00") != 0 && strcmp(month, u->quota_month) != 0) {
        used = 0;
    }
    cJSON_AddNumberToObject(out, "limit", u->quota_limit);
    cJSON_AddNumberToObject(out, "used", used);
    cJSON_AddStringToObject(out, "month", u->quota_month);
    if (u->quota_limit == 0) {
        cJSON_AddNumberToObject(out, "remaining", -1);
    } else {
        cJSON_AddNumberToObject(out, "remaining", u->quota_limit > used ? u->quota_limit - used : 0);
    }
    xSemaphoreGive(s_mutex);
}

esp_err_t auth_session_create(const char *username, char *token, size_t token_len,
                              char *csrf, size_t csrf_len)
{
    if (token_len < 33 || csrf_len < 33) {
        return ESP_ERR_INVALID_ARG;
    }
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    int ui = find_user(username);
    if (ui < 0) {
        xSemaphoreGive(s_mutex);
        return ESP_ERR_NOT_FOUND;
    }
    int slot = -1;
    uint64_t now = util_now_ms();
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (!s_sessions[i].used || s_sessions[i].expires_ms <= now) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        uint64_t oldest = UINT64_MAX;
        for (int i = 0; i < MAX_SESSIONS; i++) {
            if (s_sessions[i].expires_ms < oldest) {
                oldest = s_sessions[i].expires_ms;
                slot = i;
            }
        }
    }
    session_t *s = &s_sessions[slot];
    memset(s, 0, sizeof(*s));
    util_random_hex(s->token, 16);
    util_random_hex(s->csrf, 16);
    util_strlcpy(s->user, username, sizeof(s->user));
    util_strlcpy(s->role, s_users[ui].role, sizeof(s->role));
    s->expires_ms = now + (uint64_t)SESSION_TTL_S * 1000ULL;
    s->used = true;
    util_strlcpy(token, s->token, token_len);
    util_strlcpy(csrf, s->csrf, csrf_len);
    xSemaphoreGive(s_mutex);
    return ESP_OK;
}

bool auth_session_validate(const char *token, char *username, size_t username_len,
                           char *role, size_t role_len, char *csrf, size_t csrf_len)
{
    if (!token || !token[0]) {
        return false;
    }
    bool ok = false;
    uint64_t now = util_now_ms();
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    size_t token_len = strlen(token);
    for (int i = 0; i < MAX_SESSIONS; i++) {
        session_t *s = &s_sessions[i];
        if (s->used && token_len == strlen(s->token) &&
            util_ct_equal(s->token, token, token_len)) {
            if (s->expires_ms <= now) {
                s->used = false;
            } else {
                if (username) util_strlcpy(username, s->user, username_len);
                if (role) util_strlcpy(role, s->role, role_len);
                if (csrf) util_strlcpy(csrf, s->csrf, csrf_len);
                ok = true;
            }
            break;
        }
    }
    xSemaphoreGive(s_mutex);
    return ok;
}

void auth_session_destroy(const char *token)
{
    if (!token) {
        return;
    }
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (s_sessions[i].used && strcmp(s_sessions[i].token, token) == 0) {
            s_sessions[i].used = false;
            break;
        }
    }
    xSemaphoreGive(s_mutex);
}

void auth_sessions_destroy_user(const char *username)
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (s_sessions[i].used && strcmp(s_sessions[i].user, username) == 0) {
            s_sessions[i].used = false;
        }
    }
    xSemaphoreGive(s_mutex);
}

esp_err_t auth_apikey_create(const char *username, char *id_out, size_t id_len,
                             char *key_out, size_t key_len, char *err, size_t errlen)
{
    if (key_len < 56 || id_len < 9) {
        snprintf(err, errlen, "internal key buffer too small");
        return ESP_ERR_INVALID_ARG;
    }
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    if (find_user(username) < 0) {
        snprintf(err, errlen, "user not found");
        xSemaphoreGive(s_mutex);
        return ESP_ERR_NOT_FOUND;
    }
    int mine = 0;
    for (int i = 0; i < s_key_count; i++) {
        if (strcmp(s_keys[i].user, username) == 0) {
            mine++;
        }
    }
    if (mine >= 8) {
        snprintf(err, errlen, "per-user API key limit reached (8)");
        xSemaphoreGive(s_mutex);
        return ESP_ERR_NO_MEM;
    }
    if (s_key_count >= MAX_API_KEYS) {
        snprintf(err, errlen, "global API key limit reached (32)");
        xSemaphoreGive(s_mutex);
        return ESP_ERR_NO_MEM;
    }
    char id[9];
    bool unique;
    do {
        util_random_hex(id, 4);
        unique = true;
        for (int i = 0; i < s_key_count; i++) {
            if (strcmp(s_keys[i].id, id) == 0) {
                unique = false;
                break;
            }
        }
    } while (!unique);

    char secret[64];
    util_random_b64url(secret, 32);
    snprintf(key_out, key_len, "tg_%s_%s", id, secret);

    apikey_rec_t *k = &s_keys[s_key_count];
    memset(k, 0, sizeof(*k));
    util_strlcpy(k->id, id, sizeof(k->id));
    util_strlcpy(k->user, username, sizeof(k->user));
    util_sha256(key_out, strlen(key_out), k->hash);
    k->created = (uint32_t)time(NULL);
    k->enabled = true;
    s_key_count++;
    esp_err_t e = keys_save_locked();
    if (e != ESP_OK) {
        s_key_count--;
        snprintf(err, errlen, "failed to save API key");
    } else {
        util_strlcpy(id_out, id, id_len);
    }
    xSemaphoreGive(s_mutex);
    return e;
}

apikey_result_t auth_apikey_verify(const char *key, char *username, size_t username_len,
                                   char *id_out, size_t id_len)
{
    if (!key || strncmp(key, "tg_", 3) != 0 || strlen(key) < 12) {
        return APIKEY_INVALID;
    }
    char id[9];
    const char *p = key + 3;
    const char *us = strchr(p, '_');
    if (!us || us - p != 8) {
        return APIKEY_INVALID;
    }
    memcpy(id, p, 8);
    id[8] = '\0';

    uint8_t hash[32];
    util_sha256(key, strlen(key), hash);

    xSemaphoreTake(s_mutex, portMAX_DELAY);
    int found = -1;
    for (int i = 0; i < s_key_count; i++) {
        if (strcmp(s_keys[i].id, id) == 0) {
            found = i;
            break;
        }
    }
    if (found < 0) {
        xSemaphoreGive(s_mutex);
        return APIKEY_INVALID;
    }
    apikey_rec_t *k = &s_keys[found];
    if (!k->enabled) {
        xSemaphoreGive(s_mutex);
        return APIKEY_DISABLED;
    }
    if (!util_ct_equal(hash, k->hash, sizeof(hash))) {
        xSemaphoreGive(s_mutex);
        return APIKEY_INVALID;
    }
    uint32_t now = (uint32_t)(util_now_ms() / 1000);
    if (now - k->rate_window >= 60) {
        k->rate_window = now;
        k->rate_count = 0;
    }
    if (k->rate_count >= API_KEY_RATE_PER_MIN) {
        xSemaphoreGive(s_mutex);
        return APIKEY_RATE;
    }
    k->rate_count++;
    k->last_used = (uint32_t)time(NULL);
    k->dirty = true;
    s_keys_dirty = true;
    if (username) {
        util_strlcpy(username, k->user, username_len);
    }
    if (id_out) {
        util_strlcpy(id_out, k->id, id_len);
    }
    xSemaphoreGive(s_mutex);
    return APIKEY_OK;
}

int auth_apikey_count_for(const char *username)
{
    int n = 0;
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    for (int i = 0; i < s_key_count; i++) {
        if (strcmp(s_keys[i].user, username) == 0) {
            n++;
        }
    }
    xSemaphoreGive(s_mutex);
    return n;
}

cJSON *auth_apikeys_json(const char *only_user, bool is_admin)
{
    cJSON *arr = cJSON_CreateArray();
    if (!arr) {
        return NULL;
    }
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    for (int i = 0; i < s_key_count; i++) {
        apikey_rec_t *k = &s_keys[i];
        if (only_user && strcmp(k->user, only_user) != 0) {
            continue;
        }
        if (!is_admin && !only_user) {
            continue;
        }
        cJSON *o = cJSON_CreateObject();
        cJSON_AddStringToObject(o, "id", k->id);
        cJSON_AddStringToObject(o, "user", k->user);
        cJSON_AddNumberToObject(o, "created", k->created);
        cJSON_AddNumberToObject(o, "lastUsed", k->last_used);
        cJSON_AddBoolToObject(o, "enabled", k->enabled);
        cJSON_AddItemToArray(arr, o);
    }
    xSemaphoreGive(s_mutex);
    return arr;
}

static apikey_rec_t *find_key_locked(const char *id)
{
    for (int i = 0; i < s_key_count; i++) {
        if (strcmp(s_keys[i].id, id) == 0) {
            return &s_keys[i];
        }
    }
    return NULL;
}

esp_err_t auth_apikey_delete(const char *id, const char *requesting_user, bool is_admin,
                             char *err, size_t errlen)
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    apikey_rec_t *k = find_key_locked(id);
    if (!k) {
        snprintf(err, errlen, "API key not found");
        xSemaphoreGive(s_mutex);
        return ESP_ERR_NOT_FOUND;
    }
    if (!is_admin && strcmp(k->user, requesting_user) != 0) {
        snprintf(err, errlen, "not allowed");
        xSemaphoreGive(s_mutex);
        return ESP_ERR_INVALID_STATE;
    }
    int idx = (int)(k - s_keys);
    for (int i = idx; i < s_key_count - 1; i++) {
        s_keys[i] = s_keys[i + 1];
    }
    s_key_count--;
    esp_err_t e = keys_save_locked();
    if (e != ESP_OK) {
        snprintf(err, errlen, "failed to save API keys");
    }
    xSemaphoreGive(s_mutex);
    return e;
}

esp_err_t auth_apikey_toggle(const char *id, const char *requesting_user, bool is_admin,
                             bool enabled, char *err, size_t errlen)
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    apikey_rec_t *k = find_key_locked(id);
    if (!k) {
        snprintf(err, errlen, "API key not found");
        xSemaphoreGive(s_mutex);
        return ESP_ERR_NOT_FOUND;
    }
    if (!is_admin && strcmp(k->user, requesting_user) != 0) {
        snprintf(err, errlen, "not allowed");
        xSemaphoreGive(s_mutex);
        return ESP_ERR_INVALID_STATE;
    }
    k->enabled = enabled;
    esp_err_t e = keys_save_locked();
    if (e != ESP_OK) {
        snprintf(err, errlen, "failed to save API keys");
    }
    xSemaphoreGive(s_mutex);
    return e;
}

void auth_periodic(void)
{
    uint64_t now = util_now_ms();

    if (s_keys_dirty && now - s_keys_last_save_ms >= 3600000ULL) {
        /* last_used changes constantly; persist it hourly to spare the flash. */
        xSemaphoreTake(s_mutex, portMAX_DELAY);
        if (s_keys_dirty) {
            keys_save_locked();
        }
        xSemaphoreGive(s_mutex);
    }

    if (s_users_dirty && now - s_users_last_save_ms >= 10000ULL) {
        /* SMS quota usage is counted in RAM per send; coalesce the writes so a
         * burst of sends costs one commit and /api/send never touches flash. */
        xSemaphoreTake(s_mutex, portMAX_DELAY);
        if (s_users_dirty) {
            esp_err_t e = users_save_locked();
            if (e != ESP_OK) {
                ALOGW(TAG, "could not save SMS quota usage: %s", esp_err_to_name(e));
            }
        }
        xSemaphoreGive(s_mutex);
    }
}
