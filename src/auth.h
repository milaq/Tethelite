#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "cJSON.h"
#include "esp_err.h"

#define ROLE_ADMIN "admin"
#define ROLE_USER  "user"

typedef enum {
    APIKEY_OK = 0,
    APIKEY_INVALID = -1,
    APIKEY_DISABLED = -2,
    APIKEY_RATE = -3,
} apikey_result_t;

esp_err_t auth_init(void);
bool auth_need_setup(void);

/* Users */
int auth_user_count(void);
bool auth_user_exists(const char *username);
bool auth_user_is_admin(const char *username);
bool auth_user_check_password(const char *username, const char *password, bool *hashed);
/* Last measured PBKDF2 duration, clamped to [1, 5000] ms.  Used to give
 * unknown-user failures the same cost as a real password hash. */
uint32_t auth_hash_duration_ms(void);
esp_err_t auth_user_add(const char *username, const char *password, const char *role,
                        uint32_t quota, char *err, size_t errlen);
esp_err_t auth_user_update(const char *username, const char *role, int quota,
                           const char *password, char *err, size_t errlen);
esp_err_t auth_user_delete(const char *username, char *err, size_t errlen);
cJSON *auth_users_json(void);
bool auth_user_quota_check(const char *username, int parts);
void auth_user_quota_refund(const char *username, int parts);
void auth_user_quota_json(const char *username, cJSON *out);

/* Sessions */
esp_err_t auth_session_create(const char *username, char *token, size_t token_len,
                              char *csrf, size_t csrf_len);
bool auth_session_validate(const char *token, char *username, size_t username_len,
                           char *role, size_t role_len, char *csrf, size_t csrf_len);
void auth_session_destroy(const char *token);
void auth_sessions_destroy_user(const char *username);

/* API keys */
esp_err_t auth_apikey_create(const char *username, char *id_out, size_t id_len,
                             char *key_out, size_t key_len, char *err, size_t errlen);
apikey_result_t auth_apikey_verify(const char *key, char *username, size_t username_len,
                                   char *id_out, size_t id_len);
int auth_apikey_count_for(const char *username);
cJSON *auth_apikeys_json(const char *only_user, bool is_admin);
esp_err_t auth_apikey_delete(const char *id, const char *requesting_user, bool is_admin,
                             char *err, size_t errlen);
esp_err_t auth_apikey_toggle(const char *id, const char *requesting_user, bool is_admin,
                             bool enabled, char *err, size_t errlen);
void auth_periodic(void);
