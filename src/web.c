#include "web.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp_http_server.h"
#include "esp_https_server.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "lwip/inet.h"
#include "lwip/sockets.h"

#include "app_log.h"
#include "auth.h"
#include "billing.h"
#include "certs.h"
#include "config.h"
#include "config_model.h"
#include "forward.h"
#include "mailer.h"
#include "modem.h"
#include "net.h"
#include "sms.h"
#include "store.h"
#include "time_sync.h"
#include "util.h"

static const char *TAG = "web";

extern const unsigned char webui_html[];
extern const size_t webui_html_len;
extern const unsigned char favicon_svg[];
extern const size_t favicon_svg_len;

static httpd_handle_t s_http;
static httpd_handle_t s_tls;
static SemaphoreHandle_t s_srv_lock;
static SemaphoreHandle_t s_restart_sem;
/* Set alongside s_restart_sem when the trigger is a configuration or
 * certificate change that must rebuild the HTTPS server.  An IP change alone
 * only needs a restart if the certificate is missing or the server is down. */
static SemaphoreHandle_t s_force_sem;
static char *s_tls_cert;
static char *s_tls_key;
static char s_last_ip[16];

static volatile int s_smtp_state; /* 0 idle, 1 running, 2 ok, 3 failed */
static char s_smtp_msg[192];
static SemaphoreHandle_t s_smtp_lock;

typedef struct {
    bool ok;
    bool via_key;
    bool admin;
    bool is_tls;
    bool rate_limited;
    bool redirected;
    char user[33];
    char role[8];
    char csrf[33];
    char token[33];
} auth_ctx_t;

/* ------------------------------- utilities -------------------------------- */

static bool is_tls_request(httpd_req_t *req)
{
    return s_tls && req->handle == s_tls;
}

/* Remote address of the request, for authentication audit logs.  Returns "?"
 * if the peer cannot be determined (for example the socket already closed). */
static const char *client_ip(httpd_req_t *req, char buf[INET6_ADDRSTRLEN])
{
    buf[0] = '\0';
    int fd = httpd_req_to_sockfd(req);
    if (fd < 0) {
        return "?";
    }
    struct sockaddr_storage ss;
    socklen_t len = sizeof(ss);
    if (getpeername(fd, (struct sockaddr *)&ss, &len) != 0) {
        return "?";
    }
    if (ss.ss_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)&ss;
        if (inet_ntop(AF_INET, &sin->sin_addr, buf, INET6_ADDRSTRLEN)) {
            return buf;
        }
    } else if (ss.ss_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)&ss;
        if (IN6_IS_ADDR_V4MAPPED(&sin6->sin6_addr)) {
            /* Dual-stack sockets report IPv4 peers as ::ffff:a.b.c.d. */
            struct in_addr v4;
            memcpy(&v4.s_addr, sin6->sin6_addr.s6_addr + 12, sizeof(v4.s_addr));
            if (inet_ntop(AF_INET, &v4, buf, INET6_ADDRSTRLEN)) {
                return buf;
            }
        } else if (inet_ntop(AF_INET6, &sin6->sin6_addr, buf, INET6_ADDRSTRLEN)) {
            return buf;
        }
    }
    return "?";
}

/* Suppress repeated API-key warnings from the same peer so an unauthenticated
 * probe cannot flush the 128-line log ring.  One window is tracked at a time:
 * the first warning is logged immediately, further ones are counted for 60 s,
 * and the next logged warning reports how many were hidden.  HTTP and HTTPS
 * run in separate httpd tasks, hence the critical section. */
#define APIKEY_WARN_WINDOW_MS 60000
static char s_apikey_warn_ip[INET6_ADDRSTRLEN];
static uint64_t s_apikey_warn_ms;
static uint32_t s_apikey_warn_suppressed;
static portMUX_TYPE s_apikey_warn_mux = portMUX_INITIALIZER_UNLOCKED;

static void apikey_warn(httpd_req_t *req, const char *what)
{
    char ipbuf[INET6_ADDRSTRLEN];
    const char *ip = client_ip(req, ipbuf);
    uint64_t now = util_now_ms();
    uint32_t suppressed = 0;
    bool emit = false;

    portENTER_CRITICAL(&s_apikey_warn_mux);
    if (s_apikey_warn_ip[0] && strcmp(s_apikey_warn_ip, ip) == 0 &&
        now - s_apikey_warn_ms < APIKEY_WARN_WINDOW_MS) {
        s_apikey_warn_suppressed++;
    } else {
        if (s_apikey_warn_ip[0] && strcmp(s_apikey_warn_ip, ip) == 0) {
            suppressed = s_apikey_warn_suppressed;
        }
        util_strlcpy(s_apikey_warn_ip, ip, sizeof(s_apikey_warn_ip));
        s_apikey_warn_ms = now;
        s_apikey_warn_suppressed = 0;
        emit = true;
    }
    portEXIT_CRITICAL(&s_apikey_warn_mux);

    if (!emit) {
        return;
    }
    if (suppressed) {
        ALOGW(TAG, "api key %s from %s (%u suppressed)", what, ip,
              (unsigned)suppressed);
    } else {
        ALOGW(TAG, "api key %s from %s", what, ip);
    }
}

static const char *status_line(int code)
{
    switch (code) {
    case 200: return "200 OK";
    case 201: return "201 Created";
    case 202: return "202 Accepted";
    case 204: return "204 No Content";
    case 301: return "301 Moved Permanently";
    case 400: return "400 Bad Request";
    case 401: return "401 Unauthorized";
    case 403: return "403 Forbidden";
    case 404: return "404 Not Found";
    case 405: return "405 Method Not Allowed";
    case 409: return "409 Conflict";
    case 429: return "429 Too Many Requests";
    case 500: return "500 Internal Server Error";
    case 503: return "503 Service Unavailable";
    default: return "200 OK";
    }
}

static esp_err_t send_json(httpd_req_t *req, int code, cJSON *root)
{
    char *text = root ? cJSON_PrintUnformatted(root) : NULL;
    if (root) {
        cJSON_Delete(root);
    }
    httpd_resp_set_status(req, status_line(code));
    httpd_resp_set_type(req, "application/json");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    if (!text) {
        return httpd_resp_sendstr(req, "{\"error\":\"out of memory\"}");
    }
    esp_err_t e = httpd_resp_send(req, text, strlen(text));
    free(text);
    return e;
}

static esp_err_t send_error(httpd_req_t *req, int code, const char *msg)
{
    cJSON *o = cJSON_CreateObject();
    if (!o) {
        return httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR, msg);
    }
    cJSON_AddBoolToObject(o, "error", true);
    cJSON_AddStringToObject(o, "message", msg);
    return send_json(req, code, o);
}

static esp_err_t send_ok(httpd_req_t *req)
{
    cJSON *o = cJSON_CreateObject();
    cJSON_AddBoolToObject(o, "ok", true);
    return send_json(req, 200, o);
}

static char *read_body(httpd_req_t *req, size_t max_len, size_t *out_len)
{
    if (req->content_len > max_len) {
        return NULL;
    }
    char *buf = malloc(req->content_len + 1);
    if (!buf) {
        return NULL;
    }
    size_t got = 0;
    while (got < req->content_len) {
        int r = httpd_req_recv(req, buf + got, req->content_len - got);
        if (r <= 0) {
            free(buf);
            return NULL;
        }
        got += (size_t)r;
    }
    buf[got] = '\0';
    if (out_len) {
        *out_len = got;
    }
    return buf;
}

static bool query_value(httpd_req_t *req, const char *key, char *out, size_t outlen)
{
    char query[256];
    if (httpd_req_get_url_query_str(req, query, sizeof(query)) != ESP_OK) {
        return false;
    }
    char raw[200];
    if (httpd_query_key_value(query, key, raw, sizeof(raw)) != ESP_OK) {
        return false;
    }
    char *dec = util_url_decode(raw);
    if (!dec) {
        return false;
    }
    util_strlcpy(out, dec, outlen);
    free(dec);
    return true;
}

static bool get_cookie_token(httpd_req_t *req, char *out, size_t outlen)
{
    char cookie[512];
    if (httpd_req_get_hdr_value_str(req, "Cookie", cookie, sizeof(cookie)) != ESP_OK) {
        return false;
    }
    const char *p = strstr(cookie, "smsgw_sess=");
    if (!p) {
        return false;
    }
    p += strlen("smsgw_sess=");
    size_t i = 0;
    while (p[i] && p[i] != ';' && i + 1 < outlen) {
        out[i] = p[i];
        i++;
    }
    out[i] = '\0';
    return i > 0;
}

static void set_session_cookie(httpd_req_t *req, const char *token)
{
    char buf[160];
    snprintf(buf, sizeof(buf),
             "smsgw_sess=%s; Path=/; HttpOnly; SameSite=Strict%s",
             token, is_tls_request(req) ? "; Secure" : "");
    httpd_resp_set_hdr(req, "Set-Cookie", buf);
}

static void clear_session_cookie(httpd_req_t *req)
{
    httpd_resp_set_hdr(req, "Set-Cookie",
                       "smsgw_sess=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict");
}

static const char *bearer_from_header(httpd_req_t *req, char *buf, size_t len)
{
    if (httpd_req_get_hdr_value_str(req, "Authorization", buf, len) == ESP_OK) {
        if (strncmp(buf, "Bearer ", 7) == 0) {
            return buf + 7;
        }
    }
    if (httpd_req_get_hdr_value_str(req, "X-API-Key", buf, len) == ESP_OK) {
        return buf;
    }
    return NULL;
}

static bool is_api_key_https_allowed(httpd_req_t *req)
{
    store_lock();
    bool allow = store_config()->https.apikey_over_http;
    store_unlock();
    return is_tls_request(req) || allow;
}

/* Fills ctx from a session cookie or an API key header/query key. */
static bool redirect_if_needed(httpd_req_t *req);
static bool authenticate(httpd_req_t *req, bool allow_key, auth_ctx_t *ctx)
{
    memset(ctx, 0, sizeof(*ctx));
    ctx->is_tls = is_tls_request(req);
    if (redirect_if_needed(req)) {
        ctx->redirected = true;
        return false;
    }

    char token[64];
    if (get_cookie_token(req, token, sizeof(token))) {
        if (auth_session_validate(token, ctx->user, sizeof(ctx->user), ctx->role,
                                  sizeof(ctx->role), ctx->csrf, sizeof(ctx->csrf))) {
            util_strlcpy(ctx->token, token, sizeof(ctx->token));
            ctx->admin = strcmp(ctx->role, ROLE_ADMIN) == 0;
            ctx->ok = true;
            return true;
        }
    }

    if (!allow_key) {
        return false;
    }

    char keybuf[128];
    const char *key = bearer_from_header(req, keybuf, sizeof(keybuf));
    char qkey[128];
    if (!key && query_value(req, "apikey", qkey, sizeof(qkey))) {
        key = qkey;
    }
    if (!key) {
        return false;
    }
    if (!is_api_key_https_allowed(req)) {
        apikey_warn(req, "refused over HTTP");
        return false;
    }

    char user[33];
    char id[9];
    int kv = auth_apikey_verify(key, user, sizeof(user), id, sizeof(id));
    if (kv != APIKEY_OK) {
        ctx->rate_limited = (kv == APIKEY_RATE);
        apikey_warn(req, kv == APIKEY_RATE ? "rate limited" : "rejected");
        return false;
    }
    util_strlcpy(ctx->user, user, sizeof(ctx->user));
    util_strlcpy(ctx->role, auth_user_is_admin(user) ? ROLE_ADMIN : ROLE_USER,
                 sizeof(ctx->role));
    ctx->admin = strcmp(ctx->role, ROLE_ADMIN) == 0;
    ctx->via_key = true;
    ctx->ok = true;
    return true;
}

static esp_err_t auth_error(httpd_req_t *req, const auth_ctx_t *ctx)
{
    if (ctx->redirected) {
        return ESP_OK;
    }
    if (ctx->rate_limited) {
        return send_error(req, 429, "API key rate limit exceeded");
    }
    return send_error(req, 401, "authentication required");
}

static bool require_csrf(httpd_req_t *req, const auth_ctx_t *ctx)
{
    if (ctx->via_key) {
        return true;
    }
    char hdr[64];
    if (httpd_req_get_hdr_value_str(req, "X-CSRF-Token", hdr, sizeof(hdr)) != ESP_OK) {
        return false;
    }
    return strcmp(hdr, ctx->csrf) == 0;
}

static bool redirect_if_needed(httpd_req_t *req)
{
    /* The redirect preference survives disabling HTTPS, so never redirect
     * unless HTTPS is enabled and its listener is actually up. */
    if (is_tls_request(req) || !s_tls) {
        return false;
    }
    store_lock();
    bool enabled = store_config()->https.enabled && store_config()->https.redirect_http;
    store_unlock();
    if (!enabled) {
        return false;
    }
    char host[128] = "";
    if (httpd_req_get_hdr_value_str(req, "Host", host, sizeof(host)) != ESP_OK || !host[0]) {
        util_strlcpy(host, net_active_ip(), sizeof(host));
    }
    char *colon = strchr(host, ':');
    if (colon) {
        *colon = '\0';
    }
    char loc[2048];
    char qs[256];
    if (httpd_req_get_url_query_str(req, qs, sizeof(qs)) == ESP_OK && qs[0]) {
        snprintf(loc, sizeof(loc), "https://%s%s?%s", host, req->uri, qs);
    } else {
        snprintf(loc, sizeof(loc), "https://%s%s", host, req->uri);
    }
    httpd_resp_set_status(req, req->method == HTTP_GET ? "301 Moved Permanently"
                                                       : "308 Permanent Redirect");
    httpd_resp_set_hdr(req, "Location", loc);
    httpd_resp_set_hdr(req, "Connection", "close");
    return httpd_resp_send(req, NULL, 0) == ESP_OK;
}

/* -------------------------------- handlers -------------------------------- */

static esp_err_t h_root(httpd_req_t *req)
{
    if (redirect_if_needed(req)) {
        return ESP_OK;
    }
    size_t len = webui_html_len;
    if (len > 0 && webui_html[len - 1] == 0) {
        len--;
    }
    httpd_resp_set_type(req, "text/html");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    return httpd_resp_send(req, (const char *)webui_html, len);
}

/* Public like the page itself: the login screen shows the icon before anyone
 * has authenticated. */
static esp_err_t h_favicon(httpd_req_t *req)
{
    if (redirect_if_needed(req)) {
        return ESP_OK;
    }
    size_t len = favicon_svg_len;
    if (len > 0 && favicon_svg[len - 1] == 0) {
        len--;
    }
    httpd_resp_set_type(req, "image/svg+xml");
    /* Immutable content; let the browser keep it instead of re-fetching on
     * every page load.  Bump the query string in the <link> to invalidate. */
    httpd_resp_set_hdr(req, "Cache-Control", "public, max-age=86400");
    return httpd_resp_send(req, (const char *)favicon_svg, len);
}

static esp_err_t h_auth_state(httpd_req_t *req)
{
    if (redirect_if_needed(req)) {
        return ESP_OK;
    }
    auth_ctx_t ctx;
    bool ok = authenticate(req, false, &ctx);

    store_lock();
    bool https_enabled = store_config()->https.enabled;
    char hostname[64];
    util_strlcpy(hostname, store_config()->hostname, sizeof(hostname));
    store_unlock();

    cJSON *o = cJSON_CreateObject();
    cJSON_AddBoolToObject(o, "setup", auth_need_setup());
    cJSON_AddBoolToObject(o, "authenticated", ok);
    cJSON_AddStringToObject(o, "user", ok ? ctx.user : "");
    cJSON_AddStringToObject(o, "role", ok ? ctx.role : "");
    cJSON_AddStringToObject(o, "csrf", ok ? ctx.csrf : "");
    cJSON_AddBoolToObject(o, "https", s_tls != NULL);
    cJSON_AddBoolToObject(o, "httpsEnabled", https_enabled);
    cJSON_AddStringToObject(o, "hostname", hostname);
    cJSON_AddStringToObject(o, "version", FW_VERSION);
    return send_json(req, 200, o);
}

static void fill_session_response(httpd_req_t *req, const char *user, const char *csrf, cJSON *o)
{
    cJSON_AddBoolToObject(o, "ok", true);
    cJSON_AddStringToObject(o, "user", user);
    cJSON_AddStringToObject(o, "role", auth_user_is_admin(user) ? ROLE_ADMIN : ROLE_USER);
    cJSON_AddStringToObject(o, "csrf", csrf);
}

static esp_err_t h_setup(httpd_req_t *req)
{
    if (redirect_if_needed(req)) {
        return ESP_OK;
    }
    if (!auth_need_setup()) {
        ALOGW(TAG, "setup rejected: an account already exists");
        return send_error(req, 409, "setup has already been completed");
    }
    char *body = read_body(req, 4096, NULL);
    if (!body) {
        return send_error(req, 400, "invalid request body");
    }
    cJSON *root = cJSON_Parse(body);
    free(body);
    if (!root) {
        return send_error(req, 400, "invalid JSON");
    }
    const char *user = util_json_str(root, "username", "");
    const char *pass = util_json_str(root, "password", "");
    store_lock();
    int quota = (int)store_config()->default_quota;
    store_unlock();

    char uname[33];
    util_strlcpy(uname, user, sizeof(uname));
    char err[128];
    esp_err_t e = auth_user_add(uname, pass, ROLE_ADMIN, (uint32_t)quota, err, sizeof(err));
    cJSON_Delete(root);
    if (e != ESP_OK) {
        ALOGW(TAG, "first-run setup failed for '%s': %s", uname, err);
        return send_error(req, 400, err);
    }
    ALOGI(TAG, "first admin '%s' created", uname);

    char token[33], csrf[33];
    if (auth_session_create(uname, token, sizeof(token), csrf, sizeof(csrf)) != ESP_OK) {
        return send_error(req, 500, "could not create a session");
    }
    set_session_cookie(req, token);
    cJSON *o = cJSON_CreateObject();
    fill_session_response(req, uname, csrf, o);
    return send_json(req, 200, o);
}

static esp_err_t h_login(httpd_req_t *req)
{
    if (redirect_if_needed(req)) {
        return ESP_OK;
    }
    char *body = read_body(req, 4096, NULL);
    if (!body) {
        return send_error(req, 400, "invalid request body");
    }
    cJSON *root = cJSON_Parse(body);
    free(body);
    if (!root) {
        return send_error(req, 400, "invalid JSON");
    }
    const char *user = util_json_str(root, "username", "");
    const char *pass = util_json_str(root, "password", "");
    char uname[33];
    util_strlcpy(uname, user, sizeof(uname));
    bool hashed = false;
    bool ok = uname[0] && pass[0] && auth_user_check_password(uname, pass, &hashed);
    cJSON_Delete(root);

    char ipbuf[INET6_ADDRSTRLEN];
    const char *ip = client_ip(req, ipbuf);
    if (!ok) {
        /* A known user already paid the real PBKDF2 cost; an unknown user
         * waits the same amount so timing does not reveal whether the account
         * exists. */
        if (!hashed) {
            vTaskDelay(pdMS_TO_TICKS(auth_hash_duration_ms()));
        }
        ALOGW(TAG, "login failed from %s", ip);
        return send_error(req, 401, "invalid username or password");
    }
    char token[33], csrf[33];
    if (auth_session_create(uname, token, sizeof(token), csrf, sizeof(csrf)) != ESP_OK) {
        return send_error(req, 500, "could not create a session");
    }
    ALOGI(TAG, "user %s logged in from %s", uname, ip);
    set_session_cookie(req, token);
    cJSON *o = cJSON_CreateObject();
    fill_session_response(req, uname, csrf, o);
    return send_json(req, 200, o);
}

static esp_err_t h_logout(httpd_req_t *req)
{
    char token[64];
    if (get_cookie_token(req, token, sizeof(token))) {
        auth_session_destroy(token);
    }
    clear_session_cookie(req);
    return send_ok(req);
}

/* Number of clients currently occupying a slot of `h`, or -1 if the server is
 * not running or the query fails.  The caller must ensure `h` stays valid. */
static int clients_on(httpd_handle_t h)
{
    if (!h) {
        return -1;
    }
    /* Sized for the largest max_open_sockets configured (HTTP uses 7). */
    int fds[8];
    size_t n = ARRAY_SIZE(fds);
    return (httpd_get_client_list(h, &n, fds) == ESP_OK) ? (int)n : -1;
}

static int https_clients(httpd_req_t *req)
{
    /* https_apply() holds s_srv_lock while httpd_ssl_stop() waits for the TLS
     * server's task, so a handler running on that task must not take the lock.
     * From anywhere else, hold it so the handle cannot be freed mid-call. */
    if (s_tls == req->handle) {
        return clients_on(s_tls);
    }
    xSemaphoreTake(s_srv_lock, portMAX_DELAY);
    int count = clients_on(s_tls);
    xSemaphoreGive(s_srv_lock);
    return count;
}

static esp_err_t h_status(httpd_req_t *req)
{
    auth_ctx_t ctx;
    if (!authenticate(req, true, &ctx)) {
        return auth_error(req, &ctx);
    }

    cJSON *o = cJSON_CreateObject();
    cJSON_AddStringToObject(o, "version", FW_VERSION);
    cJSON_AddNumberToObject(o, "uptimeSeconds", (double)(esp_timer_get_time() / 1000000));
    cJSON_AddStringToObject(o, "user", ctx.user);
    cJSON_AddStringToObject(o, "role", ctx.role);
    cJSON_AddStringToObject(o, "hostname", net_hostname());
    store_lock();
    cJSON_AddBoolToObject(o, "httpsEnabled", store_config()->https.enabled);
    cJSON_AddBoolToObject(o, "httpsRedirect", store_config()->https.redirect_http);
    store_unlock();

    cJSON *modem = cJSON_AddObjectToObject(o, "modem");
    modem_status_json(modem);
    if (!ctx.admin) {
        cJSON_DeleteItemFromObject(modem, "imei");
        cJSON_DeleteItemFromObject(modem, "model");
        cJSON_DeleteItemFromObject(modem, "smsc");
        cJSON_DeleteItemFromObject(modem, "lastError");
        cJSON_DeleteItemFromObject(modem, "networkMode");
        cJSON_DeleteItemFromObject(modem, "networkModeChecked");
        cJSON_DeleteItemFromObject(modem, "supports2g");
        cJSON_DeleteItemFromObject(modem, "supportsLte");
        cJSON_DeleteItemFromObject(modem, "supportsChecked");
    }
    cJSON *net = cJSON_AddObjectToObject(o, "net");
    net_status_json(net, ctx.admin);
    cJSON *tm = cJSON_AddObjectToObject(o, "time");
    time_sync_status_json(tm);
    cJSON *cert = cJSON_AddObjectToObject(o, "certificate");
    certs_status_json(cert);
    if (!ctx.admin) {
        cJSON_DeleteItemFromObject(cert, "subject");
        cJSON_DeleteItemFromObject(cert, "issuer");
        cJSON_DeleteItemFromObject(cert, "san");
    }
    cJSON *fwd = cJSON_AddObjectToObject(o, "forwarding");
    forward_status_json(fwd);
    cJSON_AddNumberToObject(o, "inboxCount", sms_inbox_count());
    /* Opaque change token, not a count; safe for every status reader. */
    cJSON_AddNumberToObject(o, "inboxRev", sms_inbox_rev());
    cJSON *quota = cJSON_AddObjectToObject(o, "quota");
    auth_user_quota_json(ctx.user, quota);
    /* Read without s_srv_lock on purpose: https_apply() holds the lock while
     * stopping the server, which would deadlock a handler running on it. */
    cJSON_AddBoolToObject(o, "httpsActive", s_tls != NULL);
    cJSON_AddBoolToObject(o, "setup", auth_need_setup());
    if (ctx.admin) {
        /* Connected clients occupying a server slot (the current request's
         * own connection is included). */
        cJSON *clients = cJSON_AddObjectToObject(o, "clients");
        cJSON_AddNumberToObject(clients, "http", clients_on(s_http));
        cJSON_AddNumberToObject(clients, "https", https_clients(req));
        cJSON *billing = cJSON_AddObjectToObject(o, "billing");
        billing_status_json(billing);
        cJSON *heap = cJSON_AddObjectToObject(o, "heap");
        cJSON_AddNumberToObject(heap, "internalFree", heap_caps_get_free_size(MALLOC_CAP_INTERNAL));
        cJSON_AddNumberToObject(heap, "internalTotal", heap_caps_get_total_size(MALLOC_CAP_INTERNAL));
        cJSON_AddNumberToObject(heap, "internalLargest", heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL));
        cJSON_AddNumberToObject(heap, "dmaLargest", heap_caps_get_largest_free_block(MALLOC_CAP_DMA | MALLOC_CAP_INTERNAL));
        cJSON_AddNumberToObject(heap, "internalMinFree", heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL));
        cJSON_AddNumberToObject(heap, "spiramFree", heap_caps_get_free_size(MALLOC_CAP_SPIRAM));
        cJSON_AddNumberToObject(heap, "spiramTotal", heap_caps_get_total_size(MALLOC_CAP_SPIRAM));
    }
    return send_json(req, 200, o);
}

static esp_err_t h_config_get(httpd_req_t *req)
{
    auth_ctx_t ctx;
    if (!authenticate(req, false, &ctx)) {
        return auth_error(req, &ctx);
    }
    if (!ctx.admin) {
        return send_error(req, 403, "Insufficient permissions");
    }
    cJSON *o = cJSON_CreateObject();
    store_lock();
    config_to_json(store_config(), o, true);
    store_unlock();
    return send_json(req, 200, o);
}

typedef struct {
    char pin[16];
    bool pin_set;
    bool renew_dhcp;
    bool ntp_changed;
} cfg_apply_arg_t;

static void config_apply_task(void *arg)
{
    cfg_apply_arg_t *a = (cfg_apply_arg_t *)arg;
    net_apply_config();
    if (a->ntp_changed) {
        time_sync_apply_config();
    }
    if (a->renew_dhcp) {
        net_dhcp_renew();
    }
    if (a->pin_set && a->pin[0]) {
        modem_set_pin(a->pin, true);
    } else {
        modem_apply_config();
    }
    web_reconfigure();
    free(a);
    vTaskDelete(NULL);
}

static esp_err_t h_config_put(httpd_req_t *req)
{
    auth_ctx_t ctx;
    if (!authenticate(req, false, &ctx)) {
        return auth_error(req, &ctx);
    }
    if (!ctx.admin) {
        return send_error(req, 403, "Insufficient permissions");
    }
    if (!require_csrf(req, &ctx)) {
        return send_error(req, 403, "invalid CSRF token");
    }
    char *body = read_body(req, 65536, NULL);
    if (!body) {
        return send_error(req, 400, "invalid request body");
    }
    cJSON *root = cJSON_Parse(body);
    free(body);
    if (!root) {
        return send_error(req, 400, "invalid JSON");
    }

    bool pin_provided = false;
    const cJSON *mnode = cJSON_GetObjectItemCaseSensitive(root, "modem");
    if (cJSON_IsObject(mnode)) {
        const cJSON *pnode = cJSON_GetObjectItemCaseSensitive(mnode, "pin");
        if (cJSON_IsString(pnode) && pnode->valuestring && pnode->valuestring[0]) {
            pin_provided = true;
        }
    }

    app_config_t *tmp = malloc(sizeof(*tmp));
    if (!tmp) {
        cJSON_Delete(root);
        return send_error(req, 500, "out of memory");
    }

    char err[160];
    bool ok = false;
    bool renew_dhcp = false;
    bool ntp_changed = false;
    time_dns_config_t old_td = {0};
    char pin[16] = "";
    store_lock();
    *tmp = *store_config();
    old_td = tmp->time_dns;
    ok = config_from_json(tmp, root, err, sizeof(err));
    if (ok && !modem_network_mode_supported(tmp->modem.network_mode)) {
        ok = false;
        snprintf(err, sizeof(err), "this modem does not support the selected network mode");
    }
    if (ok) {
        ntp_changed = old_td.manual_ntp != tmp->time_dns.manual_ntp ||
                      strcmp(old_td.ntp1, tmp->time_dns.ntp1) != 0 ||
                      strcmp(old_td.ntp2, tmp->time_dns.ntp2) != 0;
        renew_dhcp = (old_td.manual_dns && !tmp->time_dns.manual_dns) ||
                     (old_td.manual_ntp && !tmp->time_dns.manual_ntp) ||
                     (ntp_changed && !tmp->time_dns.manual_ntp);
        if (pin_provided) {
            util_strlcpy(pin, tmp->modem.pin, sizeof(pin));
        }
        if (!tmp->modem.remember_pin) {
            tmp->modem.pin[0] = '\0';
        }
    }
    store_unlock();

    /* config_from_json() copies everything into tmp, so the parsed request is
     * dead now.  Release it before store_replace_config() builds a second full
     * config tree, so the two serializations never coexist in internal RAM. */
    cJSON_Delete(root);

    if (!ok) {
        free(tmp);
        return send_error(req, 400, err);
    }

    /* Persist before committing the live config so a reported success never
     * means "applied now, reverted at the next boot". */
    esp_err_t se = store_replace_config(tmp);
    if (se != ESP_OK) {
        ALOGE(TAG, "config save failed: %s", esp_err_to_name(se));
        free(tmp);
        return send_error(req, 500, "could not save settings");
    }

    free(tmp);

    cfg_apply_arg_t *arg = calloc(1, sizeof(*arg));
    if (arg) {
        util_strlcpy(arg->pin, pin, sizeof(arg->pin));
        arg->pin_set = pin_provided;
        arg->renew_dhcp = renew_dhcp;
        arg->ntp_changed = ntp_changed;
        if (xTaskCreate(config_apply_task, "cfgapply", 8192, arg, 4, NULL) != pdPASS) {
            free(arg);
            net_apply_config();
            if (ntp_changed) {
                time_sync_apply_config();
            }
            if (renew_dhcp) {
                net_dhcp_renew();
            }
            if (pin[0]) {
                modem_set_pin(pin, true);
            } else {
                modem_apply_config();
            }
            web_reconfigure();
        }
    } else {
        net_apply_config();
        if (ntp_changed) {
            time_sync_apply_config();
        }
        if (renew_dhcp) {
            net_dhcp_renew();
        }
        if (pin[0]) {
            modem_set_pin(pin, true);
        } else {
            modem_apply_config();
        }
        web_reconfigure();
    }

    return send_ok(req);
}

static esp_err_t h_send(httpd_req_t *req)
{
    /* Authenticate before reading the body: an unauthenticated client must not
     * be able to make the device allocate or parse anything. */
    auth_ctx_t ctx;
    if (!authenticate(req, true, &ctx)) {
        return auth_error(req, &ctx);
    }
    if (!ctx.via_key && !require_csrf(req, &ctx)) {
        return send_error(req, 403, "invalid CSRF token");
    }

    char *body = read_body(req, 16384, NULL);
    if (!body) {
        return send_error(req, 400, "invalid request body");
    }
    cJSON *root = cJSON_Parse(body);
    free(body);
    if (!root) {
        return send_error(req, 400, "invalid JSON");
    }

    const char *to = util_json_str(root, "to", "");
    const char *text = util_json_str(root, "text", "");
    bool wants_text = false;
    char fmt[16];
    if (query_value(req, "format", fmt, sizeof(fmt))) {
        wants_text = strcmp(fmt, "text") == 0;
    }

    char job_id[16];
    char err[128];
    esp_err_t e = sms_submit(ctx.user, to, text, false,
                             job_id, sizeof(job_id), err, sizeof(err));
    cJSON_Delete(root);
    int code = 202;
    if (e == ESP_ERR_INVALID_ARG) {
        code = 400;
    } else if (e == ESP_ERR_INVALID_STATE) {
        code = 429;
    } else if (e == ESP_ERR_NO_MEM) {
        code = 503;
    } else if (e != ESP_OK) {
        code = 500;
    }

    if (wants_text) {
        httpd_resp_set_status(req, status_line(code));
        httpd_resp_set_type(req, "text/plain");
        httpd_resp_set_hdr(req, "Cache-Control", "no-store");
        if (e == ESP_OK) {
            return httpd_resp_sendstr(req, SMS_JOB_QUEUED);
        }
        return httpd_resp_sendstr(req, err);
    }

    cJSON *o = cJSON_CreateObject();
    if (e == ESP_OK) {
        cJSON_AddBoolToObject(o, "ok", true);
        cJSON_AddStringToObject(o, "id", job_id);
        cJSON_AddStringToObject(o, "state", SMS_JOB_QUEUED);
    } else {
        cJSON_AddBoolToObject(o, "error", true);
        cJSON_AddStringToObject(o, "message", err);
    }
    return send_json(req, code, o);
}

static esp_err_t h_job(httpd_req_t *req)
{
    auth_ctx_t ctx;
    if (!authenticate(req, true, &ctx)) {
        return auth_error(req, &ctx);
    }
    char id[24];
    if (!query_value(req, "id", id, sizeof(id))) {
        return send_error(req, 400, "missing job id");
    }
    char fmt[16];
    bool wants_text = query_value(req, "format", fmt, sizeof(fmt)) && strcmp(fmt, "text") == 0;

    if (wants_text) {
        char st[32];
        bool found = sms_job_state_text(id, ctx.user, ctx.admin, st, sizeof(st));
        httpd_resp_set_type(req, "text/plain");
        httpd_resp_set_hdr(req, "Cache-Control", "no-store");
        if (!found) {
            httpd_resp_set_status(req, "404 Not Found");
            return httpd_resp_sendstr(req, SMS_JOB_ERR);
        }
        return httpd_resp_sendstr(req, st);
    }

    cJSON *o = sms_job_json(id, ctx.user, ctx.admin);
    if (!o) {
        return send_error(req, 404, "job not found");
    }
    return send_json(req, 200, o);
}

typedef struct {
    httpd_req_t *req;
    char buf[2048];
    size_t len;
    bool sent;
} inbox_stream_t;

static bool inbox_stream_raw(inbox_stream_t *s, const char *data, size_t len)
{
    while (len) {
        size_t room = sizeof(s->buf) - s->len;
        if (room == 0) {
            /* Mark before sending: if this fails the socket is unusable and an
             * error response would not reach the client either. */
            s->sent = true;
            if (httpd_resp_send_chunk(s->req, s->buf, (ssize_t)s->len) != ESP_OK) {
                return false;
            }
            s->len = 0;
            room = sizeof(s->buf);
        }
        size_t take = len < room ? len : room;
        memcpy(s->buf + s->len, data, take);
        s->len += take;
        data += take;
        len -= take;
    }
    return true;
}

static bool inbox_stream_write(const char *data, size_t len, void *ctx)
{
    return inbox_stream_raw((inbox_stream_t *)ctx, data, len);
}

static esp_err_t h_inbox_get(httpd_req_t *req)
{
    auth_ctx_t ctx;
    if (!authenticate(req, false, &ctx)) {
        return auth_error(req, &ctx);
    }

    httpd_resp_set_status(req, status_line(200));
    httpd_resp_set_type(req, "application/json");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");

    inbox_stream_t st = { .req = req, .len = 0, .sent = false };
    bool ok = sms_inbox_emit_json(inbox_stream_write, &st);
    if (ok && st.len) {
        st.sent = true;
        ok = httpd_resp_send_chunk(req, st.buf, (ssize_t)st.len) == ESP_OK;
    }
    if (!ok) {
        if (!st.sent) {
            /* Nothing reached the client yet, so a clean error still works. */
            return send_error(req, 500, "out of memory");
        }
        /* Mid-stream failure: dropping the connection is better than sending a
         * truncated object the UI would then trust. */
        return ESP_FAIL;
    }
    return httpd_resp_send_chunk(req, NULL, 0);
}

static esp_err_t h_inbox_action(httpd_req_t *req)
{
    auth_ctx_t ctx;
    if (!authenticate(req, false, &ctx)) {
        return auth_error(req, &ctx);
    }
    if (!ctx.admin) {
        return send_error(req, 403, "Insufficient permissions");
    }
    if (!require_csrf(req, &ctx)) {
        return send_error(req, 403, "invalid CSRF token");
    }
    char *body = read_body(req, 4096, NULL);
    if (!body) {
        return send_error(req, 400, "invalid request body");
    }
    cJSON *root = cJSON_Parse(body);
    free(body);
    if (!root) {
        return send_error(req, 400, "invalid JSON");
    }
    const char *action = util_json_str(root, "action", "");
    esp_err_t e = ESP_OK;
    if (strcmp(action, "delete") == 0) {
        int id = util_json_int(root, "id", -1);
        if (id < 0) {
            e = ESP_ERR_INVALID_ARG;
        } else {
            e = sms_inbox_delete((uint32_t)id);
        }
    } else if (strcmp(action, "clear") == 0) {
        sms_inbox_clear();
    } else {
        e = ESP_ERR_INVALID_ARG;
    }
    cJSON_Delete(root);
    if (e == ESP_ERR_INVALID_ARG) {
        return send_error(req, 400, "invalid action");
    }
    if (e == ESP_ERR_NOT_FOUND) {
        return send_error(req, 404, "message not found");
    }
    return send_ok(req);
}

static esp_err_t h_users_get(httpd_req_t *req)
{
    auth_ctx_t ctx;
    if (!authenticate(req, false, &ctx)) {
        return auth_error(req, &ctx);
    }
    if (!ctx.admin) {
        return send_error(req, 403, "Insufficient permissions");
    }
    cJSON *o = cJSON_CreateObject();
    cJSON_AddItemToObject(o, "users", auth_users_json());
    return send_json(req, 200, o);
}

static esp_err_t h_users_add(httpd_req_t *req)
{
    auth_ctx_t ctx;
    if (!authenticate(req, false, &ctx)) {
        return auth_error(req, &ctx);
    }
    if (!ctx.admin) {
        return send_error(req, 403, "Insufficient permissions");
    }
    if (!require_csrf(req, &ctx)) {
        return send_error(req, 403, "invalid CSRF token");
    }
    char *body = read_body(req, 4096, NULL);
    if (!body) {
        return send_error(req, 400, "invalid request body");
    }
    cJSON *root = cJSON_Parse(body);
    free(body);
    if (!root) {
        return send_error(req, 400, "invalid JSON");
    }
    const char *user = util_json_str(root, "username", "");
    const char *pass = util_json_str(root, "password", "");
    const char *role = util_json_str(root, "role", ROLE_USER);
    int quota = util_json_int(root, "quota", -1);
    if (quota < 0) {
        store_lock();
        quota = (int)store_config()->default_quota;
        store_unlock();
    }
    char err[128];
    esp_err_t e = auth_user_add(user, pass, role, (uint32_t)quota, err, sizeof(err));
    cJSON_Delete(root);
    if (e != ESP_OK) {
        return send_error(req, 400, err);
    }
    return send_ok(req);
}

static esp_err_t h_users_update(httpd_req_t *req)
{
    auth_ctx_t ctx;
    if (!authenticate(req, false, &ctx)) {
        return auth_error(req, &ctx);
    }
    if (!ctx.admin) {
        return send_error(req, 403, "Insufficient permissions");
    }
    if (!require_csrf(req, &ctx)) {
        return send_error(req, 403, "invalid CSRF token");
    }
    char *body = read_body(req, 4096, NULL);
    if (!body) {
        return send_error(req, 400, "invalid request body");
    }
    cJSON *root = cJSON_Parse(body);
    free(body);
    if (!root) {
        return send_error(req, 400, "invalid JSON");
    }
    const char *user = util_json_str(root, "username", "");
    const char *role = util_json_str(root, "role", NULL);
    const char *pass = util_json_str(root, "password", NULL);
    bool password_changed = pass && pass[0];
    int quota = util_json_int(root, "quota", -1);
    char uname[33];
    util_strlcpy(uname, user, sizeof(uname));
    if (role && role[0] &&
        strcmp(role, ROLE_ADMIN) != 0 && strcmp(role, ROLE_USER) != 0) {
        cJSON_Delete(root);
        return send_error(req, 400, "role must be admin or user");
    }
    /* An admin must not change their own role.  With self-change blocked and
     * the last-admin guard below, editing another admin's role always requires
     * a second admin. */
    if (role && role[0] && strcmp(uname, ctx.user) == 0 &&
        strcmp(role, ROLE_ADMIN) != 0) {
        cJSON_Delete(root);
        return send_error(req, 403, "cannot change your own role");
    }
    char err[128];
    esp_err_t e = auth_user_update(uname, role, quota, pass, err, sizeof(err));
    cJSON_Delete(root);
    if (e == ESP_ERR_NOT_FOUND) {
        return send_error(req, 404, err);
    }
    if (e != ESP_OK) {
        return send_error(req, 400, err);
    }
    if (password_changed) {
        auth_sessions_destroy_user(uname);
    }
    return send_ok(req);
}

static esp_err_t h_users_delete(httpd_req_t *req)
{
    auth_ctx_t ctx;
    if (!authenticate(req, false, &ctx)) {
        return auth_error(req, &ctx);
    }
    if (!ctx.admin) {
        return send_error(req, 403, "Insufficient permissions");
    }
    if (!require_csrf(req, &ctx)) {
        return send_error(req, 403, "invalid CSRF token");
    }
    char *body = read_body(req, 4096, NULL);
    if (!body) {
        return send_error(req, 400, "invalid request body");
    }
    cJSON *root = cJSON_Parse(body);
    free(body);
    if (!root) {
        return send_error(req, 400, "invalid JSON");
    }
    const char *user = util_json_str(root, "username", "");
    char uname[33];
    util_strlcpy(uname, user, sizeof(uname));
    char err[128];
    esp_err_t e = auth_user_delete(uname, err, sizeof(err));
    cJSON_Delete(root);
    if (e == ESP_ERR_NOT_FOUND) {
        return send_error(req, 404, err);
    }
    if (e != ESP_OK) {
        return send_error(req, 400, err);
    }
    auth_sessions_destroy_user(uname);
    return send_ok(req);
}

static esp_err_t h_self_password(httpd_req_t *req)
{
    auth_ctx_t ctx;
    if (!authenticate(req, false, &ctx)) {
        return auth_error(req, &ctx);
    }
    if (!require_csrf(req, &ctx)) {
        return send_error(req, 403, "invalid CSRF token");
    }
    char *body = read_body(req, 4096, NULL);
    if (!body) {
        return send_error(req, 400, "invalid request body");
    }
    cJSON *root = cJSON_Parse(body);
    free(body);
    if (!root) {
        return send_error(req, 400, "invalid JSON");
    }
    const char *oldp = util_json_str(root, "oldPassword", "");
    const char *newp = util_json_str(root, "newPassword", "");
    bool ok = auth_user_check_password(ctx.user, oldp, NULL);
    char err[128];
    esp_err_t e = ESP_ERR_INVALID_ARG;
    if (ok) {
        e = auth_user_update(ctx.user, NULL, -1, newp, err, sizeof(err));
    } else {
        snprintf(err, sizeof(err), "current password is incorrect");
    }
    cJSON_Delete(root);
    if (!ok) {
        return send_error(req, 401, err);
    }
    if (e != ESP_OK) {
        return send_error(req, 400, err);
    }

    auth_sessions_destroy_user(ctx.user);
    char token[33], csrf[33];
    if (auth_session_create(ctx.user, token, sizeof(token), csrf, sizeof(csrf)) == ESP_OK) {
        set_session_cookie(req, token);
    }
    cJSON *o = cJSON_CreateObject();
    fill_session_response(req, ctx.user, csrf, o);
    return send_json(req, 200, o);
}

static esp_err_t h_apikeys_get(httpd_req_t *req)
{
    auth_ctx_t ctx;
    if (!authenticate(req, false, &ctx)) {
        return auth_error(req, &ctx);
    }
    char target[33];
    util_strlcpy(target, ctx.admin ? "" : ctx.user, sizeof(target));
    char q[40];
    if (ctx.admin && query_value(req, "user", q, sizeof(q))) {
        util_strlcpy(target, q, sizeof(target));
    }
    cJSON *arr = auth_apikeys_json(target[0] ? target : NULL, ctx.admin);
    cJSON *o = cJSON_CreateObject();
    cJSON_AddItemToObject(o, "keys", arr ? arr : cJSON_CreateArray());
    return send_json(req, 200, o);
}

static esp_err_t h_apikeys_create(httpd_req_t *req)
{
    auth_ctx_t ctx;
    if (!authenticate(req, false, &ctx)) {
        return auth_error(req, &ctx);
    }
    if (!require_csrf(req, &ctx)) {
        return send_error(req, 403, "invalid CSRF token");
    }
    char *body = read_body(req, 4096, NULL);
    char target[33];
    util_strlcpy(target, ctx.user, sizeof(target));
    if (body) {
        cJSON *root = cJSON_Parse(body);
        if (root) {
            const char *u = util_json_str(root, "user", "");
            if (u[0] && ctx.admin) {
                util_strlcpy(target, u, sizeof(target));
            }
            cJSON_Delete(root);
        }
        free(body);
    }
    char id[9], key[64], err[128];
    esp_err_t e = auth_apikey_create(target, id, sizeof(id), key, sizeof(key), err, sizeof(err));
    if (e != ESP_OK) {
        return send_error(req, 400, err);
    }
    cJSON *o = cJSON_CreateObject();
    cJSON_AddBoolToObject(o, "ok", true);
    cJSON_AddStringToObject(o, "id", id);
    cJSON_AddStringToObject(o, "user", target);
    cJSON_AddStringToObject(o, "key", key);
    return send_json(req, 200, o);
}

static esp_err_t apikey_action(httpd_req_t *req, bool toggle)
{
    auth_ctx_t ctx;
    if (!authenticate(req, false, &ctx)) {
        return auth_error(req, &ctx);
    }
    if (!require_csrf(req, &ctx)) {
        return send_error(req, 403, "invalid CSRF token");
    }
    char *body = read_body(req, 4096, NULL);
    if (!body) {
        return send_error(req, 400, "invalid request body");
    }
    cJSON *root = cJSON_Parse(body);
    free(body);
    if (!root) {
        return send_error(req, 400, "invalid JSON");
    }
    const char *id = util_json_str(root, "id", "");
    char err[128];
    esp_err_t e;
    if (toggle) {
        bool enabled = util_json_bool(root, "enabled", true);
        e = auth_apikey_toggle(id, ctx.user, ctx.admin, enabled, err, sizeof(err));
    } else {
        e = auth_apikey_delete(id, ctx.user, ctx.admin, err, sizeof(err));
    }
    cJSON_Delete(root);
    if (e == ESP_ERR_NOT_FOUND) {
        return send_error(req, 404, err);
    }
    if (e != ESP_OK) {
        return send_error(req, 400, err);
    }
    return send_ok(req);
}

static esp_err_t h_apikeys_delete(httpd_req_t *req)
{
    return apikey_action(req, false);
}

static esp_err_t h_apikeys_toggle(httpd_req_t *req)
{
    return apikey_action(req, true);
}

static esp_err_t h_cert_get(httpd_req_t *req)
{
    auth_ctx_t ctx;
    if (!authenticate(req, false, &ctx)) {
        return auth_error(req, &ctx);
    }
    if (!ctx.admin) {
        return send_error(req, 403, "Insufficient permissions");
    }
    cJSON *o = cJSON_CreateObject();
    certs_status_json(o);
    cJSON_AddBoolToObject(o, "httpsActive", s_tls != NULL);
    return send_json(req, 200, o);
}

static esp_err_t h_cert_post(httpd_req_t *req)
{
    auth_ctx_t ctx;
    if (!authenticate(req, false, &ctx)) {
        return auth_error(req, &ctx);
    }
    if (!ctx.admin) {
        return send_error(req, 403, "Insufficient permissions");
    }
    if (!require_csrf(req, &ctx)) {
        return send_error(req, 403, "invalid CSRF token");
    }
    char *body = read_body(req, 32768, NULL);
    if (!body) {
        return send_error(req, 400, "invalid request body");
    }
    cJSON *root = cJSON_Parse(body);
    free(body);
    if (!root) {
        return send_error(req, 400, "invalid JSON");
    }
    const char *action = util_json_str(root, "action", "upload");
    char err[160];
    esp_err_t e = ESP_ERR_INVALID_ARG;
    if (strcmp(action, "generate") == 0) {
        store_lock();
        char host[64];
        util_strlcpy(host, store_config()->hostname, sizeof(host));
        store_unlock();
        e = certs_generate(host, net_active_ip(), err, sizeof(err));
    } else if (strcmp(action, "upload") == 0) {
        e = certs_set(util_json_str(root, "cert", ""), util_json_str(root, "key", ""),
                      err, sizeof(err));
    } else {
        snprintf(err, sizeof(err), "unknown action");
    }
    cJSON_Delete(root);
    if (e != ESP_OK) {
        return send_error(req, 400, err[0] ? err : "certificate operation failed");
    }
    web_reconfigure();
    return send_ok(req);
}

static void modem_reinit_task(void *arg)
{
    (void)arg;
    modem_reinit();
    vTaskDelete(NULL);
}

static esp_err_t h_modem_reinit(httpd_req_t *req)
{
    auth_ctx_t ctx;
    if (!authenticate(req, false, &ctx)) {
        return auth_error(req, &ctx);
    }
    if (!ctx.admin) {
        return send_error(req, 403, "Insufficient permissions");
    }
    if (!require_csrf(req, &ctx)) {
        return send_error(req, 403, "invalid CSRF token");
    }
    if (xTaskCreate(modem_reinit_task, "modemre", 6144, NULL, 4, NULL) != pdPASS) {
        return send_error(req, 500, "could not start modem restart");
    }
    cJSON *o = cJSON_CreateObject();
    cJSON_AddBoolToObject(o, "ok", true);
    cJSON_AddStringToObject(o, "state", "booting");
    return send_json(req, 202, o);
}

static void reboot_task(void *arg)
{
    (void)arg;
    /* Give the HTTP response time to leave the socket before rebooting.  For a
     * factory reset the NVS marker is already committed, so the erase happens
     * at next boot. */
    vTaskDelay(pdMS_TO_TICKS(1500));
    esp_restart();
}

static esp_err_t h_reboot(httpd_req_t *req)
{
    auth_ctx_t ctx;
    if (!authenticate(req, false, &ctx)) {
        return auth_error(req, &ctx);
    }
    if (!ctx.admin) {
        return send_error(req, 403, "Insufficient permissions");
    }
    if (!require_csrf(req, &ctx)) {
        return send_error(req, 403, "invalid CSRF token");
    }
    if (xTaskCreate(reboot_task, "reboot", 3072, NULL, 4, NULL) != pdPASS) {
        return send_error(req, 500, "could not schedule reboot");
    }
    char ipbuf[INET6_ADDRSTRLEN];
    ALOGI(TAG, "reboot requested by '%s' from %s", ctx.user,
          client_ip(req, ipbuf));
    cJSON *o = cJSON_CreateObject();
    cJSON_AddBoolToObject(o, "ok", true);
    cJSON_AddBoolToObject(o, "restarting", true);
    return send_json(req, 202, o);
}

static esp_err_t h_factory_reset(httpd_req_t *req)
{
    auth_ctx_t ctx;
    if (!authenticate(req, false, &ctx)) {
        return auth_error(req, &ctx);
    }
    if (!ctx.admin) {
        return send_error(req, 403, "Insufficient permissions");
    }
    if (!require_csrf(req, &ctx)) {
        return send_error(req, 403, "invalid CSRF token");
    }
    char *body = read_body(req, 4096, NULL);
    if (!body) {
        return send_error(req, 400, "invalid request body");
    }
    cJSON *root = cJSON_Parse(body);
    free(body);
    if (!root) {
        return send_error(req, 400, "invalid JSON");
    }
    const char *confirm = util_json_str(root, "confirm", "");
    bool confirmed = strcmp(confirm, "RESET") == 0;
    cJSON_Delete(root);
    if (!confirmed) {
        return send_error(req, 400, "confirmation required");
    }
    if (store_request_factory_reset() != ESP_OK) {
        return send_error(req, 500, "could not schedule factory reset");
    }
    if (xTaskCreate(reboot_task, "factory", 3072, NULL, 4, NULL) != pdPASS) {
        store_cancel_factory_reset();
        return send_error(req, 500, "could not schedule reboot");
    }
    char ipbuf[INET6_ADDRSTRLEN];
    ALOGW(TAG, "factory reset requested by '%s' from %s", ctx.user,
          client_ip(req, ipbuf));
    cJSON *o = cJSON_CreateObject();
    cJSON_AddBoolToObject(o, "ok", true);
    cJSON_AddBoolToObject(o, "restarting", true);
    return send_json(req, 202, o);
}

static void smtp_test_task(void *arg)
{
    char *to = (char *)arg;
    char err[160];
    esp_err_t e = mailer_test(to, err, sizeof(err));
    free(to);
    xSemaphoreTake(s_smtp_lock, portMAX_DELAY);
    s_smtp_state = e == ESP_OK ? 2 : 3;
    util_strlcpy(s_smtp_msg, e == ESP_OK ? "test message sent" : err, sizeof(s_smtp_msg));
    xSemaphoreGive(s_smtp_lock);
    vTaskDelete(NULL);
}

static esp_err_t h_smtp_test_get(httpd_req_t *req)
{
    auth_ctx_t ctx;
    if (!authenticate(req, false, &ctx)) {
        return auth_error(req, &ctx);
    }
    if (!ctx.admin) {
        return send_error(req, 403, "Insufficient permissions");
    }
    xSemaphoreTake(s_smtp_lock, portMAX_DELAY);
    int st = s_smtp_state;
    char msg[192];
    util_strlcpy(msg, s_smtp_msg, sizeof(msg));
    xSemaphoreGive(s_smtp_lock);
    cJSON *o = cJSON_CreateObject();
    cJSON_AddBoolToObject(o, "running", st == 1);
    cJSON_AddBoolToObject(o, "done", st >= 2);
    cJSON_AddBoolToObject(o, "ok", st == 2);
    cJSON_AddStringToObject(o, "message",
                            st == 0 ? "not run" : (st == 1 ? "sending..." : msg));
    return send_json(req, 200, o);
}

static esp_err_t h_smtp_test_post(httpd_req_t *req)
{
    auth_ctx_t ctx;
    if (!authenticate(req, false, &ctx)) {
        return auth_error(req, &ctx);
    }
    if (!ctx.admin) {
        return send_error(req, 403, "Insufficient permissions");
    }
    if (!require_csrf(req, &ctx)) {
        return send_error(req, 403, "invalid CSRF token");
    }
    char *body = read_body(req, 4096, NULL);
    if (!body) {
        return send_error(req, 400, "invalid request body");
    }
    cJSON *root = cJSON_Parse(body);
    free(body);
    if (!root) {
        return send_error(req, 400, "invalid JSON");
    }
    const char *to = util_json_str(root, "to", "");
    char *to_copy = util_strdup(to);
    cJSON_Delete(root);
    if (!to_copy) {
        return send_error(req, 500, "out of memory");
    }

    xSemaphoreTake(s_smtp_lock, portMAX_DELAY);
    bool busy = s_smtp_state == 1;
    if (!busy) {
        s_smtp_state = 1;
        s_smtp_msg[0] = '\0';
    }
    xSemaphoreGive(s_smtp_lock);
    if (busy) {
        free(to_copy);
        return send_error(req, 409, "a test is already running");
    }
    if (xTaskCreate(smtp_test_task, "smtptest", 24576, to_copy, 4, NULL) != pdPASS) {
        free(to_copy);
        xSemaphoreTake(s_smtp_lock, portMAX_DELAY);
        s_smtp_state = 3;
        util_strlcpy(s_smtp_msg, "could not start test", sizeof(s_smtp_msg));
        xSemaphoreGive(s_smtp_lock);
        return send_error(req, 500, "could not start test");
    }
    ALOGI(TAG, "SMTP test to %s requested by '%s'", to_copy, ctx.user);
    cJSON *o = cJSON_CreateObject();
    cJSON_AddBoolToObject(o, "ok", true);
    cJSON_AddBoolToObject(o, "running", true);
    return send_json(req, 202, o);
}

static esp_err_t h_wifi_test_get(httpd_req_t *req)
{
    auth_ctx_t ctx;
    if (!authenticate(req, false, &ctx)) {
        return auth_error(req, &ctx);
    }
    if (!ctx.admin) {
        return send_error(req, 403, "Insufficient permissions");
    }
    cJSON *o = cJSON_CreateObject();
    net_wifi_test_status_json(o);
    return send_json(req, 200, o);
}

static esp_err_t h_wifi_test_post(httpd_req_t *req)
{
    auth_ctx_t ctx;
    if (!authenticate(req, false, &ctx)) {
        return auth_error(req, &ctx);
    }
    if (!ctx.admin) {
        return send_error(req, 403, "Insufficient permissions");
    }
    if (!require_csrf(req, &ctx)) {
        return send_error(req, 403, "invalid CSRF token");
    }
    char *body = read_body(req, 4096, NULL);
    if (!body) {
        return send_error(req, 400, "invalid request body");
    }
    cJSON *root = cJSON_Parse(body);
    free(body);
    if (!root) {
        return send_error(req, 400, "invalid JSON");
    }
    const char *ssid = util_json_str(root, "ssid", "");
    const char *pass = util_json_str(root, "password", "");
    const char *country = util_json_str(root, "country", DEFAULT_COUNTRY);
    net_wifi_test_start(ssid, pass, country);
    cJSON_Delete(root);
    cJSON *o = cJSON_CreateObject();
    cJSON_AddBoolToObject(o, "ok", true);
    cJSON_AddBoolToObject(o, "running", true);
    return send_json(req, 202, o);
}

static esp_err_t h_logs(httpd_req_t *req)
{
    auth_ctx_t ctx;
    if (!authenticate(req, false, &ctx)) {
        return auth_error(req, &ctx);
    }
    if (!ctx.admin) {
        return send_error(req, 403, "Insufficient permissions");
    }
    cJSON *arr = app_log_json(120);
    cJSON *o = cJSON_CreateObject();
    cJSON_AddItemToObject(o, "lines", arr ? arr : cJSON_CreateArray());
    return send_json(req, 200, o);
}

/* ------------------------------ server setup ------------------------------ */

static const httpd_uri_t s_uris[] = {
    { .uri = "/", .method = HTTP_GET, .handler = h_root },
    { .uri = "/favicon.svg", .method = HTTP_GET, .handler = h_favicon },
    { .uri = "/api/auth/state", .method = HTTP_GET, .handler = h_auth_state },
    { .uri = "/api/setup", .method = HTTP_POST, .handler = h_setup },
    { .uri = "/api/login", .method = HTTP_POST, .handler = h_login },
    { .uri = "/api/logout", .method = HTTP_POST, .handler = h_logout },
    { .uri = "/api/status", .method = HTTP_GET, .handler = h_status },
    { .uri = "/api/config", .method = HTTP_GET, .handler = h_config_get },
    { .uri = "/api/config", .method = HTTP_PUT, .handler = h_config_put },
    { .uri = "/api/send", .method = HTTP_POST, .handler = h_send },
    { .uri = "/api/job", .method = HTTP_GET, .handler = h_job },
    { .uri = "/api/inbox", .method = HTTP_GET, .handler = h_inbox_get },
    { .uri = "/api/inbox/action", .method = HTTP_POST, .handler = h_inbox_action },
    { .uri = "/api/users", .method = HTTP_GET, .handler = h_users_get },
    { .uri = "/api/users", .method = HTTP_POST, .handler = h_users_add },
    { .uri = "/api/users", .method = HTTP_PUT, .handler = h_users_update },
    { .uri = "/api/users/delete", .method = HTTP_POST, .handler = h_users_delete },
    { .uri = "/api/self/password", .method = HTTP_POST, .handler = h_self_password },
    { .uri = "/api/apikeys", .method = HTTP_GET, .handler = h_apikeys_get },
    { .uri = "/api/apikeys", .method = HTTP_POST, .handler = h_apikeys_create },
    { .uri = "/api/apikeys/delete", .method = HTTP_POST, .handler = h_apikeys_delete },
    { .uri = "/api/apikeys/toggle", .method = HTTP_POST, .handler = h_apikeys_toggle },
    { .uri = "/api/cert", .method = HTTP_GET, .handler = h_cert_get },
    { .uri = "/api/cert", .method = HTTP_POST, .handler = h_cert_post },
    { .uri = "/api/modem/reinit", .method = HTTP_POST, .handler = h_modem_reinit },
    { .uri = "/api/reboot", .method = HTTP_POST, .handler = h_reboot },
    { .uri = "/api/factory-reset", .method = HTTP_POST, .handler = h_factory_reset },
    { .uri = "/api/smtp/test", .method = HTTP_GET, .handler = h_smtp_test_get },
    { .uri = "/api/smtp/test", .method = HTTP_POST, .handler = h_smtp_test_post },
    { .uri = "/api/wifi/test", .method = HTTP_GET, .handler = h_wifi_test_get },
    { .uri = "/api/wifi/test", .method = HTTP_POST, .handler = h_wifi_test_post },
    { .uri = "/api/logs", .method = HTTP_GET, .handler = h_logs },
};

static esp_err_t register_handlers(httpd_handle_t h)
{
    for (size_t i = 0; i < ARRAY_SIZE(s_uris); i++) {
        esp_err_t e = httpd_register_uri_handler(h, &s_uris[i]);
        if (e != ESP_OK) {
            ALOGE(TAG, "register %s: %s", s_uris[i].uri, esp_err_to_name(e));
        }
    }
    return ESP_OK;
}

/* mbedTLS has no build option for individual suites, and the TLS 1.3 server
 * takes the first client-offered suite it accepts, so trim the compiled-in
 * list here.  The AES-CCM_8 suites (8-byte authentication tag instead of 16)
 * are never offered, in either TLS version.  0x1304 has a full 16-byte tag
 * and stays.  Re-check this list if the PlatformIO platform is bumped. */
static bool suite_dropped(int id)
{
    switch (id) {
    case 0x1305: /* TLS_AES_128_CCM_8_SHA256  (TLS 1.3) */
    case 0xC0AE: /* ECDHE_ECDSA_AES_128_CCM_8 (TLS 1.2) */
    case 0xC0AF: /* ECDHE_ECDSA_AES_256_CCM_8 (TLS 1.2) */
        return true;
    default:
        return false;
    }
}

/* Filtered copy of the list mbedTLS would use by default.  Built once, under
 * s_srv_lock, on the first HTTPS start. */
static const int *https_ciphersuites(void)
{
    static int list[64];
    static bool built;

    if (!built) {
        built = true;
        const int *all = esp_tls_get_ciphersuites_list();
        size_t n = 0;

        for (size_t i = 0; all[i] && n + 1 < ARRAY_SIZE(list); i++) {
            if (suite_dropped(all[i])) {
                continue;
            }
            list[n++] = all[i];
        }
        list[n] = 0;
    }

    /* An empty list would fail every handshake; keep the default instead. */
    return list[0] ? list : NULL;
}

static void https_apply(void)
{
    xSemaphoreTake(s_srv_lock, portMAX_DELAY);

    if (s_tls) {
        httpd_ssl_stop(s_tls);
        s_tls = NULL;
        free(s_tls_cert);
        free(s_tls_key);
        s_tls_cert = NULL;
        s_tls_key = NULL;
    }

    store_lock();
    bool enabled = store_config()->https.enabled;
    bool tls13_only = store_config()->https.require_tls13;
    store_unlock();

    if (!enabled || !certs_loaded()) {
        xSemaphoreGive(s_srv_lock);
        return;
    }

    if (certs_dup_pems(&s_tls_cert, &s_tls_key) != ESP_OK) {
        s_tls_cert = NULL;
        s_tls_key = NULL;
        xSemaphoreGive(s_srv_lock);
        return;
    }

    httpd_ssl_config_t sc = HTTPD_SSL_CONFIG_DEFAULT();
    if (tls13_only) {
        /* Restrict this listener only; the SMTP client keeps TLS 1.2 support. */
        sc.tls_version = ESP_TLS_VER_TLS_1_3;
    }
    sc.ciphersuites_list = https_ciphersuites();
    sc.servercert = (const unsigned char *)s_tls_cert;
    sc.servercert_len = strlen(s_tls_cert) + 1;
    sc.prvtkey_pem = (const unsigned char *)s_tls_key;
    sc.prvtkey_len = strlen(s_tls_key) + 1;
    sc.httpd.max_uri_handlers = 48;
    /* mbedTLS buffers live in PSRAM (CONFIG_MBEDTLS_EXTERNAL_MEM_ALLOC), so a
     * session no longer pins ~12 KB of internal DRAM.  7 slots are the browser
     * per-origin limit (6) plus one spare, so a retry does not trip LRU purge.
     * Socket budget: HTTP 7+3 and HTTPS 7+3 = 20 of 24. */
    sc.httpd.max_open_sockets = 7;
    /* Handshakes are serialized in this task at roughly one per 300 ms, so a
     * reboot reconnect burst needs room to queue rather than drop SYNs. */
    sc.httpd.backlog_conn = 10;
    /* Persistent-connection idle window.  The UI polls every 5 s; at the 5 s
     * default many polls land just after the server closed the socket and pay
     * for a fresh handshake. */
    sc.httpd.recv_wait_timeout = 15;
    /* 12 KB is enough for the server-side TLS handshake (which runs in this
     * httpd task) while leaving internal DRAM for the rest of the system. */
    sc.httpd.stack_size = 12288;
    sc.httpd.lru_purge_enable = true;
    /* TCP keepalive probes so a vanished peer is detected and its slot freed. */
    sc.httpd.keep_alive_enable = true;
    sc.httpd.keep_alive_idle = 5;
    sc.httpd.keep_alive_interval = 5;
    sc.httpd.keep_alive_count = 3;
    /* A stalled client must not hold the single httpd task for 10 seconds. */
    sc.tls_handshake_timeout_ms = 5000;

    if (httpd_ssl_start(&s_tls, &sc) != ESP_OK) {
        ALOGE(TAG, "failed to start HTTPS server");
        s_tls = NULL;
        free(s_tls_cert);
        free(s_tls_key);
        s_tls_cert = NULL;
        s_tls_key = NULL;
    } else {
        register_handlers(s_tls);
        ALOGI(TAG, "HTTPS server listening on :443");
    }
    xSemaphoreGive(s_srv_lock);
}

static bool https_running(void)
{
    xSemaphoreTake(s_srv_lock, portMAX_DELAY);
    bool running = s_tls != NULL;
    xSemaphoreGive(s_srv_lock);
    return running;
}

static void https_worker(void *arg)
{
    (void)arg;
    for (;;) {
        xSemaphoreTake(s_restart_sem, portMAX_DELAY);
        vTaskDelay(pdMS_TO_TICKS(500));

        /* A queued token means an explicit config/cert change; without it this
         * wakeup was only an address update. */
        bool force = xSemaphoreTake(s_force_sem, 0) == pdTRUE;

        store_lock();
        bool enabled = store_config()->https.enabled;
        char host[64];
        char ip[16];
        util_strlcpy(host, store_config()->hostname, sizeof(host));
        util_strlcpy(ip, s_last_ip, sizeof(ip));
        store_unlock();

        bool need = force;
        if (enabled && !certs_loaded() && ip[0]) {
            char err[128];
            if (certs_generate(host, ip, err, sizeof(err)) == ESP_OK) {
                need = true;
            } else {
                ALOGE(TAG, "certificate generation failed: %s", err);
            }
        }
        /* Enabled but not listening (or disabled but still listening).  This
         * also retries a failed start on the next trigger. */
        if (enabled != https_running()) {
            need = true;
        }

        if (need) {
            https_apply();
        }
    }
}

void web_reconfigure(void)
{
    if (!s_restart_sem || !s_force_sem) {
        return;
    }
    /* Config/certificate change: rebuild the server even if it is listening. */
    xSemaphoreGive(s_force_sem);
    xSemaphoreGive(s_restart_sem);
}

static void on_ip(const char *ifname, const char *ip)
{
    (void)ifname;
    store_lock();
    util_strlcpy(s_last_ip, ip, sizeof(s_last_ip));
    store_unlock();
    /* The address is only needed if a certificate still has to be generated or
     * the server is not running; do not tear down a working listener for a
     * DHCP renew or a failover. */
    if (s_restart_sem) {
        xSemaphoreGive(s_restart_sem);
    }
}

esp_err_t web_init(void)
{
    s_srv_lock = xSemaphoreCreateMutex();
    s_restart_sem = xSemaphoreCreateBinary();
    s_force_sem = xSemaphoreCreateBinary();
    s_smtp_lock = xSemaphoreCreateMutex();
    if (!s_srv_lock || !s_restart_sem || !s_force_sem || !s_smtp_lock) {
        return ESP_ERR_NO_MEM;
    }

    httpd_config_t cfg = HTTPD_DEFAULT_CONFIG();
    cfg.max_uri_handlers = 48;
    cfg.max_open_sockets = 7;
    cfg.stack_size = 12288;
    cfg.lru_purge_enable = true;
    /* Same post-reboot burst handling as the HTTPS server. */
    cfg.backlog_conn = 10;
    /* Let the UI's 5 s poll reuse a persistent connection. */
    cfg.recv_wait_timeout = 15;
    /* TCP keepalive probes so a vanished peer is detected and its slot freed. */
    cfg.keep_alive_enable = true;
    cfg.keep_alive_idle = 5;
    cfg.keep_alive_interval = 5;
    cfg.keep_alive_count = 3;
    cfg.server_port = 80;

    if (httpd_start(&s_http, &cfg) != ESP_OK) {
        ALOGE(TAG, "failed to start HTTP server");
        return ESP_FAIL;
    }
    register_handlers(s_http);
    ALOGI(TAG, "HTTP server listening on :80");

    xTaskCreate(https_worker, "https", 8192, NULL, 4, NULL);
    net_set_ip_cb(on_ip);

    /* The interface may have obtained its address before the callback was
     * installed; seed the state so HTTPS can start and certificates can be
     * generated at boot. */
    const char *ip = net_active_ip();
    if (ip && ip[0]) {
        on_ip(NULL, ip);
    }

    if (certs_loaded()) {
        https_apply();
    }
    return ESP_OK;
}
