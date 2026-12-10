#include "mailer.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "esp_crt_bundle.h"
#include "esp_log.h"
#include "esp_random.h"
#include "lwip/netdb.h"
#include "lwip/sockets.h"
#include "mbedtls/base64.h"
#include "mbedtls/net_sockets.h"
#include "mbedtls/ssl.h"
#include "mbedtls/x509_crt.h"

#include "app_log.h"
#include "config.h"
#include "net.h"
#include "store.h"
#include "util.h"

static const char *TAG = "mail";

/* Keep untrusted text (SMS-derived subjects, custom EHLO names) from
 * injecting extra SMTP header or command lines. */
static void sanitize_line(const char *in, char *out, size_t len)
{
    size_t o = 0;
    for (const char *p = in ? in : ""; *p && o + 1 < len; p++) {
        char c = *p;
        if (c == '\r' || c == '\n') {
            if (o > 0 && out[o - 1] != ' ') {
                out[o++] = ' ';
            }
        } else {
            out[o++] = c;
        }
    }
    out[o] = '\0';
}

typedef struct {
    int fd;
    bool tls;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_x509_crt ca;
    bool ssl_init;
    bool conf_init;
    bool ca_init;
} conn_t;

static int bio_send(void *ctx, const unsigned char *buf, size_t len)
{
    conn_t *c = (conn_t *)ctx;
    int n = send(c->fd, buf, len, 0);
    if (n < 0) {
        return MBEDTLS_ERR_NET_SEND_FAILED;
    }
    return n;
}

static int bio_recv(void *ctx, unsigned char *buf, size_t len)
{
    conn_t *c = (conn_t *)ctx;
    int n = recv(c->fd, buf, len, 0);
    if (n < 0) {
        return MBEDTLS_ERR_NET_RECV_FAILED;
    }
    return n;
}

static int conn_read(conn_t *c, unsigned char *buf, size_t len)
{
    if (c->tls) {
        for (;;) {
            int n = mbedtls_ssl_read(&c->ssl, buf, len);
            /* A TLS 1.3 NewSessionTicket is a non-fatal post-handshake message
             * that mbedTLS reports as an error; process it and read again. */
            if (n != MBEDTLS_ERR_SSL_WANT_READ && n != MBEDTLS_ERR_SSL_WANT_WRITE &&
                n != MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET) {
                return n;
            }
        }
    }
    for (;;) {
        int n = recv(c->fd, buf, len, 0);
        if (n >= 0) {
            return n;
        }
        if (errno == EINTR) {
            continue;
        }
        return -1;
    }
}

static int conn_write(conn_t *c, const char *data, size_t len)
{
    size_t off = 0;
    while (off < len) {
        int n;
        if (c->tls) {
            n = mbedtls_ssl_write(&c->ssl, (const unsigned char *)data + off, len - off);
            if (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE ||
                n == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET) {
                continue;
            }
        } else {
            n = send(c->fd, data + off, len - off, 0);
        }
        if (n <= 0) {
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static int conn_write_str(conn_t *c, const char *s)
{
    return conn_write(c, s, strlen(s));
}

static int conn_getline(conn_t *c, char *buf, size_t size)
{
    size_t i = 0;
    while (i + 1 < size) {
        unsigned char ch;
        int n = conn_read(c, &ch, 1);
        if (n <= 0) {
            return -1;
        }
        if (ch == '\n') {
            buf[i] = '\0';
            if (i > 0 && buf[i - 1] == '\r') {
                buf[i - 1] = '\0';
            }
            return 0;
        }
        buf[i++] = (char)ch;
    }
    return -1;
}

/* Returns 0 when the expected code arrived, the actual positive code on a
 * mismatch, or a negative value on transport errors. */
static int smtp_expect(conn_t *c, int code, char *detail, size_t detail_len)
{
    char line[512];
    for (;;) {
        if (conn_getline(c, line, sizeof(line)) != 0) {
            return -1000;
        }
        if (strlen(line) < 3 || !isdigit((unsigned char)line[0]) ||
            !isdigit((unsigned char)line[1]) || !isdigit((unsigned char)line[2])) {
            continue;
        }
        if (detail && detail_len) {
            util_strlcpy(detail, line, detail_len);
        }
        int rc = atoi(line);
        if (line[3] == '-') {
            continue;
        }
        return rc == code ? 0 : rc;
    }
}

/* Format an SMTP step failure.  A negative value means no response line was
 * read at all, which is a transport failure rather than a server rejection. */
static void smtp_result_error(char *err, size_t errlen, const char *what, int rc)
{
    if (rc < 0) {
        snprintf(err, errlen, "%s failed: no response", what);
    } else {
        snprintf(err, errlen, "%s rejected (%d)", what, rc);
    }
}

static int tls_start(conn_t *c, const char *host, const char *ca_mode, const char *ca_pem,
                     char *err, size_t errlen)
{
    mbedtls_ssl_init(&c->ssl);
    mbedtls_ssl_config_init(&c->conf);
    c->ssl_init = true;
    c->conf_init = true;

    int ret = mbedtls_ssl_config_defaults(&c->conf, MBEDTLS_SSL_IS_CLIENT,
                                          MBEDTLS_SSL_TRANSPORT_STREAM,
                                          MBEDTLS_SSL_PRESET_DEFAULT);
    if (ret != 0) {
        snprintf(err, errlen, "TLS config failed (-0x%04x)", -ret);
        return -1;
    }

    if (strcmp(ca_mode, "insecure") == 0) {
        mbedtls_ssl_conf_authmode(&c->conf, MBEDTLS_SSL_VERIFY_NONE);
    } else if (strcmp(ca_mode, "custom") == 0) {
        mbedtls_x509_crt_init(&c->ca);
        c->ca_init = true;
        ret = mbedtls_x509_crt_parse(&c->ca, (const unsigned char *)ca_pem, strlen(ca_pem) + 1);
        if (ret != 0) {
            snprintf(err, errlen, "custom CA parse failed (-0x%04x)", -ret);
            return -1;
        }
        mbedtls_ssl_conf_ca_chain(&c->conf, &c->ca, NULL);
    } else {
        esp_crt_bundle_attach(&c->conf);
    }

    ret = mbedtls_ssl_setup(&c->ssl, &c->conf);
    if (ret != 0) {
        snprintf(err, errlen, "TLS setup failed (-0x%04x)", -ret);
        return -1;
    }
    ret = mbedtls_ssl_set_hostname(&c->ssl, host);
    if (ret != 0) {
        snprintf(err, errlen, "TLS hostname failed (-0x%04x)", -ret);
        return -1;
    }
    mbedtls_ssl_set_bio(&c->ssl, c, bio_send, bio_recv, NULL);

    for (;;) {
        ret = mbedtls_ssl_handshake(&c->ssl);
        if (ret == 0) {
            break;
        }
        if (ret != MBEDTLS_ERR_SSL_WANT_READ && ret != MBEDTLS_ERR_SSL_WANT_WRITE) {
            snprintf(err, errlen, "TLS handshake failed (-0x%04x)", -ret);
            return -1;
        }
    }
    c->tls = true;
    return 0;
}

static void conn_close(conn_t *c)
{
    if (c->tls) {
        mbedtls_ssl_close_notify(&c->ssl);
    }
    if (c->ssl_init) {
        mbedtls_ssl_free(&c->ssl);
    }
    if (c->conf_init) {
        mbedtls_ssl_config_free(&c->conf);
    }
    if (c->ca_init) {
        mbedtls_x509_crt_free(&c->ca);
    }
    if (c->fd >= 0) {
        close(c->fd);
        c->fd = -1;
    }
}

static int smtp_auth(conn_t *c, const smtp_config_t *cfg, char *err, size_t errlen)
{
    char plain[200];
    unsigned char b64[300];
    size_t olen = 0;
    size_t ul = strlen(cfg->user);
    size_t pl = strlen(cfg->password);
    if (2 + ul + pl >= sizeof(plain)) {
        snprintf(err, errlen, "credentials too long");
        return -1;
    }
    plain[0] = '\0';
    memcpy(plain + 1, cfg->user, ul);
    plain[1 + ul] = '\0';
    memcpy(plain + 2 + ul, cfg->password, pl);
    size_t plain_len = 2 + ul + pl;
    if (mbedtls_base64_encode(b64, sizeof(b64) - 1, &olen,
                              (const unsigned char *)plain, plain_len) != 0) {
        snprintf(err, errlen, "AUTH encoding failed");
        return -1;
    }
    b64[olen] = '\0';

    char cmd[400];
    snprintf(cmd, sizeof(cmd), "AUTH PLAIN %s\r\n", b64);
    if (conn_write_str(c, cmd) != 0) {
        snprintf(err, errlen, "AUTH write failed");
        return -1;
    }
    char detail[128];
    int rc = smtp_expect(c, 235, detail, sizeof(detail));
    if (rc == 0) {
        return 0;
    }

    /* Fall back to AUTH LOGIN. */
    if (conn_write_str(c, "AUTH LOGIN\r\n") != 0) {
        snprintf(err, errlen, "AUTH LOGIN write failed");
        return -1;
    }
    rc = smtp_expect(c, 334, detail, sizeof(detail));
    if (rc != 0) {
        smtp_result_error(err, errlen, "AUTH LOGIN", rc);
        return -1;
    }
    if (mbedtls_base64_encode(b64, sizeof(b64) - 1, &olen,
                              (const unsigned char *)cfg->user, strlen(cfg->user)) != 0) {
        snprintf(err, errlen, "AUTH encoding failed");
        return -1;
    }
    b64[olen] = '\0';
    snprintf(cmd, sizeof(cmd), "%s\r\n", b64);
    if (conn_write_str(c, cmd) != 0) {
        snprintf(err, errlen, "AUTH write failed");
        return -1;
    }
    rc = smtp_expect(c, 334, detail, sizeof(detail));
    if (rc != 0) {
        smtp_result_error(err, errlen, "AUTH LOGIN", rc);
        return -1;
    }
    if (mbedtls_base64_encode(b64, sizeof(b64) - 1, &olen,
                              (const unsigned char *)cfg->password, strlen(cfg->password)) != 0) {
        snprintf(err, errlen, "AUTH encoding failed");
        return -1;
    }
    b64[olen] = '\0';
    snprintf(cmd, sizeof(cmd), "%s\r\n", b64);
    if (conn_write_str(c, cmd) != 0) {
        snprintf(err, errlen, "AUTH write failed");
        return -1;
    }
    rc = smtp_expect(c, 235, detail, sizeof(detail));
    if (rc != 0) {
        smtp_result_error(err, errlen, "SMTP authentication", rc);
        return -1;
    }
    return 0;
}

static int smtp_body(conn_t *c, const char *body)
{
    const char *p = body;
    char line[1024];
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t n = nl ? (size_t)(nl - p) : strlen(p);
        /* Drop the CR of an existing CRLF; we add our own line ending. */
        if (n > 0 && p[n - 1] == '\r') {
            n--;
        }
        if (n == 0) {
            if (conn_write_str(c, "\r\n") != 0) {
                return -1;
            }
        } else {
            size_t off = 0;
            while (off < n) {
                size_t chunk = n - off;
                if (chunk > sizeof(line) - 3) {
                    chunk = sizeof(line) - 3;
                }
                size_t o = 0;
                if (p[off] == '.') {
                    line[o++] = '.';
                }
                memcpy(line + o, p + off, chunk);
                o += chunk;
                line[o++] = '\r';
                line[o++] = '\n';
                if (conn_write(c, line, o) != 0) {
                    return -1;
                }
                off += chunk;
            }
        }
        p += n;
        if (*p == '\r') {
            p++;
        }
        if (*p == '\n') {
            p++;
        }
    }
    return conn_write_str(c, ".\r\n");
}

esp_err_t mailer_send(const char *to, const char *subject, const char *body,
                      char *err, size_t errlen)
{
    err[0] = '\0';

    store_lock();
    app_config_t *cfg = store_config();
    smtp_config_t smtp = cfg->smtp;
    store_unlock();

    if (!smtp.enabled) {
        snprintf(err, errlen, "SMTP is not enabled");
        ALOGW(TAG, "email to %s failed: %s", to, err);
        return ESP_ERR_INVALID_STATE;
    }
    if (!smtp.host[0] || !smtp.from[0]) {
        snprintf(err, errlen, "SMTP host and From address are required");
        ALOGW(TAG, "email to %s failed: %s", to, err);
        return ESP_ERR_INVALID_STATE;
    }
    if (!util_is_valid_email(to)) {
        snprintf(err, errlen, "invalid recipient address");
        ALOGW(TAG, "email to %s failed: %s", to, err);
        return ESP_ERR_INVALID_ARG;
    }

    char portstr[8];
    snprintf(portstr, sizeof(portstr), "%u", smtp.port);
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo *res = NULL;
    int gai = getaddrinfo(smtp.host, portstr, &hints, &res);
    if (gai != 0 || !res) {
        snprintf(err, errlen, "cannot resolve SMTP host");
        ALOGW(TAG, "email to %s failed: %s", to, err);
        return ESP_FAIL;
    }

    conn_t c;
    memset(&c, 0, sizeof(c));
    c.fd = -1;
    c.fd = socket(AF_INET, SOCK_STREAM, 0);
    if (c.fd < 0) {
        freeaddrinfo(res);
        snprintf(err, errlen, "socket creation failed");
        ALOGW(TAG, "email to %s failed: %s", to, err);
        return ESP_FAIL;
    }
    struct timeval tv = { .tv_sec = 20, .tv_usec = 0 };
    setsockopt(c.fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(c.fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    if (connect(c.fd, res->ai_addr, res->ai_addrlen) != 0) {
        freeaddrinfo(res);
        conn_close(&c);
        snprintf(err, errlen, "cannot connect to SMTP server");
        ALOGW(TAG, "email to %s failed: %s", to, err);
        return ESP_FAIL;
    }
    freeaddrinfo(res);

    char detail[160];
    int rc;

    /* Implicit TLS (SMTPS): the TLS handshake happens immediately after the
     * TCP connection, before the SMTP greeting. */
    if (strcmp(smtp.security, "tls") == 0) {
        if (tls_start(&c, smtp.host, smtp.ca_mode, smtp.ca_pem, err, errlen) != 0) {
            goto fail;
        }
    }

    rc = smtp_expect(&c, 220, detail, sizeof(detail));
    if (rc != 0) {
        smtp_result_error(err, errlen, "SMTP greeting", rc);
        goto fail;
    }

    char ehlo_raw[256];
    sanitize_line(strcmp(smtp.ehlo_mode, "custom") == 0 ? smtp.ehlo : net_hostname(),
                  ehlo_raw, sizeof(ehlo_raw));
    const char *ehlo = ehlo_raw;
    char line[640];

    snprintf(line, sizeof(line), "EHLO %s\r\n", ehlo);
    if (conn_write_str(&c, line) != 0) {
        snprintf(err, errlen, "EHLO write failed");
        goto fail;
    }
    rc = smtp_expect(&c, 250, detail, sizeof(detail));
    if (rc != 0) {
        smtp_result_error(err, errlen, "EHLO", rc);
        goto fail;
    }

    if (strcmp(smtp.security, "starttls") == 0) {
        if (conn_write_str(&c, "STARTTLS\r\n") != 0) {
            snprintf(err, errlen, "STARTTLS write failed");
            goto fail;
        }
        rc = smtp_expect(&c, 220, detail, sizeof(detail));
        if (rc != 0) {
            smtp_result_error(err, errlen, "STARTTLS", rc);
            goto fail;
        }
        if (tls_start(&c, smtp.host, smtp.ca_mode, smtp.ca_pem, err, errlen) != 0) {
            goto fail;
        }
        snprintf(line, sizeof(line), "EHLO %s\r\n", ehlo);
        if (conn_write_str(&c, line) != 0) {
            snprintf(err, errlen, "EHLO write failed");
            goto fail;
        }
        rc = smtp_expect(&c, 250, detail, sizeof(detail));
        if (rc != 0) {
            smtp_result_error(err, errlen, "EHLO after STARTTLS", rc);
            goto fail;
        }
    }

    if (smtp.auth && smtp.user[0]) {
        if (smtp_auth(&c, &smtp, err, errlen) != 0) {
            goto fail;
        }
    }

    snprintf(line, sizeof(line), "MAIL FROM:<%s>\r\n", smtp.from);
    if (conn_write_str(&c, line) != 0) {
        snprintf(err, errlen, "MAIL FROM write failed");
        goto fail;
    }
    rc = smtp_expect(&c, 250, detail, sizeof(detail));
    if (rc != 0) {
        smtp_result_error(err, errlen, "MAIL FROM", rc);
        goto fail;
    }

    snprintf(line, sizeof(line), "RCPT TO:<%s>\r\n", to);
    if (conn_write_str(&c, line) != 0) {
        snprintf(err, errlen, "RCPT TO write failed");
        goto fail;
    }
    rc = smtp_expect(&c, 250, detail, sizeof(detail));
    if (rc != 0 && rc != 251) {
        smtp_result_error(err, errlen, "RCPT TO", rc);
        goto fail;
    }

    if (conn_write_str(&c, "DATA\r\n") != 0) {
        snprintf(err, errlen, "DATA write failed");
        goto fail;
    }
    rc = smtp_expect(&c, 354, detail, sizeof(detail));
    if (rc != 0) {
        smtp_result_error(err, errlen, "DATA", rc);
        goto fail;
    }

    char date[64];
    util_http_date(date, sizeof(date));
    char msgid[128];
    snprintf(msgid, sizeof(msgid), "<%08x.%08x@%s>", (unsigned)esp_random(),
             (unsigned)util_now_ms(), net_hostname());
    char subject_safe[512];
    sanitize_line(subject, subject_safe, sizeof(subject_safe));

    char *headers = malloc(2048);
    if (!headers) {
        snprintf(err, errlen, "out of memory");
        goto fail;
    }
    snprintf(headers, 2048,
             "Date: %s\r\n"
             "From: <%s>\r\n"
             "To: <%s>\r\n"
             "Subject: %s\r\n"
             "Message-ID: %s\r\n"
             "MIME-Version: 1.0\r\n"
             "Content-Type: text/plain; charset=UTF-8\r\n"
             "Content-Transfer-Encoding: 8bit\r\n"
             "\r\n",
             date, smtp.from, to, subject_safe, msgid);
    if (conn_write_str(&c, headers) != 0) {
        free(headers);
        snprintf(err, errlen, "message write failed");
        goto fail;
    }
    free(headers);

    if (smtp_body(&c, body ? body : "") != 0) {
        snprintf(err, errlen, "message body write failed");
        goto fail;
    }

    rc = smtp_expect(&c, 250, detail, sizeof(detail));
    if (rc != 0) {
        smtp_result_error(err, errlen, "message", rc);
        goto fail;
    }

    conn_write_str(&c, "QUIT\r\n");
    conn_close(&c);
    ALOGI(TAG, "email to %s sent via %s:%u (%s)", to, smtp.host,
          (unsigned)smtp.port, smtp.security);
    return ESP_OK;

fail:
    conn_close(&c);
    ALOGW(TAG, "email to %s failed via %s:%u (%s): %s", to, smtp.host,
          (unsigned)smtp.port, smtp.security, err);
    return ESP_FAIL;
}

esp_err_t mailer_test(const char *to, char *err, size_t errlen)
{
    char body[256];
    snprintf(body, sizeof(body),
             "This is a test message from your " FW_PRODUCT " (%s).\r\n"
             "If you can read this, SMTP delivery is working.\r\n",
             net_hostname());
    return mailer_send(to, FW_PRODUCT " test message", body, err, errlen);
}

bool mailer_configured(void)
{
    store_lock();
    bool ok = store_config()->smtp.enabled && store_config()->smtp.host[0] &&
              store_config()->smtp.from[0];
    store_unlock();
    return ok;
}
