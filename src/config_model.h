#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "cJSON.h"
#include "config.h"

typedef struct {
    bool enabled;
    char ssid[33];
    char password[65];
    char country[4];
    bool static_ip;
    char ip[16];
    char netmask[16];
    char gateway[16];
} app_wifi_config_t;

typedef struct {
    bool static_ip;
    char ip[16];
    char netmask[16];
    char gateway[16];
} app_eth_config_t;

typedef struct {
    bool manual_ntp;
    char ntp1[128];
    char ntp2[128];
    bool manual_dns;
    char dns1[16];
    char dns2[16];
} time_dns_config_t;

typedef struct {
    bool smsc_auto;
    char smsc[32];
    char pin[16];
    bool remember_pin;
    uint8_t billing_reset_day;
    uint8_t network_mode;               /* AT+CNMP preferred mode */
} modem_config_t;

typedef struct {
    bool enabled;
    char host[128];
    uint16_t port;
    char security[12];
    bool auth;
    char user[64];
    char password[80];
    char from[128];
    char ehlo_mode[8];
    char ehlo[255];
    char ca_mode[12];
    char ca_pem[4096];
} smtp_config_t;

typedef struct {
    bool enabled;
    bool redirect_http;
    bool apikey_over_http;
    bool require_tls13;                 /* HTTPS listener accepts TLS 1.3 only */
} https_config_t;

typedef struct {
    char id[16];
    bool enabled;
    char match_from[64];
    char match_text[128];
    char target[8];
    char address[128];
    char subject[128];
    char body[1024];
} forward_rule_t;

typedef struct {
    int version;
    char hostname[64];
    app_eth_config_t eth;
    app_wifi_config_t wifi;
    time_dns_config_t time_dns;
    modem_config_t modem;
    smtp_config_t smtp;
    https_config_t https;
    forward_rule_t rules[MAX_FORWARD_RULES];
    int rule_count;
    bool delete_after_forward;
    bool forward_retry_enabled;
    uint32_t forward_retry_interval_s;      /* 30..3600 */
    uint32_t forward_retry_window_s;        /* interval+1..86400 */
    uint32_t default_quota;
} app_config_t;

void config_defaults(app_config_t *c, const char *hostname);
void config_to_json(const app_config_t *c, cJSON *root, bool redact);
bool config_from_json(app_config_t *c, const cJSON *root, char *err, size_t errlen);
void config_rule_to_json(const forward_rule_t *r, cJSON *o, bool redact);
bool config_rule_from_json(forward_rule_t *r, const cJSON *o, char *err, size_t errlen);
