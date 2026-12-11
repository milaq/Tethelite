#include "config_model.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "config.h"
#include "util.h"

static void set_str(char *dst, size_t size, const char *src)
{
    if (src) {
        util_strlcpy(dst, src, size);
    }
}

static void json_str_if(const cJSON *o, const char *key, char *dst, size_t size)
{
    const cJSON *it = cJSON_GetObjectItemCaseSensitive(o, key);
    if (cJSON_IsString(it) && it->valuestring) {
        set_str(dst, size, it->valuestring);
    }
}

static void json_bool_if(const cJSON *o, const char *key, bool *dst)
{
    const cJSON *it = cJSON_GetObjectItemCaseSensitive(o, key);
    if (cJSON_IsBool(it)) {
        *dst = cJSON_IsTrue(it);
    }
}

static void json_int_if(const cJSON *o, const char *key, int *dst)
{
    const cJSON *it = cJSON_GetObjectItemCaseSensitive(o, key);
    if (cJSON_IsNumber(it)) {
        *dst = it->valueint;
    }
}

void config_defaults(app_config_t *c, const char *hostname)
{
    memset(c, 0, sizeof(*c));
    c->version = 1;
    set_str(c->hostname, sizeof(c->hostname), hostname ? hostname : "smsgateway");

    c->wifi.enabled = false;
    set_str(c->wifi.country, sizeof(c->wifi.country), DEFAULT_COUNTRY);

    c->time_dns.manual_ntp = false;
    c->time_dns.manual_dns = false;

    c->modem.smsc_auto = true;
    c->modem.billing_reset_day = 1;
    c->modem.network_mode = MODEM_NETMODE_AUTO;

    c->smtp.enabled = false;
    c->smtp.port = DEFAULT_SMTP_PORT;
    set_str(c->smtp.security, sizeof(c->smtp.security), "starttls");
    c->smtp.auth = false;
    set_str(c->smtp.ehlo_mode, sizeof(c->smtp.ehlo_mode), "auto");
    set_str(c->smtp.ca_mode, sizeof(c->smtp.ca_mode), "bundle");

    c->https.enabled = DEFAULT_HTTPS_ENABLED;
    c->https.redirect_http = DEFAULT_HTTPS_REDIRECT;
    c->https.apikey_over_http = DEFAULT_APIKEY_OVER_HTTP;
    c->https.require_tls13 = false;

    c->delete_after_forward = false;
    c->forward_retry_enabled = FWD_RETRY_DEFAULT_ENABLED;
    c->forward_retry_interval_s = FWD_RETRY_DEFAULT_INTERVAL_S;
    c->forward_retry_window_s = FWD_RETRY_DEFAULT_WINDOW_S;
    c->default_quota = 0;
}

void config_rule_to_json(const forward_rule_t *r, cJSON *o, bool redact)
{
    (void)redact;
    cJSON_AddStringToObject(o, "id", r->id);
    cJSON_AddBoolToObject(o, "enabled", r->enabled);
    cJSON_AddStringToObject(o, "matchFrom", r->match_from);
    cJSON_AddStringToObject(o, "matchText", r->match_text);
    cJSON_AddStringToObject(o, "target", r->target);
    cJSON_AddStringToObject(o, "address", r->address);
    cJSON_AddStringToObject(o, "subject", r->subject);
    cJSON_AddStringToObject(o, "body", r->body);
}

bool config_rule_from_json(forward_rule_t *r, const cJSON *o, char *err, size_t errlen)
{
    if (!cJSON_IsObject(o)) {
        snprintf(err, errlen, "rule is not an object");
        return false;
    }
    memset(r, 0, sizeof(*r));
    json_str_if(o, "id", r->id, sizeof(r->id));
    if (!r->id[0]) {
        util_random_hex(r->id, 6);
    }
    json_bool_if(o, "enabled", &r->enabled);
    json_str_if(o, "matchFrom", r->match_from, sizeof(r->match_from));
    json_str_if(o, "matchText", r->match_text, sizeof(r->match_text));
    json_str_if(o, "target", r->target, sizeof(r->target));
    json_str_if(o, "address", r->address, sizeof(r->address));
    json_str_if(o, "subject", r->subject, sizeof(r->subject));
    json_str_if(o, "body", r->body, sizeof(r->body));

    if (strcmp(r->target, "email") == 0) {
        if (!util_is_valid_email(r->address)) {
            snprintf(err, errlen, "invalid email address in forwarding rule");
            return false;
        }
    } else if (strcmp(r->target, "sms") == 0) {
        char norm[24];
        if (!util_normalize_phone(r->address, norm, sizeof(norm))) {
            snprintf(err, errlen, "invalid phone number in forwarding rule");
            return false;
        }
        set_str(r->address, sizeof(r->address), norm);
    } else {
        snprintf(err, errlen, "forwarding rule target must be email or sms");
        return false;
    }
    if (!r->body[0]) {
        set_str(r->body, sizeof(r->body),
                strcmp(r->target, "sms") == 0 ? "{from}: {text}"
                                              : "SMS from {from} at {time}:\n{text}");
    }
    return true;
}

void config_to_json(const app_config_t *c, cJSON *root, bool redact)
{
    cJSON_AddNumberToObject(root, "version", c->version);
    cJSON_AddStringToObject(root, "hostname", c->hostname);

    cJSON *eth = cJSON_AddObjectToObject(root, "eth");
    cJSON_AddBoolToObject(eth, "static", c->eth.static_ip);
    cJSON_AddStringToObject(eth, "ip", c->eth.ip);
    cJSON_AddStringToObject(eth, "netmask", c->eth.netmask);
    cJSON_AddStringToObject(eth, "gateway", c->eth.gateway);

    cJSON *wifi = cJSON_AddObjectToObject(root, "wifi");
    cJSON_AddBoolToObject(wifi, "enabled", c->wifi.enabled);
    cJSON_AddStringToObject(wifi, "ssid", c->wifi.ssid);
    if (redact) {
        cJSON_AddBoolToObject(wifi, "passwordSet", c->wifi.password[0] != '\0');
    } else {
        cJSON_AddStringToObject(wifi, "password", c->wifi.password);
    }
    cJSON_AddStringToObject(wifi, "country", c->wifi.country);
    cJSON_AddBoolToObject(wifi, "static", c->wifi.static_ip);
    cJSON_AddStringToObject(wifi, "ip", c->wifi.ip);
    cJSON_AddStringToObject(wifi, "netmask", c->wifi.netmask);
    cJSON_AddStringToObject(wifi, "gateway", c->wifi.gateway);

    cJSON *ntp = cJSON_AddObjectToObject(root, "ntp");
    cJSON_AddBoolToObject(ntp, "manual", c->time_dns.manual_ntp);
    cJSON_AddStringToObject(ntp, "server1", c->time_dns.ntp1);
    cJSON_AddStringToObject(ntp, "server2", c->time_dns.ntp2);

    cJSON *dns = cJSON_AddObjectToObject(root, "dns");
    cJSON_AddBoolToObject(dns, "manual", c->time_dns.manual_dns);
    cJSON_AddStringToObject(dns, "server1", c->time_dns.dns1);
    cJSON_AddStringToObject(dns, "server2", c->time_dns.dns2);

    cJSON *modem = cJSON_AddObjectToObject(root, "modem");
    cJSON_AddBoolToObject(modem, "smscAuto", c->modem.smsc_auto);
    cJSON_AddStringToObject(modem, "smsc", c->modem.smsc);
    if (redact) {
        cJSON_AddBoolToObject(modem, "pinSet", c->modem.pin[0] != '\0');
    } else {
        cJSON_AddStringToObject(modem, "pin", c->modem.pin);
    }
    cJSON_AddBoolToObject(modem, "rememberPin", c->modem.remember_pin);
    cJSON_AddNumberToObject(modem, "billingResetDay", c->modem.billing_reset_day);
    cJSON_AddNumberToObject(modem, "networkMode", c->modem.network_mode);

    cJSON *smtp = cJSON_AddObjectToObject(root, "smtp");
    cJSON_AddBoolToObject(smtp, "enabled", c->smtp.enabled);
    cJSON_AddStringToObject(smtp, "host", c->smtp.host);
    cJSON_AddNumberToObject(smtp, "port", c->smtp.port);
    cJSON_AddStringToObject(smtp, "security", c->smtp.security);
    cJSON_AddBoolToObject(smtp, "auth", c->smtp.auth);
    cJSON_AddStringToObject(smtp, "user", c->smtp.user);
    if (redact) {
        cJSON_AddBoolToObject(smtp, "passwordSet", c->smtp.password[0] != '\0');
    } else {
        cJSON_AddStringToObject(smtp, "password", c->smtp.password);
    }
    cJSON_AddStringToObject(smtp, "from", c->smtp.from);
    cJSON_AddStringToObject(smtp, "ehloMode", c->smtp.ehlo_mode);
    cJSON_AddStringToObject(smtp, "ehlo", c->smtp.ehlo);
    cJSON_AddStringToObject(smtp, "caMode", c->smtp.ca_mode);
    cJSON_AddStringToObject(smtp, "caPem", c->smtp.ca_pem);

    cJSON *https = cJSON_AddObjectToObject(root, "https");
    cJSON_AddBoolToObject(https, "enabled", c->https.enabled);
    cJSON_AddBoolToObject(https, "redirect", c->https.redirect_http);
    cJSON_AddBoolToObject(https, "apikeyOverHttp", c->https.apikey_over_http);
    cJSON_AddBoolToObject(https, "requireTls13", c->https.require_tls13);

    cJSON *fw = cJSON_AddObjectToObject(root, "forwarding");
    cJSON_AddBoolToObject(fw, "deleteAfter", c->delete_after_forward);
    cJSON_AddBoolToObject(fw, "retryEnabled", c->forward_retry_enabled);
    cJSON_AddNumberToObject(fw, "retryIntervalSec", c->forward_retry_interval_s);
    cJSON_AddNumberToObject(fw, "retryWindowSec", c->forward_retry_window_s);
    cJSON_AddNumberToObject(fw, "defaultQuota", c->default_quota);
    cJSON *rules = cJSON_AddArrayToObject(fw, "rules");
    for (int i = 0; i < c->rule_count; i++) {
        cJSON *ro = cJSON_CreateObject();
        config_rule_to_json(&c->rules[i], ro, redact);
        cJSON_AddItemToArray(rules, ro);
    }
}

static bool validate_net(const char *ip, const char *mask, const char *gw, char *err, size_t errlen, const char *what)
{
    if (!util_is_valid_ipv4(ip)) {
        snprintf(err, errlen, "%s: invalid IP address", what);
        return false;
    }
    if (!util_is_valid_ipv4(mask)) {
        snprintf(err, errlen, "%s: invalid netmask", what);
        return false;
    }
    if (gw[0] && !util_is_valid_ipv4(gw)) {
        snprintf(err, errlen, "%s: invalid gateway", what);
        return false;
    }
    return true;
}

bool config_from_json(app_config_t *c, const cJSON *root, char *err, size_t errlen)
{
    if (!cJSON_IsObject(root)) {
        snprintf(err, errlen, "config must be a JSON object");
        return false;
    }

    const cJSON *it;

    it = cJSON_GetObjectItemCaseSensitive(root, "hostname");
    if (cJSON_IsString(it)) {
        if (!util_is_valid_hostname(it->valuestring) || strlen(it->valuestring) > 63) {
            snprintf(err, errlen, "invalid hostname");
            return false;
        }
        set_str(c->hostname, sizeof(c->hostname), it->valuestring);
    }

    const cJSON *eth = cJSON_GetObjectItemCaseSensitive(root, "eth");
    if (cJSON_IsObject(eth)) {
        json_bool_if(eth, "static", &c->eth.static_ip);
        json_str_if(eth, "ip", c->eth.ip, sizeof(c->eth.ip));
        json_str_if(eth, "netmask", c->eth.netmask, sizeof(c->eth.netmask));
        json_str_if(eth, "gateway", c->eth.gateway, sizeof(c->eth.gateway));
        if (c->eth.static_ip && !validate_net(c->eth.ip, c->eth.netmask, c->eth.gateway, err, errlen, "Ethernet")) {
            return false;
        }
    }

    const cJSON *wifi = cJSON_GetObjectItemCaseSensitive(root, "wifi");
    if (cJSON_IsObject(wifi)) {
        json_bool_if(wifi, "enabled", &c->wifi.enabled);
        json_str_if(wifi, "ssid", c->wifi.ssid, sizeof(c->wifi.ssid));
        if (cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(wifi, "clearPassword"))) {
            c->wifi.password[0] = '\0';
        } else {
            const cJSON *pw = cJSON_GetObjectItemCaseSensitive(wifi, "password");
            if (cJSON_IsString(pw) && pw->valuestring[0]) {
                if (strlen(pw->valuestring) < 8 || strlen(pw->valuestring) > 63) {
                    snprintf(err, errlen, "WiFi password must be 8-63 characters");
                    return false;
                }
                set_str(c->wifi.password, sizeof(c->wifi.password), pw->valuestring);
            }
        }
        json_str_if(wifi, "country", c->wifi.country, sizeof(c->wifi.country));
        if (c->wifi.country[0] && strcmp(c->wifi.country, "01") != 0 &&
            (strlen(c->wifi.country) != 2 || !isalpha((unsigned char)c->wifi.country[0]) ||
             !isalpha((unsigned char)c->wifi.country[1]))) {
            snprintf(err, errlen, "invalid WiFi country code");
            return false;
        }
        json_bool_if(wifi, "static", &c->wifi.static_ip);
        json_str_if(wifi, "ip", c->wifi.ip, sizeof(c->wifi.ip));
        json_str_if(wifi, "netmask", c->wifi.netmask, sizeof(c->wifi.netmask));
        json_str_if(wifi, "gateway", c->wifi.gateway, sizeof(c->wifi.gateway));
        if (c->wifi.enabled && !c->wifi.ssid[0]) {
            snprintf(err, errlen, "WiFi is enabled but SSID is empty");
            return false;
        }
        if (c->wifi.enabled && c->wifi.static_ip &&
            !validate_net(c->wifi.ip, c->wifi.netmask, c->wifi.gateway, err, errlen, "WiFi")) {
            return false;
        }
    }

    const cJSON *ntp = cJSON_GetObjectItemCaseSensitive(root, "ntp");
    if (cJSON_IsObject(ntp)) {
        json_bool_if(ntp, "manual", &c->time_dns.manual_ntp);
        json_str_if(ntp, "server1", c->time_dns.ntp1, sizeof(c->time_dns.ntp1));
        json_str_if(ntp, "server2", c->time_dns.ntp2, sizeof(c->time_dns.ntp2));
        if (c->time_dns.manual_ntp) {
            if (!c->time_dns.ntp1[0] || !util_is_valid_hostname(c->time_dns.ntp1)) {
                snprintf(err, errlen, "manual NTP requires a valid primary server");
                return false;
            }
            if (c->time_dns.ntp2[0] && !util_is_valid_hostname(c->time_dns.ntp2)) {
                snprintf(err, errlen, "invalid secondary NTP server");
                return false;
            }
        }
    }

    const cJSON *dns = cJSON_GetObjectItemCaseSensitive(root, "dns");
    if (cJSON_IsObject(dns)) {
        json_bool_if(dns, "manual", &c->time_dns.manual_dns);
        json_str_if(dns, "server1", c->time_dns.dns1, sizeof(c->time_dns.dns1));
        json_str_if(dns, "server2", c->time_dns.dns2, sizeof(c->time_dns.dns2));
        if (c->time_dns.manual_dns) {
            if (!util_is_valid_ipv4(c->time_dns.dns1)) {
                snprintf(err, errlen, "manual DNS requires a valid primary IPv4 server");
                return false;
            }
            if (c->time_dns.dns2[0] && !util_is_valid_ipv4(c->time_dns.dns2)) {
                snprintf(err, errlen, "invalid secondary DNS server");
                return false;
            }
        }
    }

    const cJSON *modem = cJSON_GetObjectItemCaseSensitive(root, "modem");
    if (cJSON_IsObject(modem)) {
        json_bool_if(modem, "smscAuto", &c->modem.smsc_auto);
        json_str_if(modem, "smsc", c->modem.smsc, sizeof(c->modem.smsc));
        if (!c->modem.smsc_auto) {
            char norm[24];
            if (!util_normalize_phone(c->modem.smsc, norm, sizeof(norm))) {
                snprintf(err, errlen, "invalid SMSC number");
                return false;
            }
            set_str(c->modem.smsc, sizeof(c->modem.smsc), norm);
        }
        if (cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(modem, "clearPin"))) {
            c->modem.pin[0] = '\0';
        } else {
            const cJSON *pin = cJSON_GetObjectItemCaseSensitive(modem, "pin");
            if (cJSON_IsString(pin) && pin->valuestring[0]) {
                size_t pl = strlen(pin->valuestring);
                if (pl < 4 || pl > 8) {
                    snprintf(err, errlen, "SIM PIN must be 4-8 digits");
                    return false;
                }
                for (size_t i = 0; i < pl; i++) {
                    if (!isdigit((unsigned char)pin->valuestring[i])) {
                        snprintf(err, errlen, "SIM PIN must be digits");
                        return false;
                    }
                }
                set_str(c->modem.pin, sizeof(c->modem.pin), pin->valuestring);
            }
        }
        json_bool_if(modem, "rememberPin", &c->modem.remember_pin);
        int billing_day = c->modem.billing_reset_day;
        json_int_if(modem, "billingResetDay", &billing_day);
        if (billing_day < 1 || billing_day > 28) {
            snprintf(err, errlen, "billing reset day must be 1-28");
            return false;
        }
        c->modem.billing_reset_day = (uint8_t)billing_day;
        int net_mode = c->modem.network_mode;
        json_int_if(modem, "networkMode", &net_mode);
        if (net_mode != MODEM_NETMODE_AUTO && net_mode != MODEM_NETMODE_GSM &&
            net_mode != MODEM_NETMODE_LTE) {
            snprintf(err, errlen, "invalid network mode");
            return false;
        }
        c->modem.network_mode = (uint8_t)net_mode;
    }

    const cJSON *smtp = cJSON_GetObjectItemCaseSensitive(root, "smtp");
    if (cJSON_IsObject(smtp)) {
        json_bool_if(smtp, "enabled", &c->smtp.enabled);
        json_str_if(smtp, "host", c->smtp.host, sizeof(c->smtp.host));
        int port = c->smtp.port;
        json_int_if(smtp, "port", &port);
        if (port < 1 || port > 65535) {
            snprintf(err, errlen, "SMTP port must be 1-65535");
            return false;
        }
        c->smtp.port = (uint16_t)port;
        json_str_if(smtp, "security", c->smtp.security, sizeof(c->smtp.security));
        if (strcmp(c->smtp.security, "none") != 0 && strcmp(c->smtp.security, "starttls") != 0 &&
            strcmp(c->smtp.security, "tls") != 0) {
            snprintf(err, errlen, "SMTP security must be none, starttls or tls");
            return false;
        }
        json_bool_if(smtp, "auth", &c->smtp.auth);
        json_str_if(smtp, "user", c->smtp.user, sizeof(c->smtp.user));
        if (cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(smtp, "clearPassword"))) {
            c->smtp.password[0] = '\0';
        } else {
            const cJSON *pw = cJSON_GetObjectItemCaseSensitive(smtp, "password");
            if (cJSON_IsString(pw) && pw->valuestring[0]) {
                set_str(c->smtp.password, sizeof(c->smtp.password), pw->valuestring);
            }
        }
        json_str_if(smtp, "from", c->smtp.from, sizeof(c->smtp.from));
        json_str_if(smtp, "ehloMode", c->smtp.ehlo_mode, sizeof(c->smtp.ehlo_mode));
        json_str_if(smtp, "ehlo", c->smtp.ehlo, sizeof(c->smtp.ehlo));
        json_str_if(smtp, "caMode", c->smtp.ca_mode, sizeof(c->smtp.ca_mode));
        json_str_if(smtp, "caPem", c->smtp.ca_pem, sizeof(c->smtp.ca_pem));

        if (c->smtp.enabled) {
            if (!util_is_valid_hostname(c->smtp.host)) {
                snprintf(err, errlen, "SMTP host is invalid");
                return false;
            }
            if (!util_is_valid_email(c->smtp.from)) {
                snprintf(err, errlen, "SMTP From must be a valid email address");
                return false;
            }
        }
        if (strcmp(c->smtp.ehlo_mode, "auto") != 0 && strcmp(c->smtp.ehlo_mode, "custom") != 0) {
            snprintf(err, errlen, "EHLO mode must be auto or custom");
            return false;
        }
        if (strcmp(c->smtp.ehlo_mode, "custom") == 0) {
            if (!c->smtp.ehlo[0] || strlen(c->smtp.ehlo) > 255) {
                snprintf(err, errlen, "custom EHLO name is required");
                return false;
            }
        }
        if (strcmp(c->smtp.ca_mode, "bundle") != 0 && strcmp(c->smtp.ca_mode, "custom") != 0 &&
            strcmp(c->smtp.ca_mode, "insecure") != 0) {
            snprintf(err, errlen, "CA mode must be bundle, custom or insecure");
            return false;
        }
        if (strcmp(c->smtp.ca_mode, "custom") == 0 && !c->smtp.ca_pem[0]) {
            snprintf(err, errlen, "custom CA mode requires a PEM bundle");
            return false;
        }
    }

    const cJSON *https = cJSON_GetObjectItemCaseSensitive(root, "https");
    if (cJSON_IsObject(https)) {
        json_bool_if(https, "enabled", &c->https.enabled);
        json_bool_if(https, "redirect", &c->https.redirect_http);
        json_bool_if(https, "apikeyOverHttp", &c->https.apikey_over_http);
        json_bool_if(https, "requireTls13", &c->https.require_tls13);
        /* redirect_http is a stored preference and may be true while HTTPS is
         * disabled.  The server only honours it when HTTPS is enabled and the
         * TLS listener is actually running. */
    }

    const cJSON *fw = cJSON_GetObjectItemCaseSensitive(root, "forwarding");
    if (cJSON_IsObject(fw)) {
        json_bool_if(fw, "deleteAfter", &c->delete_after_forward);
        json_bool_if(fw, "retryEnabled", &c->forward_retry_enabled);
        int interval = (int)c->forward_retry_interval_s;
        json_int_if(fw, "retryIntervalSec", &interval);
        if (interval < FWD_RETRY_INTERVAL_MIN_S ||
            interval > FWD_RETRY_INTERVAL_MAX_S) {
            snprintf(err, errlen, "retry interval must be %d-%d seconds",
                     FWD_RETRY_INTERVAL_MIN_S, FWD_RETRY_INTERVAL_MAX_S);
            return false;
        }
        int window = (int)c->forward_retry_window_s;
        json_int_if(fw, "retryWindowSec", &window);
        if (window <= interval || window > FWD_RETRY_WINDOW_MAX_S) {
            snprintf(err, errlen,
                     "retry window must be greater than the interval and at most %d seconds",
                     FWD_RETRY_WINDOW_MAX_S);
            return false;
        }
        c->forward_retry_interval_s = (uint32_t)interval;
        c->forward_retry_window_s = (uint32_t)window;
        int q = (int)c->default_quota;
        json_int_if(fw, "defaultQuota", &q);
        if (q < 0) {
            snprintf(err, errlen, "default quota cannot be negative");
            return false;
        }
        c->default_quota = (uint32_t)q;
        const cJSON *rules = cJSON_GetObjectItemCaseSensitive(fw, "rules");
        if (cJSON_IsArray(rules)) {
            int n = cJSON_GetArraySize(rules);
            if (n > MAX_FORWARD_RULES) {
                snprintf(err, errlen, "too many forwarding rules (max %d)", MAX_FORWARD_RULES);
                return false;
            }
            c->rule_count = 0;
            int idx = 0;
            const cJSON *ro;
            cJSON_ArrayForEach(ro, rules) {
                if (!config_rule_from_json(&c->rules[idx], ro, err, errlen)) {
                    return false;
                }
                idx++;
            }
            c->rule_count = idx;
        }
    }

    return true;
}
