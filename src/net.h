#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "cJSON.h"
#include "esp_err.h"

typedef void (*net_ip_cb_t)(const char *ifname, const char *ip);

typedef enum {
    NET_PATH_NONE = 0,
    NET_PATH_ETH,
    NET_PATH_WIFI,
} net_path_t;

esp_err_t net_init(void);
void net_set_ip_cb(net_ip_cb_t cb);
esp_err_t net_set_hostname(const char *hostname);
esp_err_t net_apply_config(void);
esp_err_t net_apply_dns(void);
esp_err_t net_dhcp_renew(void);

net_path_t net_active_path(void);
const char *net_active_ifname(void);
const char *net_active_ip(void);
bool net_eth_has_ip(void);
bool net_wifi_has_ip(void);

void net_status_json(cJSON *out, bool admin);

void net_wifi_test_start(const char *ssid, const char *password, const char *country);
void net_wifi_test_status_json(cJSON *out);

const char *net_hostname(void);
