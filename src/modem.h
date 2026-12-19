#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "cJSON.h"
#include "esp_err.h"

typedef enum {
    MODEM_OFF = 0,
    MODEM_BOOTING,
    MODEM_READY,
    MODEM_NO_SMS,
    MODEM_ERROR,
} modem_state_t;

typedef void (*modem_sms_cb_t)(const char *pdu_hex, int index);

esp_err_t modem_init(void);
void modem_set_sms_cb(modem_sms_cb_t cb);

bool modem_ready(void);
bool modem_sim_ready(void);
bool modem_registered(void);
modem_state_t modem_state(void);
const char *modem_state_str(void);

esp_err_t modem_command(const char *cmd, char *resp, size_t resp_len, uint32_t timeout_ms);
esp_err_t modem_send_pdu(const char *pdu_hex, char *resp, size_t resp_len);
esp_err_t modem_apply_config(void);
esp_err_t modem_set_pin(const char *pin, bool remember);
esp_err_t modem_reinit(void);
bool modem_network_mode_supported(int mode);

void modem_status_json(cJSON *out);
const char *modem_smsc(void);
void modem_smsc_effective(char *out, size_t out_len);
void modem_own_number_copy(char *out, size_t out_len);
