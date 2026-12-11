#pragma once

/*
 * Hardware-only configuration for the LilyGO T-ETH-Elite + T-ETH-Elite LTE
 * Shield (SIMCom A7670E).  Everything user-facing (network, WiFi, NTP, DNS,
 * SMSC, SMTP, forwarding, users, quotas, certificates) lives in NVS and
 * is configured through the web UI at runtime.
 */

#define FW_NAME       "tethelite-smsgateway"
#define FW_PRODUCT    "Tethelite SMS Gateway"
#define FW_VERSION    "1.1.0"

/* ----------------------------- W5500 Ethernet ---------------------------- */
/* T-ETH-Elite uses SPI3: SCLK 48, MISO 47, MOSI 21, CS 45, INT 14. */
#define ETH_SPI_HOST        SPI3_HOST
#define ETH_SPI_SCLK_GPIO   48
#define ETH_SPI_MISO_GPIO   47
#define ETH_SPI_MOSI_GPIO   21
#define ETH_SPI_CS_GPIO     45
#define ETH_INT_GPIO        14
#define ETH_RST_GPIO        (-1)
#define ETH_SPI_CLOCK_HZ    20000000

/* ----------------------------- A7670E modem ------------------------------ */
#define MODEM_UART_NUM      UART_NUM_1
#define MODEM_TX_GPIO       6
#define MODEM_RX_GPIO       4
#define MODEM_PWRKEY_GPIO   3
#define MODEM_DTR_GPIO      5
#define MODEM_RING_GPIO     1
#define MODEM_BAUD          115200
#define MODEM_UART_BUF_SIZE 4096

/* -------------------------------- Board ---------------------------------- */
#define STATUS_LED_GPIO     38

/* ------------------------------- Limits ---------------------------------- */
#define MAX_USERS           16
#define MAX_API_KEYS        32
#define MAX_FORWARD_RULES   16
#define MAX_SMS_STORE       100
#define MAX_JOBS            16
#define MAX_SESSIONS        8
#define MAX_LOG_LINES       128

#define SESSION_TTL_S       28800           /* 8 hours */
#define API_KEY_RATE_PER_MIN 20
#define FORWARD_MAX_PER_HOUR 20
#define FWD_RETRY_MAX_JOBS  32
#define FWD_INBOUND_QUEUE   8
#define FWD_MAIL_QUEUE_LEN  4

#define MAX_SMS_TEXT_LEN    4000
#define MAX_SMS_PARTS       8

/* Defaults used only to seed NVS on first boot. */
#define DEFAULT_HTTPS_ENABLED       true
#define DEFAULT_HTTPS_REDIRECT      false
#define DEFAULT_APIKEY_OVER_HTTP    false
#define DEFAULT_NTP_FALLBACK        "pool.ntp.org"
#define DEFAULT_SMTP_PORT           587
#define DEFAULT_COUNTRY             "01"

/* Forwarding retry defaults and bounds (seconds).  The window must always be
 * strictly greater than the interval. */
#define FWD_RETRY_DEFAULT_ENABLED       1
#define FWD_RETRY_DEFAULT_INTERVAL_S    300
#define FWD_RETRY_DEFAULT_WINDOW_S      3600
#define FWD_RETRY_INTERVAL_MIN_S        30
#define FWD_RETRY_INTERVAL_MAX_S        3600
#define FWD_RETRY_WINDOW_MAX_S          86400

/* AT+CNMP preferred-mode values used by the A76XX series. */
#define MODEM_NETMODE_AUTO          2
#define MODEM_NETMODE_GSM           13
#define MODEM_NETMODE_LTE           38
