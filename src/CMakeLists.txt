idf_component_register(
    SRCS
        "main.c"
        "util.c"
        "app_log.c"
        "config_model.c"
        "store.c"
        "auth.c"
        "billing.c"
        "pdu.c"
        "net.c"
        "time_sync.c"
        "certs.c"
        "modem.c"
        "sms.c"
        "forward.c"
        "mailer.c"
        "web.c"
        "webui_embed.c"
    INCLUDE_DIRS "." "../include"
    REQUIRES esp_eth esp_netif esp_wifi esp_event esp_driver_spi esp_driver_uart esp_driver_gpio
             esp_http_server esp_https_server mbedtls esp_timer
)
