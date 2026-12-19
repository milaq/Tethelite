#include <stdio.h>

#include "esp_heap_caps.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "driver/gpio.h"

#include "app_log.h"
#include "auth.h"
#include "billing.h"
#include "certs.h"
#include "config.h"
#include "forward.h"
#include "modem.h"
#include "net.h"
#include "sms.h"
#include "store.h"
#include "time_sync.h"
#include "util.h"
#include "web.h"

static const char *TAG = "main";

static void heap_alloc_failed_cb(size_t size, uint32_t caps, const char *function_name)
{
    if (xPortInIsrContext()) {
        ESP_EARLY_LOGE(TAG, "heap alloc failed in ISR: size=%u caps=0x%08x fn=%s",
                       (unsigned)size, (unsigned)caps, function_name ? function_name : "?");
        return;
    }
    ESP_EARLY_LOGE(TAG,
                   "heap alloc failed: size=%u caps=0x%08x fn=%s int_free=%u int_largest=%u dma_largest=%u psram_free=%u",
                   (unsigned)size, (unsigned)caps, function_name ? function_name : "?",
                   (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL),
                   (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL),
                   (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_DMA | MALLOC_CAP_INTERNAL),
                   (unsigned)heap_caps_get_free_size(MALLOC_CAP_SPIRAM));
}

static void status_led_task(void *arg)
{
    (void)arg;
    gpio_config_t io = {
        .pin_bit_mask = 1ULL << STATUS_LED_GPIO,
        .mode = GPIO_MODE_OUTPUT,
        .pull_up_en = GPIO_PULLUP_DISABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type = GPIO_INTR_DISABLE,
    };
    gpio_config(&io);
    gpio_set_level(STATUS_LED_GPIO, 0);

    for (;;) {
        bool net = net_active_path() != NET_PATH_NONE;
        bool healthy = net &&
                       modem_state() == MODEM_READY &&
                       modem_sim_ready() &&
                       modem_registered();
        if (healthy) {
            /* All good: steady on with a short heartbeat blink. */
            gpio_set_level(STATUS_LED_GPIO, 1);
            vTaskDelay(pdMS_TO_TICKS(3900));
            gpio_set_level(STATUS_LED_GPIO, 0);
            vTaskDelay(pdMS_TO_TICKS(100));
        } else if (net) {
            /* Network up but modem, SIM or registration not ready: 1 Hz
             * error blink. */
            gpio_set_level(STATUS_LED_GPIO, 1);
            vTaskDelay(pdMS_TO_TICKS(500));
            gpio_set_level(STATUS_LED_GPIO, 0);
            vTaskDelay(pdMS_TO_TICKS(500));
        } else {
            /* No network: fast blink. */
            gpio_set_level(STATUS_LED_GPIO, 1);
            vTaskDelay(pdMS_TO_TICKS(100));
            gpio_set_level(STATUS_LED_GPIO, 0);
            vTaskDelay(pdMS_TO_TICKS(100));
        }
    }
}

static void periodic_task(void *arg)
{
    (void)arg;
    for (;;) {
        /* Short tick so deferred SMS quota writes land quickly; the work is a
         * couple of flag checks per iteration. */
        vTaskDelay(pdMS_TO_TICKS(5000));
        auth_periodic();
        sms_inbox_periodic();
    }
}

void app_main(void)
{
    app_log_init();
    (void)heap_caps_register_failed_alloc_callback(heap_alloc_failed_cb);
    ALOGI(TAG, "%s (%s) %s starting", FW_PRODUCT, FW_NAME, FW_VERSION);

    esp_err_t err = store_init();
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "store init failed: %s", esp_err_to_name(err));
        return;
    }

    app_config_t *cfg = store_config();
    ALOGI(TAG, "hostname=%s", cfg->hostname);

    err = billing_init();
    if (err != ESP_OK) {
        ALOGE(TAG, "billing tracker init failed: %s", esp_err_to_name(err));
    }

    err = auth_init();
    if (err != ESP_OK) {
        ALOGE(TAG, "auth init failed: %s", esp_err_to_name(err));
    }

    err = net_init();
    if (err != ESP_OK) {
        ALOGE(TAG, "network init failed: %s", esp_err_to_name(err));
    }

    err = certs_init();
    if (err != ESP_OK) {
        ALOGE(TAG, "certificate init failed: %s", esp_err_to_name(err));
    }

    err = time_sync_init();
    if (err != ESP_OK) {
        ALOGE(TAG, "time sync init failed: %s", esp_err_to_name(err));
    }

    err = modem_init();
    if (err != ESP_OK) {
        ALOGE(TAG, "modem init failed: %s", esp_err_to_name(err));
    }

    err = sms_init();
    if (err != ESP_OK) {
        ALOGE(TAG, "SMS service init failed: %s", esp_err_to_name(err));
    }

    err = forward_init();
    if (err != ESP_OK) {
        ALOGE(TAG, "forwarding init failed: %s", esp_err_to_name(err));
    }

    err = web_init();
    if (err != ESP_OK) {
        ALOGE(TAG, "web server init failed: %s", esp_err_to_name(err));
    }

    if (xTaskCreate(status_led_task, "led", 2560, NULL, 2, NULL) != pdPASS) {
        ALOGW(TAG, "could not start status LED task");
    }
    if (xTaskCreate(periodic_task, "periodic", 4096, NULL, 2, NULL) != pdPASS) {
        ALOGW(TAG, "could not start periodic task");
    }

    ALOGI(TAG, "boot complete");
}
