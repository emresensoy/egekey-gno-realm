#include "board.h"
#include "board_pins.h"

#include "driver/gpio.h"
#include "driver/i2c_master.h"
#include "esp_check.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#if CONFIG_EGEKEY_BOARD_ESER
#include "led_strip.h"
#endif

static const char *TAG = "board";
#if CONFIG_EGEKEY_BOARD_ESER
static led_strip_handle_t s_led;
#endif
static i2c_master_bus_handle_t s_i2c;

i2c_master_bus_handle_t board_i2c_bus(void)
{
    return s_i2c;
}

esp_err_t board_init(void)
{
    // SE I2C bus: SE050 (0x48) and optional sensors such as the AHT20 (0x38).
    // 4.7 k pull-ups on the board (on the SE side for the Waveshare prototype).
    i2c_master_bus_config_t bus = {
        .i2c_port = I2C_NUM_0,
        .sda_io_num = BOARD_SE_I2C_SDA,
        .scl_io_num = BOARD_SE_I2C_SCL,
        .clk_source = I2C_CLK_SRC_DEFAULT,
        .glitch_ignore_cnt = 7,
#ifdef BOARD_SE_I2C_INTERNAL_PULLUP
        .flags.enable_internal_pullup = true,
#else
        .flags.enable_internal_pullup = false,
#endif
    };
    ESP_RETURN_ON_ERROR(i2c_new_master_bus(&bus, &s_i2c), TAG, "I2C bus init failed");

#if CONFIG_EGEKEY_BOARD_ESER
    // LoRa NSS high: keeps the SX1262 off the shared SPI bus.
    gpio_config_t out = {
        .pin_bit_mask = 1ULL << BOARD_LORA_NSS,
        .mode = GPIO_MODE_OUTPUT,
    };
    ESP_ERROR_CHECK(gpio_set_level(BOARD_LORA_NSS, 1));
    ESP_ERROR_CHECK(gpio_config(&out));

    gpio_config_t in = {
        .pin_bit_mask = 1ULL << BOARD_BTN_USER,
        .mode = GPIO_MODE_INPUT,
        .pull_up_en = GPIO_PULLUP_DISABLE,   // external 10 k pull-up
    };
    ESP_ERROR_CHECK(gpio_config(&in));
    gpio_config_t boot = {
        .pin_bit_mask = 1ULL << BOARD_BTN_REJECT,
        .mode = GPIO_MODE_INPUT,
        .pull_up_en = GPIO_PULLUP_ENABLE,
    };
    ESP_ERROR_CHECK(gpio_config(&boot));

    led_strip_config_t strip = {
        .strip_gpio_num = BOARD_LED_WS2812,
        .max_leds = 1,
        .led_pixel_format = LED_PIXEL_FORMAT_GRB,
        .led_model = LED_MODEL_WS2812,
    };
    led_strip_rmt_config_t rmt = {
        .resolution_hz = 10 * 1000 * 1000,
    };
    esp_err_t err = led_strip_new_rmt_device(&strip, &rmt, &s_led);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "status LED init failed: %s", esp_err_to_name(err));
        s_led = NULL;
    }
#else
    gpio_config_t in = {
        .pin_bit_mask = (1ULL << BOARD_BTN_USER) | (1ULL << BOARD_BTN_REJECT),
        .mode = GPIO_MODE_INPUT,
        .pull_up_en = GPIO_PULLUP_ENABLE,
    };
    ESP_ERROR_CHECK(gpio_config(&in));
#ifdef BOARD_LED_GPIO
    gpio_config_t led = {
        .pin_bit_mask = 1ULL << BOARD_LED_GPIO,
        .mode = GPIO_MODE_OUTPUT,
    };
    ESP_ERROR_CHECK(gpio_set_level(BOARD_LED_GPIO, 0));
    ESP_ERROR_CHECK(gpio_config(&led));
#endif
#endif
    board_led(BOARD_LED_OFF);
    return ESP_OK;
}

void board_led(board_led_t state)
{
#if CONFIG_EGEKEY_BOARD_WS_TOUCH128
    (void)state;   // no status LED
#elif !CONFIG_EGEKEY_BOARD_ESER
    gpio_set_level(BOARD_LED_GPIO, state == BOARD_LED_BUSY || state == BOARD_LED_WAIT);
#else
    if (!s_led) {
        return;
    }
    // Low brightness: the LED sits next to the display.
    static const uint8_t rgb[][3] = {
        [BOARD_LED_OFF] = {0, 0, 0},
        [BOARD_LED_BUSY] = {0, 0, 24},
        [BOARD_LED_OK] = {0, 24, 0},
        [BOARD_LED_FAIL] = {32, 0, 0},
        [BOARD_LED_WAIT] = {24, 12, 0},
    };
    if (state == BOARD_LED_OFF) {
        led_strip_clear(s_led);
        return;
    }
    led_strip_set_pixel(s_led, 0, rgb[state][0], rgb[state][1], rgb[state][2]);
    led_strip_refresh(s_led);
#endif
}

bool board_button_down(void)
{
    return gpio_get_level(BOARD_BTN_USER) == 0;
}

bool board_reject_down(void)
{
    return gpio_get_level(BOARD_BTN_REJECT) == 0;
}

bool board_button_wait_press(uint32_t timeout_ms, uint32_t *held_ms)
{
    int64_t start = esp_timer_get_time();
    // Wait for any earlier press to be released first.
    while (board_button_down()) {
        vTaskDelay(pdMS_TO_TICKS(10));
    }
    while (!board_button_down()) {
        if (timeout_ms && (esp_timer_get_time() - start) / 1000 >= timeout_ms) {
            return false;
        }
        vTaskDelay(pdMS_TO_TICKS(10));
    }
    int64_t down = esp_timer_get_time();
    vTaskDelay(pdMS_TO_TICKS(30));
    while (board_button_down()) {
        vTaskDelay(pdMS_TO_TICKS(10));
    }
    if (held_ms) {
        *held_ms = (uint32_t)((esp_timer_get_time() - down) / 1000);
    }
    return true;
}
