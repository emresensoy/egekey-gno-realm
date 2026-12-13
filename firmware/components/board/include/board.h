#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "driver/i2c_types.h"
#include "esp_err.h"

// Puts the board into a safe idle state (ESER: LoRa deselected, relays left on their
// pull-downs), configures both buttons and switches the status LED off.
esp_err_t board_init(void);

// The shared I2C master bus (SE050 at 0x48, optional AHT20 at 0x38), created by board_init().
// NULL before board_init(). Every user of the bus must run on the main task: the SE050 T=1
// exchange spans several I2C transfers, so other devices are not accessed concurrently.
i2c_master_bus_handle_t board_i2c_bus(void);

// Status LED states. ESER shows them as WS2812B colours. EgeKey BT has one plain LED: on for
// BUSY and WAIT, off otherwise (results are on the display). The Waveshare prototype has none.
typedef enum {
    BOARD_LED_OFF,
    BOARD_LED_BUSY,   // blue
    BOARD_LED_OK,     // green
    BOARD_LED_FAIL,   // red
    BOARD_LED_WAIT,   // amber: waiting for the user
} board_led_t;

void board_led(board_led_t state);

// True while the user button (BOARD_BTN_USER_NAME: next page, hold to approve) is held down.
bool board_button_down(void);

// True while the reject button (BOARD_BTN_REJECT_NAME) is held down. On ESER this is BOOT:
// GPIO0 is a strapping pin only at reset; at run time EgeKey reads it as "reject".
bool board_reject_down(void);

// Blocks until the user button is pressed and released. Returns false on timeout
// (timeout_ms == 0 waits forever). Press duration in ms is written to *held_ms if not NULL.
bool board_button_wait_press(uint32_t timeout_ms, uint32_t *held_ms);
