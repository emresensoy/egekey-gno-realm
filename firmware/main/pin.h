// Device PIN, checked on the ESP32 (owner decision 2026-12-13: ESP32 now, a PIN-bound SE
// authentication object with the SE's own retry counter on the SE050E2 product later).
//
// NVS namespace "egekey_pin": "rec" (16 random salt bytes followed by the 32-byte PBKDF2-HMAC-
// SHA256 of the PIN digits, PIN_KDF_ROUNDS rounds; one blob, so a power cut while a PIN is saved
// leaves either the old or the new PIN, never a mix; "salt" + "hash" from the first version are
// still read) and "fails" (consecutive wrong entries). The fail
// counter is raised and committed before a PIN is compared, so cutting power during a check
// cannot give a free try. The PIN itself is never stored, printed or logged.
// "blocked" (u8) is set when the PIN limit is reached (owner, 2026-12-13: blocked after ten wrong
// PINs, no on-device recovery and no showing of the words); it is never cleared by the firmware.
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"

#define PIN_LEN 6
#define PIN_MAX_FAILS 10
#define PIN_KDF_ROUNDS 20000

typedef enum {
    PIN_OK,      // right PIN; fail counter back to 0
    PIN_WRONG,   // wrong PIN; *fails holds the new count
    PIN_ERROR,   // NVS or KDF error: treated as not unlocked
} pin_result_t;

bool pin_is_set(void);
uint32_t pin_fails(void);

// Stores a new PIN record (new salt) and resets the fail counter.
esp_err_t pin_store(const uint8_t digits[PIN_LEN]);

pin_result_t pin_check(const uint8_t digits[PIN_LEN], uint32_t *fails);

bool pin_is_blocked(void);
esp_err_t pin_set_blocked(void);
