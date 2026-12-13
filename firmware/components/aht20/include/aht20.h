#pragma once
// ASAIR AHT20 temperature / humidity sensor on an ESP-IDF I2C master bus (address 0x38).
#include <stdbool.h>
#include <stdint.h>

#include "driver/i2c_types.h"
#include "esp_err.h"

#define AHT20_I2C_ADDR 0x38

// Probes the sensor and calibrates it if needed. ESP_ERR_NOT_FOUND when nothing answers at 0x38.
esp_err_t aht20_init(i2c_master_bus_handle_t bus);

// True after a successful aht20_init().
bool aht20_present(void);

// One measurement (blocks about 80 ms). Temperature in 0.01 degC, relative humidity in 0.01 %.
// ESP_ERR_INVALID_CRC on a bad checksum, ESP_ERR_TIMEOUT if the sensor stays busy.
esp_err_t aht20_read(int32_t *temp_centi_c, int32_t *rh_centi_pct);
