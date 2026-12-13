// AHT20 driver, after the ASAIR AHT20 datasheet (v1.1):
//   status 0x71, calibration enable bit 3; init 0xBE 0x08 0x00; trigger 0xAC 0x33 0x00,
//   wait >= 80 ms, read 7 bytes: status, 20-bit humidity, 20-bit temperature, CRC-8
//   (polynomial 0x31, initial value 0xFF).
//   RH = raw / 2^20 * 100 %, T = raw / 2^20 * 200 - 50 degC.
#include "aht20.h"

#include "driver/i2c_master.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#define AHT20_SCL_HZ      100000
#define AHT20_TIMEOUT_MS  50
#define AHT20_BUSY        0x80
#define AHT20_CALIBRATED  0x08

static i2c_master_dev_handle_t s_dev;

static uint8_t crc8(const uint8_t *p, size_t n)
{
    uint8_t crc = 0xFF;
    while (n--) {
        crc ^= *p++;
        for (int i = 0; i < 8; i++) {
            crc = (crc & 0x80) ? (uint8_t)((crc << 1) ^ 0x31) : (uint8_t)(crc << 1);
        }
    }
    return crc;
}

static esp_err_t status(uint8_t *st)
{
    const uint8_t cmd = 0x71;
    return i2c_master_transmit_receive(s_dev, &cmd, 1, st, 1, AHT20_TIMEOUT_MS);
}

esp_err_t aht20_init(i2c_master_bus_handle_t bus)
{
    if (!bus) {
        return ESP_ERR_INVALID_ARG;
    }
    if (s_dev) {
        return ESP_OK;
    }
    if (i2c_master_probe(bus, AHT20_I2C_ADDR, AHT20_TIMEOUT_MS) != ESP_OK) {
        return ESP_ERR_NOT_FOUND;
    }
    i2c_device_config_t cfg = {
        .dev_addr_length = I2C_ADDR_BIT_LEN_7,
        .device_address = AHT20_I2C_ADDR,
        .scl_speed_hz = AHT20_SCL_HZ,
    };
    i2c_master_dev_handle_t dev;
    esp_err_t err = i2c_master_bus_add_device(bus, &cfg, &dev);
    if (err != ESP_OK) {
        return err;
    }
    s_dev = dev;
    vTaskDelay(pdMS_TO_TICKS(40)); // power-on time
    uint8_t st = 0;
    err = status(&st);
    if (err == ESP_OK && !(st & AHT20_CALIBRATED)) {
        const uint8_t init[3] = {0xBE, 0x08, 0x00};
        err = i2c_master_transmit(s_dev, init, sizeof(init), AHT20_TIMEOUT_MS);
        vTaskDelay(pdMS_TO_TICKS(10));
        if (err == ESP_OK) {
            err = status(&st);
        }
        if (err == ESP_OK && !(st & AHT20_CALIBRATED)) {
            err = ESP_ERR_INVALID_STATE;
        }
    }
    if (err != ESP_OK) {
        i2c_master_bus_rm_device(s_dev);
        s_dev = NULL;
    }
    return err;
}

bool aht20_present(void)
{
    return s_dev != NULL;
}

esp_err_t aht20_read(int32_t *temp_centi_c, int32_t *rh_centi_pct)
{
    if (!s_dev) {
        return ESP_ERR_INVALID_STATE;
    }
    const uint8_t trig[3] = {0xAC, 0x33, 0x00};
    esp_err_t err = i2c_master_transmit(s_dev, trig, sizeof(trig), AHT20_TIMEOUT_MS);
    if (err != ESP_OK) {
        return err;
    }
    uint8_t d[7];
    vTaskDelay(pdMS_TO_TICKS(80));
    for (int tries = 0;; tries++) {
        err = i2c_master_receive(s_dev, d, sizeof(d), AHT20_TIMEOUT_MS);
        if (err != ESP_OK) {
            return err;
        }
        if (!(d[0] & AHT20_BUSY)) {
            break;
        }
        if (tries >= 5) {
            return ESP_ERR_TIMEOUT;
        }
        vTaskDelay(pdMS_TO_TICKS(10));
    }
    if (crc8(d, 6) != d[6]) {
        return ESP_ERR_INVALID_CRC;
    }
    uint32_t rh = ((uint32_t)d[1] << 12) | ((uint32_t)d[2] << 4) | (d[3] >> 4);
    uint32_t t = ((uint32_t)(d[3] & 0x0F) << 16) | ((uint32_t)d[4] << 8) | d[5];
    if (rh_centi_pct) {
        *rh_centi_pct = (int32_t)(((uint64_t)rh * 10000 + (1u << 19)) >> 20);
    }
    if (temp_centi_c) {
        *temp_centi_c = (int32_t)(((uint64_t)t * 20000 + (1u << 19)) >> 20) - 5000;
    }
    return ESP_OK;
}
