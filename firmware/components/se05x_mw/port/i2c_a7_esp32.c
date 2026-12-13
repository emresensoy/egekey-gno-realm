// Plug & Trust T=1oI2C transport on the ESP-IDF I2C master driver.
#include "i2c_a7.h"

#include "board.h"
#include "board_pins.h"
#include "driver/i2c_master.h"
#include "esp_log.h"
#include "sdkconfig.h"

static const char *TAG = "se_i2c";
static i2c_master_dev_handle_t s_dev;

#define XFER_TIMEOUT_MS 100

i2c_error_t axI2CInit(void **conn_ctx, const char *pDevName)
{
    (void)pDevName;
    if (!s_dev) {
        i2c_master_bus_handle_t bus = board_i2c_bus(); // created by board_init()
        if (!bus) {
            ESP_LOGE(TAG, "I2C bus not initialized");
            return I2C_FAILED;
        }
        i2c_device_config_t dev = {
            .dev_addr_length = I2C_ADDR_BIT_LEN_7,
            .device_address = BOARD_SE_I2C_ADDR,
            .scl_speed_hz = CONFIG_EGEKEY_SE_I2C_HZ,
        };
        if (i2c_master_bus_add_device(bus, &dev, &s_dev) != ESP_OK) {
            ESP_LOGE(TAG, "I2C device add failed");
            return I2C_FAILED;
        }
        // The SE050 NACKs its address while it is busy; T=1oI2C polls through that.
        // Keep the driver from logging every expected NACK.
        esp_log_level_set("i2c.master", ESP_LOG_NONE);
    }
    *conn_ctx = s_dev;
    return I2C_OK;
}

void axI2CTerm(void *conn_ctx, int mode)
{
    // The bus stays up for the lifetime of the firmware; sessions can be reopened.
    (void)conn_ctx;
    (void)mode;
}

static i2c_error_t map_err(esp_err_t err)
{
    switch (err) {
    case ESP_OK:
        return I2C_OK;
    case ESP_ERR_TIMEOUT:
        return I2C_TIME_OUT;
    default:
        return I2C_NACK_ON_ADDRESS; // retryable for T=1oI2C
    }
}

i2c_error_t axI2CWrite(void *conn_ctx, unsigned char bus, unsigned char addr, unsigned char *pTx,
                       unsigned short txLen)
{
    (void)bus;
    (void)addr; // 8-bit address 0x90 from the PAL; the device handle already holds 0x48
    if (!conn_ctx || !pTx || txLen > MAX_DATA_LEN) {
        return I2C_FAILED;
    }
    return map_err(i2c_master_transmit((i2c_master_dev_handle_t)conn_ctx, pTx, txLen, XFER_TIMEOUT_MS));
}

i2c_error_t axI2CRead(void *conn_ctx, unsigned char bus, unsigned char addr, unsigned char *pRx,
                      unsigned short rxLen)
{
    (void)bus;
    (void)addr;
    if (!conn_ctx || !pRx || rxLen > MAX_DATA_LEN) {
        return I2C_FAILED;
    }
    return map_err(i2c_master_receive((i2c_master_dev_handle_t)conn_ctx, pRx, rxLen, XFER_TIMEOUT_MS));
}
