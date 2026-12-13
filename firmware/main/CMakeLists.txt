idf_component_register(SRCS "main.c" "pin.c"
                       INCLUDE_DIRS "."
                       PRIV_REQUIRES aht20 board display egekey_se gno_crypto gno_hd gno_tx bootloader_support nvs_flash esp_driver_usb_serial_jtag esp_driver_uart
                                     esp_vfs_console esp_app_format spi_flash esp_psram esp_timer mbedtls)
