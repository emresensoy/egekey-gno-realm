idf_component_register(SRCS "display.c"
                       INCLUDE_DIRS "include"
                       PRIV_INCLUDE_DIRS "."
                       REQUIRES esp_driver_spi esp_driver_gpio board)
