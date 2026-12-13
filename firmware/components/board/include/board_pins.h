// Pin maps, selected by CONFIG_EGEKEY_BOARD_* (menu "EgeKey board").
// See docs/GNO_INTEGRATION_PLAN.md, section "Hardware".
#pragma once
#include "sdkconfig.h"

#if CONFIG_EGEKEY_BOARD_ESER
// EserLink Core Board v1.0 (ESER PCB).
// Source: KiCad netlist of ESER_PCB.kicad_sch, checked on two assembled boards (2026-12-11).
#define BOARD_NAME            "ESER v1.0"
#define BOARD_CONSOLE_NAME    "Serial/JTAG"

// SE050C1 secure element, I2C address 0x48. ENA and RST_N are tied to 3V3 (no MCU control).
#define BOARD_SE_I2C_SDA      8
#define BOARD_SE_I2C_SCL      9
#define BOARD_SE_I2C_ADDR     0x48

// Shared SPI bus: ST7735 TFT header and Ra-01SH (SX1262) LoRa module.
#define BOARD_SPI_SCLK        12
#define BOARD_SPI_MOSI        11
#define BOARD_SPI_MISO        13   // LoRa only; the TFT header has no MISO

// ST7735 1.8" 128x160 TFT (write-only).
#define BOARD_TFT_CS          39   // active-low, 10 k pull-up
#define BOARD_TFT_DC          38
#define BOARD_TFT_RST         41   // active-low
#define BOARD_TFT_BL          40   // active-high, 10 k pull-down

// LoRa chip select. EgeKey does not use LoRa, but NSS is driven high so the SX1262
// never answers on the shared bus.
#define BOARD_LORA_NSS        10

// Inputs and indicators.
#define BOARD_BTN_USER        6    // active-low, external 10 k pull-up + 100 nF
#define BOARD_BTN_REJECT      0    // BOOT: active-low, strapping pin; "reject" button at run time
#define BOARD_BTN_USER_NAME   "USER"
#define BOARD_BTN_REJECT_NAME "BOOT"
#define BOARD_LED_WS2812      7    // one WS2812B, DOUT not connected

// Relays (GPIO4, GPIO5, active-high with pull-downs) are never driven by EgeKey.

#elif CONFIG_EGEKEY_BOARD_EGEKEY_BT
// EgeKey BT rev 0.1 production board (EGEKEY_BT.kicad_sch, Ege Robotics).
// SE, button SW1 and LED from the schematic of 2026-11-17. The display and the second button
// are not in that schematic yet: their pins are the ones proposed to the owner on 2026-12-13.
#define BOARD_NAME            "EgeKey BT r0.1"
#define BOARD_CONSOLE_NAME    "Serial/JTAG"

// SE050E2 secure element, I2C address 0x48, 4.7 k pull-ups. ENA and RST_N tied to 3V3.
#define BOARD_SE_I2C_SDA      8
#define BOARD_SE_I2C_SCL      9
#define BOARD_SE_I2C_ADDR     0x48

// SPI bus: ST7735S 0.96" 160x80 TFT only (write-only, no MISO).
#define BOARD_SPI_SCLK        12
#define BOARD_SPI_MOSI        11
#define BOARD_SPI_MISO        -1
#define BOARD_TFT_CS          10   // active-low, 10 k pull-up
#define BOARD_TFT_DC          13
#define BOARD_TFT_RST         14   // active-low
#define BOARD_TFT_BL          21   // active-high, drives an N-MOSFET with a gate pull-down

// Buttons: both active-low to GND. The internal pull-up is also enabled.
#define BOARD_BTN_USER        1    // SW1: next page / hold to approve
#define BOARD_BTN_REJECT      4    // SW2: reject
#define BOARD_BTN_USER_NAME   "OK"
#define BOARD_BTN_REJECT_NAME "NO"

// One LED, active-high through 1 k.
#define BOARD_LED_GPIO        2

#elif CONFIG_EGEKEY_BOARD_WS_TOUCH128
// Waveshare ESP32-S3-Touch-LCD-1.28 (Rev3) as the wristwatch prototype.
// On-board pins from the Waveshare schematic (docs/hw/ESP32-S3-Touch-LCD-1.28-Sch.pdf). The SE050E2
// and the two buttons are wired by the owner to the 12-pin SH1.0 connector P2 (pins 7-10).
#define BOARD_NAME            "WS Touch 1.28"
#define BOARD_CONSOLE_NAME    "CH343 UART0"

// SE050E2 on its own I2C bus (P2 pin 7 = GPIO15, pin 8 = GPIO16, pin 6 = 3V3, pin 5 = GND).
// 4.7 k pull-ups to 3V3 belong on the SE side; the internal pull-ups are enabled as well.
// ENA and RST_N tied to 3V3.
#define BOARD_SE_I2C_SDA      15
#define BOARD_SE_I2C_SCL      16
#define BOARD_SE_I2C_ADDR     0x48
#define BOARD_SE_I2C_INTERNAL_PULLUP 1

// GC9A01A 240x240 round LCD (write-only use; LCD_MISO GPIO12 is not needed).
#define BOARD_SPI_SCLK        10
#define BOARD_SPI_MOSI        11
#define BOARD_SPI_MISO        -1
#define BOARD_TFT_CS          9
#define BOARD_TFT_DC          8
#define BOARD_TFT_RST         14   // active-low
#define BOARD_TFT_BL          2    // active-high, drives the backlight MOSFET

// Buttons on P2 (pin 9 = GPIO17, pin 10 = GPIO18), each to GND, internal pull-ups.
#define BOARD_BTN_USER        17
#define BOARD_BTN_REJECT      18
#define BOARD_BTN_USER_NAME   "OK"
#define BOARD_BTN_REJECT_NAME "NO"

// No status LED. Not used yet: CST816S touch and QMI8658A IMU on I2C GPIO6/7 (touch INT 5,
// RST 13; IMU INT1 4, INT2 3), battery ADC GPIO1 (200 k / 100 k divider).

#else
#error "No EgeKey board selected (menu \"EgeKey board\")"
#endif
