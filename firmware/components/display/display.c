// ST7735 / ST7735S driver for the ESER 1.8" 128x160 and EgeKey BT 0.96" 160x80 panels, and
// GC9A01A driver for the Waveshare 1.28" 240x240 round panel (init sequence: the panel vendor's
// usual one, as in Waveshare's LCD_1in28 example; not yet checked on the board).
// Verified panel settings (ESER board, 2026-12-11): SPI mode 0, 16 MHz, COLMOD 0x05 (16-bit),
// MADCTL 0x00 (portrait, RGB order). The visible 128x160 area starts at controller column 2,
// row 1 (checked on the panel 2026-12-12; offset 0/0 left a noise column and row).
// EgeKey BT defaults (landscape, BGR, inverted, offset 1/26) are the usual values for 0.96"
// panels, not yet checked on the board. All from menuconfig.
#include "display.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "board_pins.h"
#include "driver/gpio.h"
#include "driver/spi_master.h"
#include "esp_check.h"
#include "esp_log.h"
#include "font6x10.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "sdkconfig.h"

static const char *TAG = "display";
static spi_device_handle_t s_dev;

#define DELAY_FLAG 0x80

// Command, argument count (| DELAY_FLAG to add a delay byte after the arguments), arguments.
#if CONFIG_EGEKEY_TFT_GC9A01
#define CTRL_NAME "GC9A01A"
#define CTRL_COLS 240   // controller memory
#define CTRL_ROWS 240
static const uint8_t s_init_cmds[] = {
    0xEF, 0, 0xEB, 1, 0x14,                      // inter-register enable
    0xFE, 0, 0xEF, 0, 0xEB, 1, 0x14,
    0x84, 1, 0x40, 0x85, 1, 0xFF, 0x86, 1, 0xFF, 0x87, 1, 0xFF,
    0x88, 1, 0x0A, 0x89, 1, 0x21, 0x8A, 1, 0x00, 0x8B, 1, 0x80,
    0x8C, 1, 0x01, 0x8D, 1, 0x01, 0x8E, 1, 0xFF, 0x8F, 1, 0xFF,
    0xB6, 2, 0x00, 0x20,                         // display function control
    0x36, 1, CONFIG_EGEKEY_TFT_MADCTL,           // MADCTL
    0x3A, 1, 0x05,                               // COLMOD: 16-bit
    0x90, 4, 0x08, 0x08, 0x08, 0x08,
    0xBD, 1, 0x06, 0xBC, 1, 0x00,
    0xFF, 3, 0x60, 0x01, 0x04,
    0xC3, 1, 0x13, 0xC4, 1, 0x13,                // power control 2 / 3
    0xC9, 1, 0x22,                               // power control 4
    0xBE, 1, 0x11,
    0xE1, 2, 0x10, 0x0E,
    0xDF, 3, 0x21, 0x0C, 0x02,
    0xF0, 6, 0x45, 0x09, 0x08, 0x08, 0x26, 0x2A, // gamma
    0xF1, 6, 0x43, 0x70, 0x72, 0x36, 0x37, 0x6F,
    0xF2, 6, 0x45, 0x09, 0x08, 0x08, 0x26, 0x2A,
    0xF3, 6, 0x43, 0x70, 0x72, 0x36, 0x37, 0x6F,
    0xED, 2, 0x1B, 0x0B,
    0xAE, 1, 0x77,
    0xCD, 1, 0x63,
    0x70, 9, 0x07, 0x07, 0x04, 0x0E, 0x0F, 0x09, 0x07, 0x08, 0x03,
    0xE8, 1, 0x34,                               // frame rate
    0x62, 12, 0x18, 0x0D, 0x71, 0xED, 0x70, 0x70, 0x18, 0x0F, 0x71, 0xEF, 0x70, 0x70,
    0x63, 12, 0x18, 0x11, 0x71, 0xF1, 0x70, 0x70, 0x18, 0x13, 0x71, 0xF3, 0x70, 0x70,
    0x64, 7, 0x28, 0x29, 0xF1, 0x01, 0xF1, 0x00, 0x07,
    0x66, 10, 0x3C, 0x00, 0xCD, 0x67, 0x45, 0x45, 0x10, 0x00, 0x00, 0x00,
    0x67, 10, 0x00, 0x3C, 0x00, 0x00, 0x00, 0x01, 0x54, 0x10, 0x32, 0x98,
    0x74, 7, 0x10, 0x85, 0x80, 0x00, 0x00, 0x4E, 0x00,
    0x98, 2, 0x3E, 0x07,
    0x35, 0,                                     // TEON
#if CONFIG_EGEKEY_TFT_INVERT
    0x21, 0,                                     // INVON (IPS panel)
#else
    0x20, 0,                                     // INVOFF
#endif
    0x11, DELAY_FLAG, 120,                       // SLPOUT
    0x29, DELAY_FLAG, 20,                        // DISPON
};
#else
#define CTRL_NAME "ST7735"
#define CTRL_COLS 132   // controller memory, portrait
#define CTRL_ROWS 162
static const uint8_t s_init_cmds[] = {
    0x01, DELAY_FLAG, 150,                       // SWRESET
    0x11, DELAY_FLAG, 255,                       // SLPOUT
    0xB1, 3, 0x01, 0x2C, 0x2D,                   // FRMCTR1
    0xB2, 3, 0x01, 0x2C, 0x2D,                   // FRMCTR2
    0xB3, 6, 0x01, 0x2C, 0x2D, 0x01, 0x2C, 0x2D, // FRMCTR3
    0xB4, 1, 0x07,                               // INVCTR
    0xC0, 3, 0xA2, 0x02, 0x84,                   // PWCTR1
    0xC1, 1, 0xC5,                               // PWCTR2
    0xC2, 2, 0x0A, 0x00,                         // PWCTR3
    0xC3, 2, 0x8A, 0x2A,                         // PWCTR4
    0xC4, 2, 0x8A, 0xEE,                         // PWCTR5
    0xC5, 1, 0x0E,                               // VMCTR1
#if CONFIG_EGEKEY_TFT_INVERT
    0x21, 0,                                     // INVON (IPS panels)
#else
    0x20, 0,                                     // INVOFF
#endif
    0x36, 1, CONFIG_EGEKEY_TFT_MADCTL,           // MADCTL
    0x3A, 1, 0x05,                               // COLMOD: 16-bit
    0xE0, 16, 0x02, 0x1C, 0x07, 0x12, 0x37, 0x32, 0x29, 0x2D,
              0x29, 0x25, 0x2B, 0x39, 0x00, 0x01, 0x03, 0x10, // GMCTRP1
    0xE1, 16, 0x03, 0x1D, 0x07, 0x06, 0x2E, 0x2C, 0x29, 0x2D,
              0x2E, 0x2E, 0x37, 0x3F, 0x00, 0x00, 0x02, 0x10, // GMCTRN1
    0x13, DELAY_FLAG, 10,                        // NORON
    0x29, DELAY_FLAG, 100,                       // DISPON
};
#endif

static void send(bool data, const void *buf, size_t len)
{
    if (len == 0) {
        return;
    }
    gpio_set_level(BOARD_TFT_DC, data);
    spi_transaction_t t = {
        .length = len * 8,
        .tx_buffer = buf,
    };
    ESP_ERROR_CHECK(spi_device_polling_transmit(s_dev, &t));
}

static void cmd(uint8_t c, const uint8_t *args, size_t n)
{
    send(false, &c, 1);
    send(true, args, n);
}

static void set_window(int x0, int y0, int x1, int y1)
{
    x0 += CONFIG_EGEKEY_TFT_COL_OFFSET;
    x1 += CONFIG_EGEKEY_TFT_COL_OFFSET;
    y0 += CONFIG_EGEKEY_TFT_ROW_OFFSET;
    y1 += CONFIG_EGEKEY_TFT_ROW_OFFSET;
    uint8_t ca[4] = {x0 >> 8, x0 & 0xFF, x1 >> 8, x1 & 0xFF};
    uint8_t ra[4] = {y0 >> 8, y0 & 0xFF, y1 >> 8, y1 & 0xFF};
    cmd(0x2A, ca, 4); // CASET
    cmd(0x2B, ra, 4); // RASET
    cmd(0x2C, NULL, 0); // RAMWR
}

esp_err_t display_init(void)
{
    spi_bus_config_t bus = {
        .mosi_io_num = BOARD_SPI_MOSI,
        .miso_io_num = BOARD_SPI_MISO,
        .sclk_io_num = BOARD_SPI_SCLK,
        .quadwp_io_num = -1,
        .quadhd_io_num = -1,
        .max_transfer_sz = sizeof(uint16_t) * DISPLAY_WIDTH * FONT6X10_H * DISPLAY_SCALE,
    };
    esp_err_t err = spi_bus_initialize(SPI2_HOST, &bus, SPI_DMA_CH_AUTO);
    if (err != ESP_OK && err != ESP_ERR_INVALID_STATE) { // INVALID_STATE: bus already up
        return err;
    }
    spi_device_interface_config_t dev = {
        .clock_speed_hz = CONFIG_EGEKEY_TFT_SPI_HZ,
        .mode = 0,
        .spics_io_num = BOARD_TFT_CS,
        .queue_size = 1,
    };
    ESP_RETURN_ON_ERROR(spi_bus_add_device(SPI2_HOST, &dev, &s_dev), TAG, "add device");

    gpio_config_t out = {
        .pin_bit_mask = (1ULL << BOARD_TFT_DC) | (1ULL << BOARD_TFT_RST) | (1ULL << BOARD_TFT_BL),
        .mode = GPIO_MODE_OUTPUT,
    };
    ESP_RETURN_ON_ERROR(gpio_config(&out), TAG, "gpio");
    gpio_set_level(BOARD_TFT_BL, 0);

    // Hardware reset.
    gpio_set_level(BOARD_TFT_RST, 1);
    vTaskDelay(pdMS_TO_TICKS(5));
    gpio_set_level(BOARD_TFT_RST, 0);
    vTaskDelay(pdMS_TO_TICKS(20));
    gpio_set_level(BOARD_TFT_RST, 1);
    vTaskDelay(pdMS_TO_TICKS(150));

    for (size_t i = 0; i < sizeof(s_init_cmds);) {
        uint8_t c = s_init_cmds[i++];
        uint8_t n = s_init_cmds[i++];
        bool delay = n & DELAY_FLAG;
        n &= ~DELAY_FLAG;
        cmd(c, &s_init_cmds[i], n);
        i += n;
        if (delay) {
            vTaskDelay(pdMS_TO_TICKS(s_init_cmds[i++]));
        }
    }
    // Clear the whole controller memory (no offset), so pixels outside the configured window
    // never show power-up noise, then clear the visible area. MADCTL bit MV (0x20) swaps
    // columns and rows.
    {
        static const uint16_t black[CTRL_COLS > CTRL_ROWS ? CTRL_COLS : CTRL_ROWS] = {0};
        const bool mv = CONFIG_EGEKEY_TFT_MADCTL & 0x20;
        const int cols = mv ? CTRL_ROWS : CTRL_COLS, rows = mv ? CTRL_COLS : CTRL_ROWS;
        uint8_t ca[4] = {0, 0, (cols - 1) >> 8, (cols - 1) & 0xFF}, ra[4] = {0, 0, (rows - 1) >> 8, (rows - 1) & 0xFF};
        cmd(0x2A, ca, 4);
        cmd(0x2B, ra, 4);
        cmd(0x2C, NULL, 0);
        for (int y = 0; y < rows; y++) {
            send(true, black, cols * sizeof(black[0]));
        }
    }
    display_clear(DISPLAY_BLACK);
    gpio_set_level(BOARD_TFT_BL, 1);
    ESP_LOGI(TAG, "%s %dx%d x%d ready (MADCTL 0x%02X, offset %d/%d, %d Hz)", CTRL_NAME, DISPLAY_WIDTH, DISPLAY_HEIGHT,
             DISPLAY_SCALE, CONFIG_EGEKEY_TFT_MADCTL, CONFIG_EGEKEY_TFT_COL_OFFSET, CONFIG_EGEKEY_TFT_ROW_OFFSET,
             CONFIG_EGEKEY_TFT_SPI_HZ);
    return ESP_OK;
}

// One text row of pixels, big-endian RGB565 as the panel expects.
#define ROW_H (FONT6X10_H * DISPLAY_SCALE)
#define CELL_W (FONT6X10_W * DISPLAY_SCALE)
static uint16_t s_rowbuf[DISPLAY_WIDTH * ROW_H];

static inline uint16_t be16(uint16_t c)
{
    return (uint16_t)((c << 8) | (c >> 8));
}

void display_clear(uint16_t bg)
{
    for (size_t i = 0; i < DISPLAY_WIDTH * ROW_H; i++) {
        s_rowbuf[i] = be16(bg);
    }
    for (int y = 0; y < DISPLAY_HEIGHT; y += ROW_H) {
        int h = DISPLAY_HEIGHT - y < ROW_H ? DISPLAY_HEIGHT - y : ROW_H;
        set_window(0, y, DISPLAY_WIDTH - 1, y + h - 1);
        send(true, s_rowbuf, sizeof(uint16_t) * DISPLAY_WIDTH * h);
    }
}

void display_line(int row, const char *text, uint16_t fg, uint16_t bg)
{
    if (row < 0 || row >= DISPLAY_ROWS) {
        return;
    }
    uint16_t f = be16(fg), b = be16(bg);
    size_t len = text ? strnlen(text, DISPLAY_COLS) : 0;
    for (int col = 0; col < DISPLAY_COLS; col++) {
        unsigned char ch = col < (int)len ? (unsigned char)text[col] : ' ';
        if (ch < FONT6X10_FIRST || ch > FONT6X10_LAST) {
            ch = '?';
        }
        const uint8_t *g = font6x10[ch - FONT6X10_FIRST];
        for (int y = 0; y < ROW_H; y++) {
            uint16_t *p = &s_rowbuf[y * DISPLAY_WIDTH + col * CELL_W];
            uint8_t bits = g[y / DISPLAY_SCALE];
            for (int x = 0; x < CELL_W; x++) {
                p[x] = (bits & (1 << (FONT6X10_W - 1 - x / DISPLAY_SCALE))) ? f : b;
            }
        }
    }
    // DISPLAY_COLS cells may be narrower than the text area: fill the rest with the background.
    for (int y = 0; y < ROW_H; y++) {
        for (int x = DISPLAY_COLS * CELL_W; x < DISPLAY_WIDTH; x++) {
            s_rowbuf[y * DISPLAY_WIDTH + x] = b;
        }
    }
    int y0 = row * ROW_H;
    set_window(0, y0, DISPLAY_WIDTH - 1, y0 + ROW_H - 1);
    send(true, s_rowbuf, sizeof(s_rowbuf));
}

void display_linef(int row, uint16_t fg, uint16_t bg, const char *fmt, ...)
{
    char buf[DISPLAY_COLS + 1];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    display_line(row, buf, fg, bg);
}
