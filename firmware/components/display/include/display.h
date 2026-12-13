// Text display (ST7735 or GC9A01A) with the 6x10 font, optionally drawn twice as large.
// Size from menuconfig (EgeKey display): ESER 1.8" 128x160 = 21 columns x 16 rows; EgeKey BT
// 0.96" 160x80 = 26 x 8; Waveshare 1.28" round, 192x140 text area at scale 2 = 16 x 7.
#pragma once
#include <stdint.h>
#include "esp_err.h"
#include "sdkconfig.h"

#define DISPLAY_WIDTH   CONFIG_EGEKEY_TFT_WIDTH
#define DISPLAY_HEIGHT  CONFIG_EGEKEY_TFT_HEIGHT
#define DISPLAY_SCALE   CONFIG_EGEKEY_TFT_SCALE
#define DISPLAY_COLS    (DISPLAY_WIDTH / (6 * DISPLAY_SCALE))
#define DISPLAY_ROWS    (DISPLAY_HEIGHT / (10 * DISPLAY_SCALE))

// RGB565 colours.
#define DISPLAY_BLACK   0x0000
#define DISPLAY_WHITE   0xFFFF
#define DISPLAY_RED     0xF800
#define DISPLAY_GREEN   0x07E0
#define DISPLAY_BLUE    0x001F
#define DISPLAY_YELLOW  0xFFE0
#define DISPLAY_CYAN    0x07FF
#define DISPLAY_GREY    0x8410
#define DISPLAY_AMBER   0xFD20

// Initialises the shared SPI bus (if not yet initialised) and the panel, clears it to black
// and switches the backlight on. Panel settings come from menuconfig (EgeKey display).
esp_err_t display_init(void);

void display_clear(uint16_t bg);

// Draws one text row (0..DISPLAY_ROWS-1). The text is cut at DISPLAY_COLS characters and padded with spaces,
// so the whole row is redrawn. Characters outside 0x20..0x7E are drawn as '?'.
void display_line(int row, const char *text, uint16_t fg, uint16_t bg);

// printf-style display_line.
void display_linef(int row, uint16_t fg, uint16_t bg, const char *fmt, ...)
    __attribute__((format(printf, 4, 5)));
