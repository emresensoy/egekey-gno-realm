// EgeKey firmware (ESER development board, EgeKey BT production board): Gno.land hardware wallet.
//
// Boot: device check -> secure element session -> dedicated secp256k1 test key (created once,
// inside the SE) -> hardware ECDSA over SHA-256 of a fixed test message -> R||S, low-S ->
// on-device verification -> one EGEKEY_TEST JSON line on the USB serial port for the host
// verifier (host/gnoverify). The test key signs nothing but that constant message.
//
// Transactions (Phase 4): "sign <hex>" (or signbegin / signdata / signend for large payloads)
// sends a tm2 sign payload. The device parses it (components/gno_tx: MsgSend, MsgCall, MsgRun,
// MsgAddPackage, one canonical form), refuses other chains, other signers and fees above its
// limits, shows every field (for MsgRun / MsgAddPackage the file names, sizes and the package
// hash instead of the code, owner decision 2026-12-13) and a fingerprint of the payload's
// SHA-256, and after the PIN signs that digest with the wallet or transaction key only after
// the owner pages through all fields and holds the user button for 2 s on the last page. The
// reject button or a timeout rejects. Both keys sign only inside a UserID session (see
// egekey_se.h).
//
// Buttons (names per board, board_pins.h): ESER USER / BOOT, EgeKey BT OK / NO.
//
// Optional AHT20 temperature / humidity sensor on the shared I2C bus: own screen and the "env"
// serial command. It is read only from the main task, never during an SE exchange.
//
// CONFIG_EGEKEY_DEV_TOOLS (default on, off in sdkconfig.prod) holds everything that uses the test
// key: boot self test, EGEKEY_TEST, the "test" and "txprobe" commands and their screens.
//
// Screens are line lists, paged to the display height (16 rows on ESER, 8 on EgeKey BT).
// User button short press = next page / next screen, long press (>1 s) = repeat the signing test.
// Serial commands (one per line): test, info, reboot, txinfo, txprovision, txprobe, env,
// attest <tx|test|wallet> <16-byte nonce hex>, sign <hex>, signbegin <len> / signdata <hex> /
// signend, pin, pinset, lock, wallet, seedcreate (and the development commands).
#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "aht20.h"
#include "board.h"
#include "board_pins.h"
#include "display.h"
#if CONFIG_ESP_CONSOLE_USB_SERIAL_JTAG
#include "driver/usb_serial_jtag.h"
#include "driver/usb_serial_jtag_vfs.h"
#else
#include "driver/uart.h"
#include "driver/uart_vfs.h"
#endif
#include "egekey_se.h"
#include "esp_app_desc.h"
#include "esp_check.h"
#include "esp_chip_info.h"
#include "esp_flash.h"
#include "esp_log.h"
#if CONFIG_SPIRAM
#include "esp_heap_caps.h"
#include "esp_psram.h"
#endif
#include "esp_system.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"
#include "sdkconfig.h"
#include "bootloader_random.h"
#include "esp_random.h"
#include "gno_crypto.h"
#include "gno_hd.h"
#include "pin.h"
#include "gno_tx.h"
#include "nvs.h"
#include "nvs_flash.h"

static const char *TAG = "egekey";

#if CONFIG_EGEKEY_DEV_TOOLS
#define DEV_TOOLS true
#else
#define DEV_TOOLS false
#endif

#if CONFIG_EGEKEY_DEV_TOOLS
// The only message the test key ever signs.
static const char TEST_MESSAGE[] = "EgeKey Gno.land hardware signing test v1";
#endif

enum { SCR_DEVICE, SCR_SE, SCR_ADDRESS, SCR_SIGN, SCR_RESULT, SCR_TX, SCR_ENV, SCR_COUNT };

#define ENV_REFRESH_MS 2000

typedef enum {
    EV_USER,          // user button released (held_ms, down_us)
    EV_REJECT,        // reject button pressed
    EV_TEST,
    EV_INFO,
    EV_REBOOT,
    EV_TXINFO,
    EV_TXPROVISION,
    EV_TXPROBE,
    EV_SIGN,          // payload in s_req
    EV_ENV,
    EV_ATTEST,        // key and nonce in s_attest
    EV_HDTEST,        // BIP39/BIP32 self test on public test entropy (development tools)
    EV_SEEDDEMO,      // recovery phrase onboarding dry run (development tools)
    EV_SEEDCREATE,    // recovery phrase onboarding, stored in the SE after approval
    EV_SEEDIMPORT,    // development tools: store an existing phrase's entropy sent over USB, after approval
    EV_WALLET,
    EV_WALLETDELETE,  // development tools: remove the wallet objects after approval
    EV_PINSET,        // set or change the PIN on the device
    EV_LOCK,
    EV_PIN,
} event_type_t;

typedef struct {
    event_type_t type;
    uint32_t held_ms;
    int64_t down_us;
} event_t;

static QueueHandle_t s_events;

// Sign request: written by the serial task only while s_req_pending is false, then owned by the
// main task until it clears the flag. GNO_TX_MAX_PAYLOAD bytes, allocated at boot (PSRAM when
// the board has it). Small payloads come in one "sign <hex>" line, larger ones (packages) as
// "signbegin <len>", "signdata <hex>"... and "signend".
#define SIGN_LINE_MAX 2048   // payload bytes in one serial line
static uint8_t *s_req;
static size_t s_req_len;
static volatile bool s_req_pending;
static size_t s_up_total, s_up_have;   // chunked upload in progress when s_up_total > 0

// Attestation request: same ownership rule as the sign request.
static struct {
    uint32_t key_id;
    uint8_t nonce[EGEKEY_SE_ATTEST_NONCE_LEN];
} s_attest;
static volatile bool s_attest_pending;

// ---- state shown on the screens ----
static struct {
    uint32_t boot_count;
    esp_reset_reason_t reset_reason;
    uint32_t flash_bytes;
    size_t psram_bytes;
    esp_chip_info_t chip;

    esp_err_t se_err;
    egekey_se_info_t se;
    egekey_key_state_t key_state;
    bool key_created;         // generated during this boot
    const char *persist;      // "match", "first", "CHANGED", "-"

    bool have_key;
    uint8_t pub65[65];
    uint8_t pub33[33];
    char address[GNO_ADDR_MAX];

    bool signed_ok;
    uint32_t runs;
    uint8_t digest[32];
    uint8_t der[80];
    size_t der_len;
    uint8_t rs[64];
    bool low_s_changed;
    bool rs_ok;
    bool local_verify;
    bool tamper_rejected;
    uint32_t sign_ms;

    // transaction key
    bool nvs_ok;
    egekey_tx_state_t tx_state;
    bool tx_secret;           // UserID value present in NVS
    bool have_tx;
    uint8_t tx_userid[EGEKEY_SE_USERID_LEN];
    uint8_t tx_pub65[65];
    uint8_t tx_pub33[33];
    char tx_address[GNO_ADDR_MAX];
    uint32_t tx_signed;
    uint32_t tx_rejected;
    char tx_last[32];      // shown with add_line, which wraps

    // PIN (pin.c): checked on the ESP32; locked at boot and after CONFIG_EGEKEY_AUTOLOCK_S idle
    bool pin_set;
    bool locked;
    bool blocked;   // ten wrong PINs: no key operation ever again on this device
    int64_t last_input_us;

    // recovery phrase wallet
    egekey_wallet_state_t wallet_state;
    bool have_wallet;
    uint8_t wallet_pub65[65];
    uint8_t wallet_pub33[33];
    char wallet_address[GNO_ADDR_MAX];
    char tx_last_fp[32];

    // AHT20
    esp_err_t env_err;        // last init / read result
    int32_t temp_centi;       // 0.01 degC
    int32_t rh_centi;         // 0.01 %RH
    uint32_t env_reads;
} st;

static const char *reset_name(esp_reset_reason_t r)
{
    switch (r) {
    case ESP_RST_POWERON: return "power-on";
    case ESP_RST_SW: return "software";
    case ESP_RST_USB: return "usb";
    case ESP_RST_PANIC: return "panic";
    case ESP_RST_INT_WDT:
    case ESP_RST_TASK_WDT:
    case ESP_RST_WDT: return "watchdog";
    case ESP_RST_BROWNOUT: return "brownout";
    case ESP_RST_EXT: return "reset pin";
    case ESP_RST_DEEPSLEEP: return "deep sleep";
    default: return "other";
    }
}

static const char *key_state_name(void)
{
#if !CONFIG_EGEKEY_DEV_TOOLS
    return "not in build";
#endif
    if (st.se_err != ESP_OK) {
        return "no SE";
    }
    if (st.key_created) {
        return "created";
    }
    switch (st.key_state) {
    case EGEKEY_KEY_PRESENT: return "present";
    case EGEKEY_KEY_ABSENT: return "absent";
    default: return "CONFLICT";
    }
}

static const char *tx_state_name(void)
{
    if (st.se_err != ESP_OK) {
        return "no SE";
    }
    switch (st.tx_state) {
    case EGEKEY_TX_NONE: return "none";
    case EGEKEY_TX_AUTH_ONLY: return st.tx_secret ? "auth_only" : "no_secret";
    case EGEKEY_TX_READY: return st.have_tx ? "ready" : (st.tx_secret ? "error" : "no_secret");
    default: return "conflict";
    }
}

static const char *wallet_state_name(void)
{
    switch (st.wallet_state) {
    case EGEKEY_WALLET_NONE: return "none";
    case EGEKEY_WALLET_READY: return st.have_wallet ? "ready" : (st.tx_secret ? "error" : "no_secret");
    case EGEKEY_WALLET_PARTIAL: return "partial";
    default: return "conflict";
    }
}

#if CONFIG_EGEKEY_DEV_TOOLS
static bool all_passed(void)
{
    return st.have_key && st.signed_ok && st.rs_ok && st.local_verify && st.tamper_rejected &&
           strcmp(st.persist, "CHANGED") != 0;
}
#endif

// Boot check shown on the Device screen. With the development tools: the test-key signing self
// test. Without them: SE session up and the transaction key either ready or not yet provisioned.
static bool self_test_ok(void)
{
#if CONFIG_EGEKEY_DEV_TOOLS
    return all_passed();
#else
    // Usable: the transaction key is ready, absent, or only its UserID exists (made by the wallet
    // store) with the value in NVS; the wallet is ready or absent.
    bool tx_ok = st.have_tx || st.tx_state == EGEKEY_TX_NONE || (st.tx_state == EGEKEY_TX_AUTH_ONLY && st.tx_secret);
    bool wallet_ok = st.have_wallet || st.wallet_state == EGEKEY_WALLET_NONE;
    return st.se_err == ESP_OK && tx_ok && wallet_ok;
#endif
}

// ---- NVS: boot counter and the public key seen at key creation (persistence evidence) ----
static void nvs_boot(void)
{
    // NVS is never erased automatically: it holds the UserID value that unlocks the transaction
    // key, and the secure element allows no way back to that key without it.
    esp_err_t err = nvs_flash_init();
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "NVS init failed (%s): boot counter and transaction key unavailable", esp_err_to_name(err));
        return;
    }
    st.nvs_ok = true;
    nvs_handle_t h;
    if (nvs_open("egekey", NVS_READWRITE, &h) == ESP_OK) {
        nvs_get_u32(h, "boots", &st.boot_count);
        st.boot_count++;
        nvs_set_u32(h, "boots", st.boot_count);
        nvs_commit(h);
        nvs_close(h);
    }
}

#if CONFIG_EGEKEY_DEV_TOOLS
// Compares the SE public key with the one stored when the key was first seen.
static const char *persist_check(const uint8_t pub65[65], bool created)
{
    nvs_handle_t h;
    if (nvs_open("egekey", NVS_READWRITE, &h) != ESP_OK) {
        return "-";
    }
    uint8_t stored[65];
    size_t len = sizeof(stored);
    const char *res;
    if (!created && nvs_get_blob(h, "tk_pub", stored, &len) == ESP_OK && len == 65) {
        res = memcmp(stored, pub65, 65) == 0 ? "match" : "CHANGED";
    } else {
        nvs_set_blob(h, "tk_pub", pub65, 65);
        nvs_commit(h);
        res = "first";
    }
    nvs_close(h);
    return res;
}
#endif

// ---- screens ----
#define FG DISPLAY_WHITE
#define BG DISPLAY_BLACK
#define BODY_ROWS (DISPLAY_ROWS - 2)   // row 0 header, last row controls
#define NARROW (DISPLAY_COLS < 20)     // round 1.28" panel: 16 columns, shorter control lines

// ---- line lists: every screen is a list of lines, paged to the display height ----
#define MAX_LINES 160

static struct {
    char text[DISPLAY_COLS + 1];
    uint16_t color;
    uint16_t bg;
} s_lines[MAX_LINES];
static int s_nlines;
static bool s_lines_overflow;

// Adds a formatted line. Text wider than the display continues on the next lines, so nothing
// is ever cut (amounts and names must be shown whole on every display width).
static void add_line(uint16_t color, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void add_line(uint16_t color, const char *fmt, ...)
{
    char buf[128];
    va_list ap;
    va_start(ap, fmt);
    int len = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (len < 0 || len >= (int)sizeof(buf)) {
        s_lines_overflow = true;   // never shown cut: confirm() refuses an overflowed list
        return;
    }
    int i = 0;
    do {
        if (s_nlines == MAX_LINES) {
            s_lines_overflow = true;
            return;
        }
        int n = len - i < DISPLAY_COLS ? len - i : DISPLAY_COLS;
        memcpy(s_lines[s_nlines].text, buf + i, n);
        s_lines[s_nlines].text[n] = '\0';
        s_lines[s_nlines].bg = BG;
        s_lines[s_nlines++].color = color;
        i += n;
    } while (i < len);
}

// A line drawn in BG on a coloured bar.
static void add_bar(uint16_t bar, const char *text)
{
    int first = s_nlines;
    add_line(BG, "%s", text);
    for (int i = first; i < s_nlines; i++) {
        s_lines[i].bg = bar;
    }
}

// Blank spacer, only on tall displays (it would cost a page on the 8-row EgeKey BT display).
static void add_gap(void)
{
    if (DISPLAY_ROWS >= 12) {
        add_line(FG, "%s", "");
    }
}

static void lines_reset(void)
{
    s_nlines = 0;
    s_lines_overflow = false;
}

// Draws lines [first, first + rows) of the list from display row `row`.
static void draw_lines(int first, int rows, int row)
{
    for (int r = 0; r < rows && first + r < s_nlines; r++) {
        display_line(row + r, s_lines[first + r].text, s_lines[first + r].color, s_lines[first + r].bg);
    }
}

// Text broken into DISPLAY_COLS-column lines; every character is shown (nothing is cut).
static void add_wrapped(uint16_t color, const char *p, size_t len)
{
    if (len == 0) {
        add_line(DISPLAY_GREY, "(empty)");
        return;
    }
    for (size_t i = 0; i < len; i += DISPLAY_COLS) {
        size_t n = len - i < DISPLAY_COLS ? len - i : DISPLAY_COLS;
        add_line(color, "%.*s", (int)n, p + i);
    }
}

#if CONFIG_EGEKEY_DEV_TOOLS
static void add_hex(uint16_t color, const uint8_t *data, size_t len)
{
    char hex[2 * 65 + 1];
    gno_hex(data, len, hex);
    add_wrapped(color, hex, strlen(hex));
}

static void add_pass(const char *label, bool ok, const char *ok_text, const char *bad_text)
{
    add_line(ok ? DISPLAY_GREEN : DISPLAY_RED, "%-13s%s", label, ok ? ok_text : bad_text);
}
#endif

static void add_amount(const char *label, uint64_t ugnot)
{
    char g[32];
    gno_tx_format_gnot(ugnot, g, sizeof(g));
    add_line(FG, "%s", label);
    add_line(DISPLAY_YELLOW, " %s", g);
    add_line(DISPLAY_GREY, " (%" PRIu64 " ugnot)", ugnot);
}

static const char *const SCR_TITLE[SCR_COUNT] = {
    "Device", "Secure el.", "Address", "HW sign", "Result", "Tx key", "Sensor",
};

// The sensor screen is shown only when an AHT20 answered; the test-key screens only with the
// development tools.
static bool screen_shown(int screen)
{
    switch (screen) {
    case SCR_ENV:
        return aht20_present();
    case SCR_ADDRESS:
    case SCR_SIGN:
    case SCR_RESULT:
        return DEV_TOOLS;
    default:
        return true;
    }
}

static int next_screen(int screen)
{
    do {
        screen = (screen + 1) % SCR_COUNT;
    } while (!screen_shown(screen));
    return screen;
}

// 1-based position of `screen` among the shown screens; *total = number of shown screens.
static int screen_pos(int screen, int *total)
{
    int pos = 0, n = 0;
    for (int i = 0; i < SCR_COUNT; i++) {
        if (screen_shown(i)) {
            n++;
            if (i == screen) {
                pos = n;
            }
        }
    }
    *total = n;
    return pos;
}

static void build_screen(int screen)
{
    lines_reset();
    switch (screen) {
    case SCR_DEVICE:
        add_line(FG, "Board  %s", BOARD_NAME);
        add_line(FG, "MCU    ESP32-S3 r%d.%d", st.chip.revision / 100, st.chip.revision % 100);
        add_line(FG, "Cores  %d", st.chip.cores);
        add_line(FG, "Flash  %" PRIu32 " MB", st.flash_bytes >> 20);
        add_line(FG, "PSRAM  %u MB", (unsigned)(st.psram_bytes >> 20));
        add_line(FG, "IDF    %.14s", esp_get_idf_version());
        add_line(FG, "FW     %.14s", esp_app_get_description()->version);
        add_line(FG, "Boot   #%" PRIu32, st.boot_count);
        add_line(FG, "Reset  %s", reset_name(st.reset_reason));
        add_line(FG, "USB    %s", BOARD_CONSOLE_NAME);
        add_gap();
        add_bar(self_test_ok() ? DISPLAY_GREEN : DISPLAY_RED, self_test_ok() ? "Self test: PASS" : "Self test: FAIL");
        break;

    case SCR_SE:
        add_line(FG, "Build  %s", st.se.variant);
        if (st.se_err != ESP_OK) {
            add_line(DISPLAY_RED, "SE NOT AVAILABLE");
            add_line(DISPLAY_RED, "%s", esp_err_to_name(st.se_err));
            add_line(FG, "No signing without");
            add_line(FG, "the secure element.");
            break;
        }
        add_line(FG, "Applet %u.%u.%u", st.se.applet[0], st.se.applet[1], st.se.applet[2]);
        add_line(FG, "Config 0x%04X", st.se.applet_config);
        add_line(FG, "ECDSA  %s", st.se.has_ecdsa ? "yes" : "NO");
        add_line(FG, "K1 crv %s", st.se.secp256k1_present ? "present" : "not yet");
        add_line(FG, "Free   %" PRIu32 " B", st.se.free_persistent);
        add_line(FG, "Objs   %u", (unsigned)st.se.object_count);
#if CONFIG_EGEKEY_DEV_TOOLS
        add_gap();
        add_line(FG, "Test key ID");
        add_line(DISPLAY_CYAN, "0x%08" PRIX32, EGEKEY_SE_TEST_KEY_ID);
        add_line(st.have_key ? DISPLAY_GREEN : DISPLAY_RED, "State  %s", key_state_name());
#endif
        add_line(FG, "Private key: in SE");
        break;

#if CONFIG_EGEKEY_DEV_TOOLS
    case SCR_ADDRESS:
        if (!st.have_key) {
            add_line(DISPLAY_RED, "No test key.");
            break;
        }
        add_line(FG, "Gno.land address");
        add_wrapped(DISPLAY_YELLOW, st.address, strlen(st.address));
        add_gap();
        add_line(FG, "Pubkey (33 B, SEC1)");
        add_hex(DISPLAY_CYAN, st.pub33, 33);
        add_gap();
        add_line(FG, "Key    0x%08" PRIX32, EGEKEY_SE_TEST_KEY_ID);
        add_line(strcmp(st.persist, "CHANGED") ? FG : DISPLAY_RED, "Persist %s", st.persist);
        break;

    case SCR_SIGN:
        add_line(FG, "Msg %u B (fixed):", (unsigned)strlen(TEST_MESSAGE));
        add_wrapped(DISPLAY_CYAN, TEST_MESSAGE, strlen(TEST_MESSAGE));
        add_line(FG, "SHA-256:");
        add_hex(DISPLAY_GREY, st.digest, 32);
        add_gap();
        if (!st.signed_ok) {
            add_line(DISPLAY_RED, "SE ECDSA  FAILED");
            break;
        }
        add_line(DISPLAY_GREEN, "SE ECDSA OK %" PRIu32 " ms", st.sign_ms);
        add_line(FG, "DER %u B > R||S 64 B", (unsigned)st.der_len);
        add_line(FG, "Low-S  %s", st.low_s_changed ? "normalized" : "already low");
        add_line(FG, "Run    #%" PRIu32, st.runs);
        break;

    case SCR_RESULT:
        add_pass("SE session", st.se_err == ESP_OK, "OK", "FAIL");
        add_pass("Test key", st.have_key, "OK", "FAIL");
        add_pass("HW signature", st.signed_ok, "OK", "FAIL");
        add_pass("R||S, low-S", st.rs_ok, "OK", "FAIL");
        add_pass("Verify", st.local_verify, "PASS", "FAIL");
        add_pass("Tampered msg", st.tamper_rejected, "REJECT", "ACCEPT!");
        add_pass("Persistence", strcmp(st.persist, "CHANGED") != 0, st.persist, "CHANGED");
        add_gap();
        add_bar(all_passed() ? DISPLAY_GREEN : DISPLAY_RED, all_passed() ? "     ALL PASS" : "     FAILED");
        add_gap();
        add_line(FG, "Host check:");
        add_line(DISPLAY_GREY, "gnoverify (official");
        add_line(DISPLAY_GREY, "gnolang/gno crypto)");
        break;

#endif
    case SCR_TX:
        if (st.blocked) {
            add_line(DISPLAY_RED, "BLOCKED: 10 wrong PINs");
        } else {
            add_line(st.pin_set ? FG : DISPLAY_AMBER, "PIN %s",
                     !st.pin_set ? "not set" : st.locked ? "locked" : "unlocked");
        }
        add_line(FG, "Wallet (24 words)");
        add_line(st.have_wallet ? DISPLAY_GREEN : DISPLAY_AMBER, "State %s", wallet_state_name());
        if (st.have_wallet) {
            add_wrapped(DISPLAY_YELLOW, st.wallet_address, strlen(st.wallet_address));
        } else if (st.wallet_state == EGEKEY_WALLET_NONE) {
            add_line(DISPLAY_GREY, "Serial: seedcreate");
        }
        add_gap();
        add_line(FG, "Key   0x%08" PRIX32, EGEKEY_SE_TX_KEY_ID);
        add_line(FG, "Auth  0x%08" PRIX32, EGEKEY_SE_TX_AUTH_ID);
        add_line(st.have_tx ? DISPLAY_GREEN : DISPLAY_AMBER, "State %s", tx_state_name());
        if (st.have_tx) {
            add_line(FG, "Address");
            add_wrapped(DISPLAY_YELLOW, st.tx_address, strlen(st.tx_address));
        } else {
            add_line(DISPLAY_GREY, "Serial: txprovision");
        }
        add_gap();
        add_line(FG, "Signed   %" PRIu32, st.tx_signed);
        add_line(FG, "Rejected %" PRIu32, st.tx_rejected);
        if (st.tx_last[0]) {
            add_gap();
            add_line(FG, "Last request:");
            add_line(strncmp(st.tx_last, "SIGNED", 6) ? DISPLAY_RED : DISPLAY_GREEN, "%s", st.tx_last);
            add_line(DISPLAY_GREY, "%s", st.tx_last_fp);
        }
        break;

    case SCR_ENV:
        add_line(FG, "AHT20  I2C 0x38");
        add_gap();
        if (!aht20_present()) {
            add_line(DISPLAY_AMBER, "Not found");
            add_line(DISPLAY_GREY, "%s", esp_err_to_name(st.env_err));
            break;
        }
        if (st.env_err != ESP_OK) {
            add_line(DISPLAY_RED, "Read failed");
            add_line(DISPLAY_GREY, "%s", esp_err_to_name(st.env_err));
            break;
        }
        add_line(DISPLAY_CYAN, "Temp  %s%" PRId32 ".%02" PRId32 " C", st.temp_centi < 0 ? "-" : "",
                 (st.temp_centi < 0 ? -st.temp_centi : st.temp_centi) / 100,
                 (st.temp_centi < 0 ? -st.temp_centi : st.temp_centi) % 100);
        add_line(DISPLAY_CYAN, "RH    %" PRId32 ".%02" PRId32 " %%", st.rh_centi / 100, st.rh_centi % 100);
        add_gap();
        add_line(FG, "Reads %" PRIu32, st.env_reads);
        add_line(DISPLAY_GREY, "Refresh %u s", ENV_REFRESH_MS / 1000);
        break;
    }
}

static int pages_for(int rows)
{
    return s_nlines ? (s_nlines + rows - 1) / rows : 1;
}

// Draws page `page` of a screen and returns the screen's page count.
static int draw(int screen, int page)
{
    build_screen(screen);
    int pages = pages_for(BODY_ROWS);
    if (page >= pages) {
        page = pages - 1;
    }
    display_clear(BG);
    int total, pos = screen_pos(screen, &total);
    const char *brand = NARROW ? "" : "EgeKey ";
    if (pages > 1) {
        display_linef(0, DISPLAY_WHITE, DISPLAY_BLUE, "%s%d/%d %s %d/%d", brand, pos, total, SCR_TITLE[screen],
                      page + 1, pages);
    } else {
        display_linef(0, DISPLAY_WHITE, DISPLAY_BLUE, "%s%d/%d %s", brand, pos, total, SCR_TITLE[screen]);
    }
    draw_lines(page * BODY_ROWS, BODY_ROWS, 1);
#if CONFIG_EGEKEY_DEV_TOOLS
    display_linef(DISPLAY_ROWS - 1, DISPLAY_GREY, BG, NARROW ? "%s:nxt hold:test" : "%s next  hold: test",
                  BOARD_BTN_USER_NAME);
#else
    display_linef(DISPLAY_ROWS - 1, DISPLAY_GREY, BG, "%s: next", BOARD_BTN_USER_NAME);
#endif
    return pages;
}

// ---- the test (development tools only) ----
#if CONFIG_EGEKEY_DEV_TOOLS
static void print_json(void)
{
    char pub65[131], pub33[67], digest[65], der[161], rs[129], msg[2 * sizeof(TEST_MESSAGE) + 1];
    gno_hex(st.pub65, 65, pub65);
    gno_hex(st.pub33, 33, pub33);
    gno_hex(st.digest, 32, digest);
    gno_hex(st.der, st.der_len, der);
    gno_hex(st.rs, 64, rs);
    gno_hex((const uint8_t *)TEST_MESSAGE, strlen(TEST_MESSAGE), msg);
    printf("EGEKEY_TEST {\"fw\":\"%s\",\"variant\":\"%s\",\"applet\":\"%u.%u.%u\",\"key_id\":\"%08" PRIx32 "\","
           "\"key_created\":%s,\"persist\":\"%s\",\"boot\":%" PRIu32 ",\"run\":%" PRIu32 ","
           "\"pubkey_uncompressed\":\"%s\",\"pubkey\":\"%s\",\"address\":\"%s\",\"msg_hex\":\"%s\","
           "\"digest\":\"%s\",\"sig_der\":\"%s\",\"sig_rs\":\"%s\",\"low_s_normalized\":%s,"
           "\"local_verify\":%s,\"tamper_rejected\":%s,\"sign_ms\":%" PRIu32 ",\"pass\":%s}\n",
           esp_app_get_description()->version, st.se.variant, st.se.applet[0], st.se.applet[1], st.se.applet[2],
           EGEKEY_SE_TEST_KEY_ID, st.key_created ? "true" : "false", st.persist, st.boot_count, st.runs, pub65,
           pub33, st.address, msg, digest, der, rs, st.low_s_changed ? "true" : "false",
           st.local_verify ? "true" : "false", st.tamper_rejected ? "true" : "false", st.sign_ms,
           all_passed() ? "true" : "false");
    fflush(stdout);
}

static void run_sign_test(void)
{
    st.runs++;
    st.signed_ok = st.rs_ok = st.local_verify = st.tamper_rejected = st.low_s_changed = false;
    st.der_len = 0;
    gno_sha256((const uint8_t *)TEST_MESSAGE, strlen(TEST_MESSAGE), st.digest);
    if (!st.have_key) {
        ESP_LOGE(TAG, "no test key: signing test skipped");
        printf("EGEKEY_FAIL {\"stage\":\"key\",\"state\":\"%s\"}\n", key_state_name());
        return;
    }
    board_led(BOARD_LED_BUSY);
    st.der_len = sizeof(st.der);
    int64_t t0 = esp_timer_get_time();
    esp_err_t err = egekey_se_test_key_sign_digest(st.digest, st.der, &st.der_len);
    st.sign_ms = (uint32_t)((esp_timer_get_time() - t0) / 1000);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "hardware signing failed: %s", esp_err_to_name(err));
        printf("EGEKEY_FAIL {\"stage\":\"sign\",\"err\":\"%s\"}\n", esp_err_to_name(err));
        st.der_len = 0;
        board_led(BOARD_LED_FAIL);
        return;
    }
    st.signed_ok = true;
    if (gno_der_to_rs(st.der, st.der_len, st.rs)) {
        st.low_s_changed = gno_rs_normalize_low_s(st.rs);
        st.rs_ok = gno_rs_is_canonical(st.rs);
    }
    st.local_verify = st.rs_ok && gno_verify_digest(st.pub65, st.digest, st.rs);

    // The same signature must not verify a modified message.
    char tampered[sizeof(TEST_MESSAGE)];
    memcpy(tampered, TEST_MESSAGE, sizeof(TEST_MESSAGE));
    tampered[sizeof(TEST_MESSAGE) - 2] ^= 0x01;
    uint8_t tdigest[32];
    gno_sha256((const uint8_t *)tampered, strlen(tampered), tdigest);
    st.tamper_rejected = st.rs_ok && !gno_verify_digest(st.pub65, tdigest, st.rs);

    ESP_LOGI(TAG, "run %" PRIu32 ": sign %" PRIu32 " ms, low-S %s, verify %s, tamper %s", st.runs, st.sign_ms,
             st.low_s_changed ? "normalized" : "already low", st.local_verify ? "PASS" : "FAIL",
             st.tamper_rejected ? "rejected" : "ACCEPTED");
    print_json();
    board_led(all_passed() ? BOARD_LED_OK : BOARD_LED_FAIL);
}
#endif

static void print_info(void)
{
    printf("EGEKEY_INFO {\"fw\":\"%s\",\"boot\":%" PRIu32 ",\"reset\":\"%s\",\"se\":\"%s\",\"variant\":\"%s\","
           "\"applet\":\"%u.%u.%u\",\"applet_config\":\"%04x\",\"secp256k1_curve\":%s,\"free_persistent\":%" PRIu32
           ",\"objects\":%u,\"key_state\":\"%s\",\"address\":\"%s\"}\n",
           esp_app_get_description()->version, st.boot_count, reset_name(st.reset_reason),
           st.se_err == ESP_OK ? "ok" : esp_err_to_name(st.se_err), st.se.variant, st.se.applet[0],
           st.se.applet[1], st.se.applet[2], st.se.applet_config, st.se.secp256k1_present ? "true" : "false",
           st.se.free_persistent, (unsigned)st.se.object_count, key_state_name(), st.have_key ? st.address : "");
    if (st.se_err == ESP_OK) {
        // Object IDs only (no contents): audit of what already lives in the secure element.
        uint32_t ids[64];
        size_t n = 0;
        bool more = false;
        if (egekey_se_list_objects(ids, 64, &n, &more) == ESP_OK) {
            printf("EGEKEY_OBJECTS [");
            for (size_t i = 0; i < n && i < 64; i++) {
                printf("%s\"%08" PRIx32 "\"", i ? "," : "", ids[i]);
            }
            printf("]%s\n", more ? " (more)" : "");
        }
    }
    fflush(stdout);
}

static void setup_secure_element(void)
{
    st.persist = "-";
    st.se_err = egekey_se_open(&st.se);
    if (st.se_err != ESP_OK) {
        ESP_LOGE(TAG, "secure element unavailable: %s", esp_err_to_name(st.se_err));
        return;
    }
    ESP_LOGI(TAG, "SE %s applet %u.%u.%u, secp256k1 curve %s, %u objects, %" PRIu32 " B free", st.se.variant,
             st.se.applet[0], st.se.applet[1], st.se.applet[2], st.se.secp256k1_present ? "present" : "absent",
             (unsigned)st.se.object_count, st.se.free_persistent);

#if CONFIG_EGEKEY_DEV_TOOLS
    // Development only: the dedicated test key for the fixed-message self test.
    if (egekey_se_test_key_state(&st.key_state) != ESP_OK) {
        return;
    }
    if (st.key_state == EGEKEY_KEY_ABSENT) {
        ESP_LOGI(TAG, "test key 0x%08" PRIX32 " absent: generating inside the secure element", EGEKEY_SE_TEST_KEY_ID);
        if (egekey_se_test_key_create() != ESP_OK) {
            return;
        }
        st.key_created = true;
        egekey_se_test_key_state(&st.key_state);
        st.se.secp256k1_present = true;
    }
    if (st.key_state != EGEKEY_KEY_PRESENT || egekey_se_test_key_pubkey(st.pub65) != ESP_OK ||
        !gno_pubkey_compress(st.pub65, st.pub33) ||
        !gno_address_from_pubkey(st.pub33, st.address, sizeof(st.address))) {
        ESP_LOGE(TAG, "test key not usable");
        return;
    }
    st.have_key = true;
    st.persist = persist_check(st.pub65, st.key_created);
    ESP_LOGI(TAG, "test key %s, address %s, persistence %s", st.key_created ? "created" : "found", st.address,
             st.persist);
#endif
}

// ---- transaction key: UserID value in NVS ----
#define TX_NVS_NS "egekey_tx"

static bool tx_secret_load(uint8_t out[EGEKEY_SE_USERID_LEN])
{
    nvs_handle_t h;
    if (!st.nvs_ok || nvs_open(TX_NVS_NS, NVS_READONLY, &h) != ESP_OK) {
        return false;
    }
    size_t len = EGEKEY_SE_USERID_LEN;
    bool ok = nvs_get_blob(h, "userid", out, &len) == ESP_OK && len == EGEKEY_SE_USERID_LEN;
    nvs_close(h);
    return ok;
}

// Makes a new UserID value from the ESP32 RNG (with its entropy source on) XOR the SE TRNG,
// stores it in NVS and reads it back. Never replaces a stored value.
static esp_err_t tx_secret_create(uint8_t out[EGEKEY_SE_USERID_LEN])
{
    if (tx_secret_load(out)) {
        return ESP_OK;
    }
    if (!st.nvs_ok) {
        return ESP_ERR_INVALID_STATE;
    }
    uint8_t a[EGEKEY_SE_USERID_LEN], b[EGEKEY_SE_USERID_LEN];
    bootloader_random_enable();
    esp_fill_random(a, sizeof(a));
    bootloader_random_disable();
    esp_err_t err = egekey_se_random(b, sizeof(b));
    if (err != ESP_OK) {
        return err;
    }
    for (size_t i = 0; i < sizeof(a); i++) {
        out[i] = a[i] ^ b[i];
    }
    nvs_handle_t h;
    ESP_RETURN_ON_ERROR(nvs_open(TX_NVS_NS, NVS_READWRITE, &h), TAG, "nvs open");
    err = nvs_set_blob(h, "userid", out, EGEKEY_SE_USERID_LEN);
    if (err == ESP_OK) {
        err = nvs_commit(h);
    }
    nvs_close(h);
    uint8_t back[EGEKEY_SE_USERID_LEN];
    if (err == ESP_OK && !(tx_secret_load(back) && memcmp(back, out, sizeof(back)) == 0)) {
        err = ESP_ERR_INVALID_CRC;
    }
    memset(a, 0, sizeof(a));
    memset(b, 0, sizeof(b));
    memset(back, 0, sizeof(back));
    return err;
}

static void setup_tx_key(void)
{
    st.have_tx = false;
    if (st.se_err != ESP_OK || egekey_se_tx_state(&st.tx_state) != ESP_OK) {
        return;
    }
    st.tx_secret = tx_secret_load(st.tx_userid);
    if (st.tx_state != EGEKEY_TX_READY || !st.tx_secret) {
        ESP_LOGW(TAG, "transaction key: %s", tx_state_name());
        return;
    }
    if (egekey_se_tx_pubkey(st.tx_pub65) != ESP_OK || !gno_pubkey_compress(st.tx_pub65, st.tx_pub33) ||
        !gno_address_from_pubkey(st.tx_pub33, st.tx_address, sizeof(st.tx_address))) {
        ESP_LOGE(TAG, "transaction key not usable");
        return;
    }
    st.have_tx = true;
    ESP_LOGI(TAG, "transaction key ready, address %s", st.tx_address);
}

static void print_txinfo(void)
{
    char pub33[67] = "";
    if (st.have_tx) {
        gno_hex(st.tx_pub33, 33, pub33);
    }
    printf("EGEKEY_TXINFO {\"state\":\"%s\",\"key_id\":\"%08" PRIx32 "\",\"auth_id\":\"%08" PRIx32 "\","
           "\"pubkey\":\"%s\",\"address\":\"%s\",\"signed\":%" PRIu32 ",\"rejected\":%" PRIu32 "}\n",
           tx_state_name(), EGEKEY_SE_TX_KEY_ID, EGEKEY_SE_TX_AUTH_ID, pub33, st.have_tx ? st.tx_address : "",
           st.tx_signed, st.tx_rejected);
    fflush(stdout);
}

// ---- approval screens ----
#define CONFIRM_ROWS (DISPLAY_ROWS - 3)   // row 0 header, last two rows controls
#define APPROVE_HOLD_MS 2000

typedef enum { CONFIRM_APPROVED, CONFIRM_REJECTED, CONFIRM_TIMEOUT, CONFIRM_TOO_LONG } confirm_t;

static void print_pin(void);

// A queued event that arrives while another flow owns the screen. Requests are refused with
// their pending flag cleared (otherwise every later request would get BUSY until reboot), and a
// lock request is applied at once, never dropped.
static void busy_event(const event_t *ev)
{
    switch (ev->type) {
    case EV_USER:
    case EV_REJECT:
        return;
    case EV_SIGN:
        printf("EGEKEY_REJECTED {\"reason\":\"busy\"}\n");
        s_req_pending = false;
        break;
    case EV_ATTEST:
        printf("EGEKEY_BUSY\n");
        s_attest_pending = false;
        break;
    case EV_LOCK:
        st.locked = st.pin_set;
        print_pin();
        break;
    default:
        printf("EGEKEY_BUSY\n");
    }
    fflush(stdout);
}

static void flush_events(void)
{
    event_t ev;
    while (xQueueReceive(s_events, &ev, 0) == pdTRUE) {
        busy_event(&ev);
    }
}

// Pages through s_lines. Approval: hold the user button >= 2 s on the last page, with the press
// starting after that page appeared. The reject button rejects on any page; so does the timeout.
static confirm_t confirm(const char *title)
{
    if (s_lines_overflow) {
        return CONFIRM_TOO_LONG;
    }
    int pages = pages_for(CONFIRM_ROWS);
    int page = 0;
    int64_t deadline = esp_timer_get_time() + (int64_t)CONFIG_EGEKEY_TX_APPROVE_TIMEOUT_S * 1000000;
    flush_events();
    board_led(BOARD_LED_WAIT);
    for (;;) {
        display_clear(BG);
        display_linef(0, DISPLAY_WHITE, DISPLAY_BLUE, "%-*.*s %d/%d", DISPLAY_COLS - 6, DISPLAY_COLS - 6, title,
                      page + 1, pages);
        draw_lines(page * CONFIRM_ROWS, CONFIRM_ROWS, 1);
        bool last = page == pages - 1;
        if (last) {
            display_linef(DISPLAY_ROWS - 2, BG, DISPLAY_GREEN, NARROW ? "Hold %s 2s=SIGN" : "Hold %s 2s = SIGN",
                          BOARD_BTN_USER_NAME);
        } else {
            display_linef(DISPLAY_ROWS - 2, DISPLAY_GREY, BG, "%s: next page", BOARD_BTN_USER_NAME);
        }
        display_linef(DISPLAY_ROWS - 1, DISPLAY_RED, BG, "%s = reject", BOARD_BTN_REJECT_NAME);
        int64_t shown = esp_timer_get_time();
        for (;;) {
            int64_t left = deadline - esp_timer_get_time();
            event_t ev;
            if (left <= 0 || xQueueReceive(s_events, &ev, pdMS_TO_TICKS(left / 1000 + 1)) != pdTRUE) {
                if (esp_timer_get_time() >= deadline) {
                    return CONFIRM_TIMEOUT;
                }
                continue;
            }
            if (ev.type == EV_REJECT) {
                return CONFIRM_REJECTED;
            }
            if (ev.type != EV_USER) {
                busy_event(&ev);
                continue;
            }
            if (last && ev.held_ms >= APPROVE_HOLD_MS && ev.down_us > shown) {
                return CONFIRM_APPROVED;
            }
            if (ev.held_ms < 1000) {
                page = (page + 1) % pages;   // after the last page, back to the first
                break;
            }
            // A long press that is not an approval does nothing.
        }
    }
}

static bool require_unlock(const char *why);

static void tx_result(bool signed_ok, const char *what, const uint8_t *digest)
{
    if (signed_ok) {
        st.tx_signed++;
    } else {
        st.tx_rejected++;
    }
    snprintf(st.tx_last, sizeof(st.tx_last), "%s", what);
    if (digest) {
        snprintf(st.tx_last_fp, sizeof(st.tx_last_fp), "%02X%02X%02X%02X %02X%02X%02X%02X", digest[0], digest[1],
                 digest[2], digest[3], digest[4], digest[5], digest[6], digest[7]);
    } else {
        st.tx_last_fp[0] = '\0';
    }
    board_led(signed_ok ? BOARD_LED_OK : BOARD_LED_FAIL);
}

static void reject(const char *reason, const uint8_t *digest)
{
    printf("EGEKEY_REJECTED {\"reason\":\"%s\"}\n", reason);
    fflush(stdout);
    ESP_LOGW(TAG, "sign request rejected: %s", reason);
    char what[32];
    snprintf(what, sizeof(what), "REJECTED %.12s", reason);
    tx_result(false, what, digest);
}

static bool chain_allowed(gno_str_t id)
{
    const char *p = CONFIG_EGEKEY_TX_CHAINS;
    while (*p) {
        size_t n = strcspn(p, ",");
        if (n == id.len && memcmp(p, id.p, n) == 0) {
            return true;
        }
        p += n;
        p += *p == ',';
    }
    return false;
}

static bool str_eq(gno_str_t a, const char *b)
{
    return a.len == strlen(b) && memcmp(a.p, b, a.len) == 0;
}

// The package hash in groups of 8 hex digits, as many groups per line as fit.
static void add_hash(uint16_t color, const uint8_t h[32])
{
    char hex[65];
    gno_hex(h, 32, hex);
    int groups = (DISPLAY_COLS + 1) / 9;
    if (groups < 1) {
        groups = 1;
    }
    for (int g = 0; g < 8; g += groups) {
        char line[80];
        size_t n = 0;
        for (int k = g; k < g + groups && k < 8; k++) {
            n += (size_t)snprintf(line + n, sizeof(line) - n, "%s%.8s", k > g ? " " : "", hex + 8 * k);
        }
        add_line(color, "%s", line);
    }
}

static void add_package(const gno_tx_t *tx)
{
    if (tx->pkg_type.len) {
        add_line(FG, "Type: %.*s", (int)tx->pkg_type.len, tx->pkg_type.p);
    }
    add_line(FG, "Files: %u, %u bytes", (unsigned)tx->nfiles, (unsigned)tx->pkg_bytes);
    for (size_t i = 0; i < tx->nfiles; i++) {
        add_wrapped(DISPLAY_YELLOW, tx->files[i].name.p, tx->files[i].name.len);
        add_line(DISPLAY_GREY, " %u bytes", (unsigned)tx->files[i].size);
    }
    add_line(FG, "Package SHA-256:");
    add_hash(DISPLAY_CYAN, tx->pkg_sha256);
    add_line(DISPLAY_GREY, "Check on your computer:");
    add_line(DISPLAY_GREY, "sha256sum <files");
    add_line(DISPLAY_GREY, " by name> | sha256sum");
}

static void build_tx_lines(const gno_tx_t *tx, const uint8_t digest[32], bool wallet)
{
    lines_reset();
    if (tx->type == GNO_MSG_RUN) {
        add_line(DISPLAY_CYAN, "RUN (vm.MsgRun)");
        add_line(DISPLAY_AMBER, "Code runs as you and");
        add_line(DISPLAY_AMBER, "may call any realm.");
        if (tx->max_send_ugnot) {
            add_amount("It may send out:", tx->max_send_ugnot);
        } else {
            add_line(FG, "It may send out:");
            add_line(DISPLAY_YELLOW, " nothing");
        }
        if (tx->send_ugnot) {
            add_amount("Send to script:", tx->send_ugnot);
        } else {
            add_line(FG, "Send to script: none");
        }
        if (tx->max_deposit_ugnot) {
            add_amount("Max storage deposit:", tx->max_deposit_ugnot);
        } else {
            add_line(FG, "Max deposit: default");
        }
        add_package(tx);
    } else if (tx->type == GNO_MSG_ADDPKG) {
        add_line(DISPLAY_CYAN, "ADD PACKAGE");
        add_line(FG, "Path:");
        add_wrapped(DISPLAY_YELLOW, tx->pkg_path.p, tx->pkg_path.len);
        add_line(FG, "Name:");
        add_wrapped(DISPLAY_YELLOW, tx->pkg_name.p, tx->pkg_name.len);
        if (tx->pkg_path.len > 11 && tx->pkg_path.p[9] == 'r') {
            add_line(DISPLAY_AMBER, "Realm init() runs");
            add_line(DISPLAY_AMBER, "as you.");
        }
        if (tx->send_ugnot) {
            add_amount("Send to package:", tx->send_ugnot);
        } else {
            add_line(FG, "Send to package: none");
        }
        if (tx->max_deposit_ugnot) {
            add_amount("Max storage deposit:", tx->max_deposit_ugnot);
        } else {
            add_line(DISPLAY_AMBER, "Max deposit: no limit");
        }
        add_package(tx);
    } else if (tx->type == GNO_MSG_SEND) {
        add_line(DISPLAY_CYAN, "SEND (bank.MsgSend)");
        add_line(FG, "To:");
        add_wrapped(DISPLAY_YELLOW, tx->to.p, tx->to.len);
        add_amount("Amount:", tx->amount_ugnot);
    } else {
        add_line(DISPLAY_CYAN, "CALL (vm.MsgCall)");
        add_line(FG, "Realm:");
        add_wrapped(DISPLAY_YELLOW, tx->pkg_path.p, tx->pkg_path.len);
        add_line(FG, "Function:");
        add_wrapped(DISPLAY_YELLOW, tx->func.p, tx->func.len);
        add_line(FG, "Arguments: %u", (unsigned)tx->nargs);
        for (size_t i = 0; i < tx->nargs; i++) {
            add_line(DISPLAY_GREY, "#%u (%u chars)", (unsigned)(i + 1), (unsigned)tx->args[i].len);
            add_wrapped(DISPLAY_YELLOW, tx->args[i].p, tx->args[i].len);
        }
        if (tx->send_ugnot) {
            add_amount("Send to realm:", tx->send_ugnot);
        } else {
            add_line(FG, "Send to realm: none");
        }
        if (tx->max_deposit_ugnot) {
            add_amount("Max storage deposit:", tx->max_deposit_ugnot);
        } else {
            add_line(FG, "Max deposit: default");
        }
    }
    add_amount("Fee:", tx->fee_ugnot);
    add_line(FG, "Gas limit:");
    add_line(DISPLAY_YELLOW, " %" PRIu64, tx->gas_wanted);
    add_line(FG, "Memo (%u chars):", (unsigned)tx->memo.len);
    if (tx->memo.len) {
        add_wrapped(DISPLAY_YELLOW, tx->memo.p, tx->memo.len);
    } else {
        add_line(DISPLAY_GREY, "(none)");
    }
    add_line(FG, "Chain:");
    add_wrapped(DISPLAY_YELLOW, tx->chain_id.p, tx->chain_id.len);
    add_line(FG, "Account #  Sequence:");
    add_line(DISPLAY_GREY, "%" PRIu64 " / %" PRIu64, tx->account_number, tx->sequence);
    add_line(FG, "From: %s", wallet ? "wallet (24 words)" : "device key");
    add_line(FG, "Payload fingerprint:");
    add_line(DISPLAY_CYAN, "%02X%02X%02X%02X %02X%02X%02X%02X", digest[0], digest[1], digest[2], digest[3],
             digest[4], digest[5], digest[6], digest[7]);
}

static void handle_sign(void)
{
    uint8_t digest[32];
    gno_sha256(s_req, s_req_len, digest);
    if (!st.have_tx && !st.have_wallet) {
        reject("no signing key", NULL);
        return;
    }
    static gno_tx_t tx;   // ~2.7 KB with the package file table: not on the main task stack
    size_t off = 0;
    gno_tx_err_t perr = gno_tx_parse(s_req, s_req_len, &tx, &off);
    if (perr != GNO_TX_OK) {
        char why[48];
        snprintf(why, sizeof(why), "parse %s at %u", gno_tx_err_name(perr), (unsigned)off);
        reject(why, digest);
        return;
    }
    gno_str_t signer = tx.type == GNO_MSG_SEND ? tx.from : tx.type == GNO_MSG_ADDPKG ? tx.creator : tx.caller;
    if (!chain_allowed(tx.chain_id)) {
        reject("chain not allowed", digest);
        return;
    }
    // The signer field picks the key: the recovery-phrase wallet key or the SE-generated device
    // key. Their addresses differ, so the choice is never ambiguous.
    bool wallet;
    if (st.have_wallet && str_eq(signer, st.wallet_address)) {
        wallet = true;
    } else if (st.have_tx && str_eq(signer, st.tx_address)) {
        wallet = false;
    } else {
        reject("signer is not this device", digest);
        return;
    }
    const uint8_t *key_pub65 = wallet ? st.wallet_pub65 : st.tx_pub65;
    const uint8_t *key_pub33 = wallet ? st.wallet_pub33 : st.tx_pub33;
    const char *key_address = wallet ? st.wallet_address : st.tx_address;
    if (tx.fee_ugnot > (uint64_t)CONFIG_EGEKEY_TX_MAX_FEE_UGNOT || tx.gas_wanted > (uint64_t)CONFIG_EGEKEY_TX_MAX_GAS) {
        reject("fee or gas above limit", digest);
        return;
    }
    // After the checks, so a request the device would refuse anyway never asks for the PIN.
    if (!require_unlock("to sign")) {
        reject("locked", digest);
        return;
    }

    char fp[24];
    snprintf(fp, sizeof(fp), "%02X%02X%02X%02X %02X%02X%02X%02X", digest[0], digest[1], digest[2], digest[3],
             digest[4], digest[5], digest[6], digest[7]);
    if (tx.type == GNO_MSG_RUN || tx.type == GNO_MSG_ADDPKG) {
        char ph[65];
        gno_hex(tx.pkg_sha256, 32, ph);
        printf("EGEKEY_PENDING {\"fingerprint\":\"%s\",\"bytes\":%u,\"files\":%u,\"pkg_bytes\":%u,"
               "\"pkg_sha256\":\"%s\"}\n",
               fp, (unsigned)s_req_len, (unsigned)tx.nfiles, (unsigned)tx.pkg_bytes, ph);
    } else {
        printf("EGEKEY_PENDING {\"fingerprint\":\"%s\",\"bytes\":%u}\n", fp, (unsigned)s_req_len);
    }
    fflush(stdout);

    build_tx_lines(&tx, digest, wallet);
    static const char *const TITLE[] = {"Sign SEND", "Sign CALL", "Sign RUN", "Sign ADDPKG"};
    confirm_t c = confirm(TITLE[tx.type]);
    if (c != CONFIRM_APPROVED) {
        reject(c == CONFIRM_TIMEOUT ? "timeout" : c == CONFIRM_TOO_LONG ? "too long to display" : "rejected by user",
               digest);
        return;
    }

    // The bytes must still be the ones shown.
    uint8_t again[32];
    gno_sha256(s_req, s_req_len, again);
    if (memcmp(again, digest, 32) != 0) {
        reject("payload changed", digest);
        return;
    }
    display_clear(BG);
    display_line(0, "Signing in SE...", DISPLAY_WHITE, DISPLAY_BLUE);
    board_led(BOARD_LED_BUSY);
    uint8_t der[80], rs[64];
    size_t der_len = sizeof(der);
    int64_t t0 = esp_timer_get_time();
    esp_err_t err = wallet ? egekey_se_wallet_sign_digest(st.tx_userid, digest, der, &der_len)
                           : egekey_se_tx_sign_digest(st.tx_userid, digest, der, &der_len);
    uint32_t ms = (uint32_t)((esp_timer_get_time() - t0) / 1000);
    if (err != ESP_OK) {
        printf("EGEKEY_FAIL {\"stage\":\"tx_sign\",\"err\":\"%s\"}\n", esp_err_to_name(err));
        tx_result(false, "SE SIGN FAILED", digest);
        return;
    }
    bool low_s = false;
    if (!gno_der_to_rs(der, der_len, rs) || ((low_s = gno_rs_normalize_low_s(rs)), !gno_rs_is_canonical(rs)) ||
        !gno_verify_digest(key_pub65, digest, rs)) {
        printf("EGEKEY_FAIL {\"stage\":\"tx_verify\"}\n");
        tx_result(false, "VERIFY FAILED", digest);
        return;
    }
    char dh[65], rh[129], derh[161], pub[67];
    gno_hex(digest, 32, dh);
    gno_hex(rs, 64, rh);
    gno_hex(der, der_len, derh);
    gno_hex(key_pub33, 33, pub);
    printf("EGEKEY_SIGNED {\"payload_sha256\":\"%s\",\"key\":\"%s\",\"pubkey\":\"%s\",\"address\":\"%s\",\"sig_rs\":\"%s\","
           "\"sig_der\":\"%s\",\"low_s_normalized\":%s,\"sign_ms\":%" PRIu32 "}\n",
           dh, wallet ? "wallet" : "tx", pub, key_address, rh, derh, low_s ? "true" : "false", ms);
    fflush(stdout);
    ESP_LOGI(TAG, "transaction %s signed in %" PRIu32 " ms", fp, ms);
    tx_result(true, "SIGNED", digest);
}

static void handle_provision(void)
{
    if (st.se_err != ESP_OK) {
        printf("EGEKEY_TXPROVISION {\"ok\":false,\"err\":\"no secure element\"}\n");
        return;
    }
    if (st.have_tx) {
        print_txinfo();
        return;
    }
    if (st.tx_state == EGEKEY_TX_CONFLICT || (st.tx_state != EGEKEY_TX_NONE && !st.tx_secret)) {
        printf("EGEKEY_TXPROVISION {\"ok\":false,\"err\":\"state %s: nothing changed\"}\n", tx_state_name());
        return;
    }
    if (!require_unlock("tx key")) {   // before the lines: the PIN screens reuse them
        printf("EGEKEY_TXPROVISION {\"ok\":false,\"err\":\"locked\"}\n");
        return;
    }
    lines_reset();
    add_line(DISPLAY_CYAN, "Create the tx key?");
    add_line(FG, "New objects in SE:");
    add_line(DISPLAY_YELLOW, " 0x%08" PRIX32 " key", EGEKEY_SE_TX_KEY_ID);
    add_line(DISPLAY_YELLOW, " 0x%08" PRIX32 " UserID", EGEKEY_SE_TX_AUTH_ID);
    add_line(FG, "secp256k1, made in");
    add_line(FG, "the SE, not");
    add_line(FG, "exportable. Signs");
    add_line(FG, "only in a UserID");
    add_line(FG, "session.");
    add_line(DISPLAY_GREY, "Other objects are");
    add_line(DISPLAY_GREY, "not touched.");
    printf("EGEKEY_PENDING {\"confirm\":\"txprovision\"}\n");
    fflush(stdout);
    confirm_t c = confirm("Provision");
    if (c != CONFIRM_APPROVED) {
        printf("EGEKEY_TXPROVISION {\"ok\":false,\"err\":\"not approved\"}\n");
        board_led(BOARD_LED_FAIL);
        return;
    }
    display_clear(BG);
    display_line(0, "Provisioning...", DISPLAY_WHITE, DISPLAY_BLUE);
    board_led(BOARD_LED_BUSY);
    esp_err_t err = tx_secret_create(st.tx_userid);
    if (err == ESP_OK) {
        st.tx_secret = true;
        err = egekey_se_tx_provision(st.tx_userid);
    }
    if (err == ESP_OK) {
        setup_tx_key();
    }
    egekey_se_list_objects(NULL, 0, &st.se.object_count, &(bool){false});
    printf("EGEKEY_TXPROVISION {\"ok\":%s,\"err\":\"%s\"}\n", st.have_tx ? "true" : "false",
           err == ESP_OK ? "" : esp_err_to_name(err));
    print_txinfo();
    board_led(st.have_tx ? BOARD_LED_OK : BOARD_LED_FAIL);
}

#if CONFIG_EGEKEY_DEV_TOOLS
static void handle_probe(void)
{
    if (!st.have_tx) {
        printf("EGEKEY_TXPROBE {\"ok\":false,\"err\":\"no transaction key\"}\n");
        return;
    }
    egekey_tx_probe_t p;
    esp_err_t err = egekey_se_tx_probe(st.tx_userid, &p);
    printf("EGEKEY_TXPROBE {\"ok\":%s,\"default_sign_refused\":%s,\"default_sign_sw\":\"%04x\","
           "\"wrong_userid_refused\":%s,\"wrong_userid_sw\":\"%04x\",\"right_userid_ok\":%s,"
           "\"right_userid_sw\":\"%04x\"}\n",
           err == ESP_OK && p.default_sign_refused && p.wrong_userid_refused && p.right_userid_ok ? "true" : "false",
           p.default_sign_refused ? "true" : "false", p.default_sign_sw, p.wrong_userid_refused ? "true" : "false",
           p.wrong_userid_sw, p.right_userid_ok ? "true" : "false", p.right_userid_sw);
    fflush(stdout);
}
#endif

#if CONFIG_EGEKEY_DEV_TOOLS
// BIP39/BIP32 self test on the device. The entropy is the public all-zero test value ("abandon
// ... art"); nothing secret is made, shown or stored, and the SE is not used. The expected
// address comes from gnokey's derivation (gnoverify -hdvectors, first vector).
static void handle_hdtest(void)
{
    static const uint8_t zero[GNO_BIP39_ENTROPY_LEN] = {0};
    static const char expected[] = "g1r5v5srda7xfth3hn2s26txvrcrntldjughmckm";
    uint8_t priv[32], pub65[65], pub33[33];
    char addr[GNO_ADDR_MAX] = "";
    int64_t t0 = esp_timer_get_time();
    bool ok = gno_hd_derive(zero, "", 0, 0, priv);
    uint32_t derive_ms = (uint32_t)((esp_timer_get_time() - t0) / 1000);
    ok = ok && gno_hd_pubkey(priv, pub65) && gno_pubkey_compress(pub65, pub33) &&
         gno_address_from_pubkey(pub33, addr, sizeof(addr));
    memset(priv, 0, sizeof(priv));
    printf("EGEKEY_HDTEST {\"ok\":%s,\"address\":\"%s\",\"expected\":\"%s\",\"derive_ms\":%" PRIu32 "}\n",
           ok && strcmp(addr, expected) == 0 ? "true" : "false", addr, expected, derive_ms);
    fflush(stdout);
}
#endif

// ---- recovery phrase onboarding ----
// Makes a 24-word phrase from the SE TRNG XOR the ESP32 RNG, shows it on the display only,
// checks three words and derives the account-0 key (m/44'/118'/0'/0/0). `seedcreate` then
// imports the key into the SE and keeps the entropy there (both UserID-protected, after an
// on-device approval); the development-only `seeddemo` stores nothing. The words never leave
// the display (not printed, not logged); every secret buffer is wiped at the end.
#define SEED_TIMEOUT_S 300
#define SEED_CHECKS 3
#define SEED_CHOICES 4

typedef enum { SEED_NEXT, SEED_HOLD, SEED_CANCEL, SEED_TIMEOUT } seed_input_t;

// Next button input for a screen shown at `shown`; presses of either button that began earlier are ignored.
static seed_input_t seed_wait(int64_t deadline, int64_t shown)
{
    for (;;) {
        int64_t left = deadline - esp_timer_get_time();
        if (left <= 0) {
            return SEED_TIMEOUT;
        }
        event_t ev;
        if (xQueueReceive(s_events, &ev, pdMS_TO_TICKS(left / 1000 + 1)) != pdTRUE) {
            continue;
        }
        if (ev.type != EV_USER && ev.type != EV_REJECT) {
            busy_event(&ev);
            continue;
        }
        if (ev.down_us < shown) {
            continue; // pressed before this screen was drawn (either button)
        }
        if (ev.type == EV_REJECT) {
            return SEED_CANCEL;
        }
        return ev.held_ms >= 1000 ? SEED_HOLD : SEED_NEXT;
    }
}

// Header, body from s_lines, and two control rows.
static int64_t seed_draw(const char *title, const char *ctl1, const char *ctl2)
{
    display_clear(BG);
    display_linef(0, DISPLAY_WHITE, DISPLAY_BLUE, "%s", title);
    draw_lines(0, DISPLAY_ROWS - 3, 1);
    display_line(DISPLAY_ROWS - 2, ctl1, DISPLAY_GREY, BG);
    display_line(DISPLAY_ROWS - 1, ctl2, DISPLAY_RED, BG);
    return esp_timer_get_time();
}

// Words per page: the largest divisor of 24 that fits between the header and the controls.
static int seed_words_per_page(void)
{
    static const int div[] = {24, 12, 8, 6, 4, 3, 2, 1};
    for (size_t i = 0; i < sizeof(div) / sizeof(div[0]); i++) {
        if (div[i] <= DISPLAY_ROWS - 3) {
            return div[i];
        }
    }
    return 1;
}

static seed_input_t seed_show_words(const uint16_t idx[GNO_BIP39_WORDS], int64_t deadline, const char *quit)
{
    const int wpp = seed_words_per_page(), pages = GNO_BIP39_WORDS / wpp;
    char title[32], ctl[32];
    for (int page = 0;;) {
        lines_reset();
        for (int i = page * wpp; i < (page + 1) * wpp; i++) {
            add_line(DISPLAY_YELLOW, "%2d %s", i + 1, gno_bip39_word(idx[i]));
        }
        bool last = page == pages - 1;
        snprintf(title, sizeof(title), "Words %d-%d", page * wpp + 1, (page + 1) * wpp);
        snprintf(ctl, sizeof(ctl), last ? "Hold %s: done" : "%s: next page", BOARD_BTN_USER_NAME);
        seed_input_t in = seed_wait(deadline, seed_draw(title, ctl, quit));
        if (in == SEED_CANCEL || in == SEED_TIMEOUT || (in == SEED_HOLD && last)) {
            return in;
        }
        if (in == SEED_NEXT) {
            page = (page + 1) % pages;
        }
    }
}

// Asks for the word at `pos` among SEED_CHOICES distinct words. Returns SEED_HOLD if the right
// word was picked, SEED_NEXT if a wrong one was picked.
static seed_input_t seed_check_word(const uint16_t idx[GNO_BIP39_WORDS], int pos, int64_t deadline, const char *quit)
{
    uint16_t opt[SEED_CHOICES];
    int right = (int)(esp_random() % SEED_CHOICES);
    for (int i = 0; i < SEED_CHOICES; i++) {
        bool dup;
        do {
            opt[i] = i == right ? idx[pos] : (uint16_t)(esp_random() % 2048);
            dup = i != right && opt[i] == idx[pos];
            for (int j = 0; j < i; j++) {
                dup |= opt[j] == opt[i];
            }
        } while (dup);
    }
    char title[32], ctl[32];
    snprintf(title, sizeof(title), "Word #%d ?", pos + 1);
    snprintf(ctl, sizeof(ctl), "Hold %s: pick", BOARD_BTN_USER_NAME);
    for (int cur = 0;;) {
        lines_reset();
        for (int i = 0; i < SEED_CHOICES; i++) {
            if (i == cur) {
                char t[DISPLAY_COLS + 1];
                snprintf(t, sizeof(t), "> %s", gno_bip39_word(opt[i]));
                add_bar(DISPLAY_CYAN, t);
            } else {
                add_line(FG, "  %s", gno_bip39_word(opt[i]));
            }
        }
        seed_input_t in = seed_wait(deadline, seed_draw(title, ctl, quit));
        if (in == SEED_NEXT) {
            cur = (cur + 1) % SEED_CHOICES;
        } else if (in == SEED_HOLD) {
            bool ok = cur == right;
            memset(opt, 0, sizeof(opt));
            return ok ? SEED_HOLD : SEED_NEXT;
        } else {
            memset(opt, 0, sizeof(opt));
            return in;
        }
    }
}

// ---- PIN ----
#define PIN_ENTRY_TIMEOUT_S 120

static void print_pin(void)
{
    printf("EGEKEY_PIN {\"set\":%s,\"locked\":%s,\"blocked\":%s,\"fails\":%" PRIu32
           ",\"max_fails\":%d,\"autolock_s\":%d}\n",
           st.pin_set ? "true" : "false", st.pin_set && st.locked ? "true" : "false", st.blocked ? "true" : "false",
           st.pin_set ? pin_fails() : 0, PIN_MAX_FAILS, CONFIG_EGEKEY_AUTOLOCK_S);
    fflush(stdout);
}

typedef enum { PINUI_DONE, PINUI_CANCEL, PINUI_TIMEOUT } pinui_t;

// PIN_LEN digits with two buttons. Each digit starts at a random value, so the number of presses
// tells an onlooker nothing. USER short = next value, USER hold 1 s = take it, REJECT = back one
// digit (cancel on the first). Entered digits show as '*'.
static pinui_t pin_entry(const char *title, const char *hint, uint8_t digits[PIN_LEN])
{
    const int64_t deadline = esp_timer_get_time() + (int64_t)PIN_ENTRY_TIMEOUT_S * 1000000;
    char ctl[32], back[32];
    snprintf(ctl, sizeof(ctl), "%s +1, hold: ok", BOARD_BTN_USER_NAME);
    snprintf(back, sizeof(back), "%s: back", BOARD_BTN_REJECT_NAME);
    int n = 0;
    uint8_t cur = (uint8_t)(esp_random() % 10);
    for (;;) {
        char shown[2 * PIN_LEN + 1];
        for (int i = 0; i < PIN_LEN; i++) {
            shown[2 * i] = i < n ? '*' : i == n ? (char)('0' + cur) : '_';
            shown[2 * i + 1] = ' ';
        }
        shown[2 * PIN_LEN - 1] = '\0';
        lines_reset();
        add_line(FG, "%s", hint);
        add_line(DISPLAY_YELLOW, "%s", shown);
        seed_input_t in = seed_wait(deadline, seed_draw(title, ctl, back));
        if (in == SEED_NEXT) {
            cur = (uint8_t)((cur + 1) % 10);
        } else if (in == SEED_HOLD) {
            digits[n++] = cur;
            if (n == PIN_LEN) {
                cur = 0;
                memset(s_lines, 0, sizeof(s_lines));
                lines_reset();
                return PINUI_DONE;
            }
            cur = (uint8_t)(esp_random() % 10);
        } else if (in == SEED_CANCEL && n > 0) {
            digits[--n] = 0;
            cur = (uint8_t)(esp_random() % 10);
        } else {
            memset(digits, 0, PIN_LEN);
            memset(s_lines, 0, sizeof(s_lines));
            lines_reset();
            return in == SEED_TIMEOUT ? PINUI_TIMEOUT : PINUI_CANCEL;
        }
    }
}

static void pin_message(const char *title, uint16_t color, const char *l1, const char *l2)
{
    char ctl[32];
    snprintf(ctl, sizeof(ctl), "%s: ok", BOARD_BTN_USER_NAME);
    lines_reset();
    add_line(color, "%s", l1);
    if (l2) {
        add_line(FG, "%s", l2);
    }
    seed_wait(esp_timer_get_time() + 30 * 1000000LL, seed_draw(title, ctl, ""));
}

// Ten wrong PINs in a row block the device (owner, 2026-12-13). The blocked flag is written
// first, then the UserID value in NVS is erased, so neither the wallet key nor the transaction
// key can sign again and the seed cannot be read. The flag is never cleared and the erase is
// repeated at every boot, so a power cut between the two steps changes nothing. The SE objects
// themselves are left untouched. The 24 words still open the wallet in another wallet app.
static void pin_block(bool announce)
{
    esp_err_t berr = pin_set_blocked();
    nvs_handle_t h;
    esp_err_t err = nvs_open(TX_NVS_NS, NVS_READWRITE, &h);
    if (err == ESP_OK) {
        err = nvs_erase_key(h, "userid");
        if (err == ESP_OK || err == ESP_ERR_NVS_NOT_FOUND) {
            err = nvs_commit(h);
        }
        nvs_close(h);
    }
    memset(st.tx_userid, 0, sizeof(st.tx_userid));
    st.tx_secret = false;
    st.have_tx = false;
    st.have_wallet = false;
    st.blocked = true;
    st.locked = true;
    if (!announce) {
        return;
    }
    printf("EGEKEY_BLOCKED {\"reason\":\"%d wrong PINs\",\"flag_written\":%s,\"userid_erased\":%s}\n",
           PIN_MAX_FAILS, berr == ESP_OK ? "true" : "false", err == ESP_OK ? "true" : "false");
    fflush(stdout);
    ESP_LOGW(TAG, "%d wrong PINs: device blocked", PIN_MAX_FAILS);
    board_led(BOARD_LED_FAIL);
    pin_message("BLOCKED", DISPLAY_RED, "10 wrong PINs.", "Keys disabled.");
}

// Asks for the PIN until it is right, cancelled or the tenth wrong entry wipes the device.
static bool pin_unlock(const char *why)
{
    uint8_t d[PIN_LEN];
    for (;;) {
        if (pin_fails() >= PIN_MAX_FAILS) {
            pin_block(true); // the tenth wrong entry was counted but power was cut before the block
            return false;
        }
        char hint[32];
        snprintf(hint, sizeof(hint), "PIN %s", why);
        if (pin_entry("Enter PIN", hint, d) != PINUI_DONE) {
            return false;
        }
        display_clear(BG);
        display_line(0, "Checking PIN...", DISPLAY_WHITE, DISPLAY_BLUE);
        uint32_t fails = 0;
        pin_result_t r = pin_check(d, &fails);
        memset(d, 0, sizeof(d));
        if (r == PIN_OK) {
            st.locked = false;
            st.last_input_us = esp_timer_get_time();
            print_pin();
            return true;
        }
        if (r == PIN_ERROR) {
            pin_message("PIN error", DISPLAY_RED, "Cannot check PIN.", NULL);
            return false;
        }
        printf("EGEKEY_PIN_WRONG {\"fails\":%" PRIu32 ",\"max_fails\":%d}\n", fails, PIN_MAX_FAILS);
        fflush(stdout);
        if (fails >= PIN_MAX_FAILS) {
            pin_block(true);
            return false;
        }
        char left[32];
        snprintf(left, sizeof(left), "%" PRIu32 " tries left.", PIN_MAX_FAILS - fails);
        pin_message("Wrong PIN", DISPLAY_RED, "Wrong PIN.", left);
    }
}

// New PIN, entered twice.
static bool pin_create(void)
{
    uint8_t a[PIN_LEN], b[PIN_LEN];
    for (;;) {
        if (pin_entry("New PIN", "Choose 6 digits", a) != PINUI_DONE) {
            return false;
        }
        if (pin_entry("Repeat PIN", "Same 6 digits", b) != PINUI_DONE) {
            memset(a, 0, sizeof(a));
            return false;
        }
        bool same = memcmp(a, b, PIN_LEN) == 0;
        memset(b, 0, sizeof(b));
        if (!same) {
            memset(a, 0, sizeof(a));
            pin_message("New PIN", DISPLAY_RED, "PINs differ.", "Try again.");
            continue;
        }
        display_clear(BG);
        display_line(0, "Saving PIN...", DISPLAY_WHITE, DISPLAY_BLUE);
        esp_err_t err = pin_store(a);
        memset(a, 0, sizeof(a));
        if (err != ESP_OK) {
            pin_message("PIN error", DISPLAY_RED, "Cannot save PIN.", esp_err_to_name(err));
            return false;
        }
        st.pin_set = true;
        st.locked = false;
        st.last_input_us = esp_timer_get_time();
        print_pin();
        return true;
    }
}

// Gate for every key operation: sets a PIN first if there is none, else asks for it if locked.
// Locks once CONFIG_EGEKEY_AUTOLOCK_S have passed since the last button press. Called before every
// key operation and on every pass of the main loop, so a host that keeps the event queue busy
// cannot keep the device unlocked.
static void autolock_check(void)
{
    if (st.pin_set && !st.locked &&
        esp_timer_get_time() >= st.last_input_us + (int64_t)CONFIG_EGEKEY_AUTOLOCK_S * 1000000) {
        st.locked = true;
        print_pin();
    }
}

static bool require_unlock(const char *why)
{
    if (!st.nvs_ok) {
        return false;
    }
    flush_events();
    autolock_check();
    if (st.blocked) {
        pin_message("BLOCKED", DISPLAY_RED, "10 wrong PINs.", "Keys disabled.");
        return false;
    }
    board_led(BOARD_LED_WAIT);
    if (!st.pin_set) {
        pin_message("Set a PIN", DISPLAY_AMBER, "A PIN protects", "the keys.");
        return pin_create();
    }
    return !st.locked || pin_unlock(why);
}

static void handle_pinset(void)
{
    flush_events();
    bool ok = !st.blocked && (st.pin_set ? pin_unlock("to change") && pin_create() : pin_create());
    printf("EGEKEY_PINSET {\"ok\":%s}\n", ok ? "true" : "false");
    print_pin();
}

static void setup_wallet(void)
{
    st.have_wallet = false;
    if (st.se_err != ESP_OK || egekey_se_wallet_state(&st.wallet_state) != ESP_OK) {
        st.wallet_state = EGEKEY_WALLET_CONFLICT;
        return;
    }
    if (st.wallet_state != EGEKEY_WALLET_READY || !st.tx_secret) {
        return;   // without the UserID value in NVS the key cannot sign (e.g. after a PIN wipe)
    }
    if (egekey_se_wallet_pubkey(st.wallet_pub65) != ESP_OK || !gno_pubkey_compress(st.wallet_pub65, st.wallet_pub33) ||
        !gno_address_from_pubkey(st.wallet_pub33, st.wallet_address, sizeof(st.wallet_address))) {
        ESP_LOGE(TAG, "wallet key not usable");
        return;
    }
    st.have_wallet = true;
    ESP_LOGI(TAG, "wallet ready, address %s", st.wallet_address);
}

static void print_wallet(void)
{
    char pub33[67] = "";
    if (st.have_wallet) {
        gno_hex(st.wallet_pub33, 33, pub33);
    }
    printf("EGEKEY_WALLET {\"state\":\"%s\",\"key_id\":\"%08" PRIx32 "\",\"seed_id\":\"%08" PRIx32 "\","
           "\"auth_id\":\"%08" PRIx32 "\",\"path\":\"m/44'/118'/0'/0/0\",\"pubkey\":\"%s\",\"address\":\"%s\"}\n",
           wallet_state_name(), EGEKEY_SE_WALLET_KEY_ID, EGEKEY_SE_SEED_ID, EGEKEY_SE_TX_AUTH_ID, pub33,
           st.have_wallet ? st.wallet_address : "");
    fflush(stdout);
}

#if CONFIG_EGEKEY_DEV_TOOLS
static void handle_wallet_delete(void)
{
    if (st.se_err != ESP_OK || st.wallet_state == EGEKEY_WALLET_NONE || st.wallet_state == EGEKEY_WALLET_CONFLICT) {
        printf("EGEKEY_WALLETDELETE {\"ok\":false,\"err\":\"wallet %s: nothing changed\"}\n", wallet_state_name());
        fflush(stdout);
        return;
    }
    if (!require_unlock("delete wallet")) {   // before the lines: the PIN screens reuse them
        printf("EGEKEY_WALLETDELETE {\"ok\":false,\"err\":\"locked\"}\n");
        fflush(stdout);
        return;
    }
    lines_reset();
    add_line(DISPLAY_RED, "Delete the wallet?");
    if (st.have_wallet) {
        add_wrapped(DISPLAY_YELLOW, st.wallet_address, strlen(st.wallet_address));
    }
    add_line(FG, "Removes from SE:");
    add_line(DISPLAY_YELLOW, " 0x%08" PRIX32 " key", EGEKEY_SE_WALLET_KEY_ID);
    add_line(DISPLAY_YELLOW, " 0x%08" PRIX32 " seed", EGEKEY_SE_SEED_ID);
    if (st.tx_state != EGEKEY_TX_READY) {
        add_line(DISPLAY_YELLOW, " 0x%08" PRIX32 " UserID", EGEKEY_SE_TX_AUTH_ID);
    }
    add_line(DISPLAY_AMBER, "Only the 24 words");
    add_line(DISPLAY_AMBER, "can restore it.");
    printf("EGEKEY_PENDING {\"confirm\":\"walletdelete\"}\n");
    fflush(stdout);
    confirm_t c = confirm("Delete wallet");
    egekey_wallet_delete_t r = {0};
    esp_err_t err = c == CONFIRM_APPROVED ? egekey_se_wallet_delete(&r) : ESP_ERR_INVALID_STATE;
    egekey_se_tx_state(&st.tx_state);
    setup_wallet();
    egekey_se_list_objects(NULL, 0, &st.se.object_count, &(bool){false});
    printf("EGEKEY_WALLETDELETE {\"ok\":%s,\"err\":\"%s\",\"key\":\"%04X\",\"seed\":\"%04X\",\"userid\":\"%04X\","
           "\"objects\":%u}\n",
           err == ESP_OK && st.wallet_state == EGEKEY_WALLET_NONE ? "true" : "false",
           c != CONFIRM_APPROVED ? "not approved" : err == ESP_OK ? "" : esp_err_to_name(err), r.key_sw, r.seed_sw,
           r.userid_sw, (unsigned)st.se.object_count);
    print_wallet();
    board_led(err == ESP_OK ? BOARD_LED_OK : BOARD_LED_FAIL);
}
#endif

// store = false: dry run (development tools), nothing is kept.
// store = true: after an on-device approval, the key and the entropy go into the SE.
// import != NULL (development tools, store only): the entropy of an existing phrase, received
// over USB; no words are shown or checked, the rest (derive, approve, store, checks) is the same.
static void handle_seed(bool store, const uint8_t *import)
{
    const char *tag = import ? "EGEKEY_SEEDIMPORT" : store ? "EGEKEY_SEEDCREATE" : "EGEKEY_SEEDDEMO";
    if (store && (st.se_err != ESP_OK || st.wallet_state != EGEKEY_WALLET_NONE ||
                  st.tx_state == EGEKEY_TX_CONFLICT || (st.tx_state != EGEKEY_TX_NONE && !st.tx_secret))) {
        printf("%s {\"ok\":false,\"err\":\"wallet %s, tx %s: nothing changed\"}\n", tag, wallet_state_name(),
               tx_state_name());
        fflush(stdout);
        return;
    }
    if (store && !require_unlock("new wallet")) {
        printf("%s {\"ok\":false,\"err\":\"locked\"}\n", tag);
        fflush(stdout);
        return;
    }
    const int64_t deadline = esp_timer_get_time() + (int64_t)SEED_TIMEOUT_S * 1000000;
    char quit[32], ctl[32];
    snprintf(quit, sizeof(quit), "%s: cancel", BOARD_BTN_REJECT_NAME);
    const char *result = "cancelled";
    char addr[GNO_ADDR_MAX] = "";
    uint8_t ent[GNO_BIP39_ENTROPY_LEN], se_rnd[GNO_BIP39_ENTROPY_LEN], priv[32], pub65[65], pub33[33];
    uint16_t idx[GNO_BIP39_WORDS];
    egekey_wallet_check_t check = {0};
    esp_err_t store_err = ESP_OK;
    bool stored = false;
    flush_events();
    board_led(BOARD_LED_WAIT);

    lines_reset();
    if (import) {
        add_bar(DISPLAY_RED, "IMPORT WALLET");
        add_line(FG, "24 words sent by");
        add_line(FG, "the computer.");
        add_line(DISPLAY_AMBER, "Not made here:");
        add_line(DISPLAY_AMBER, "dev board only.");
    } else if (store) {
        add_bar(DISPLAY_CYAN, "NEW WALLET");
        add_line(FG, "Write the 24");
        add_line(FG, "words on paper.");
        add_line(DISPLAY_AMBER, "Show nobody.");
#if CONFIG_EGEKEY_DEV_TOOLS
        add_line(DISPLAY_RED, "Dev board: test");
#endif
    } else {
        add_bar(DISPLAY_RED, "TEST ONLY");
        add_line(FG, "Shows 24 words,");
        add_line(FG, "stores nothing.");
        add_line(DISPLAY_AMBER, "Never fund it.");
    }
    snprintf(ctl, sizeof(ctl), "%s: start", BOARD_BTN_USER_NAME);
    seed_input_t in = seed_wait(deadline, seed_draw("Recovery phrase", ctl, quit));
    if (in != SEED_NEXT && in != SEED_HOLD) {
        result = in == SEED_TIMEOUT ? "timeout" : "cancelled";
        goto out;
    }
    if (import) {
        memcpy(ent, import, sizeof(ent));
        goto derive;
    }

    // Entropy: ESP32 RNG (with the SAR ADC entropy source on) XOR the SE TRNG. No SE, no phrase.
    bootloader_random_enable();
    esp_fill_random(ent, sizeof(ent));
    bootloader_random_disable();
    if (st.se_err != ESP_OK || egekey_se_random(se_rnd, sizeof(se_rnd)) != ESP_OK) {
        result = "se_random_failed";
        goto out;
    }
    for (size_t i = 0; i < sizeof(ent); i++) {
        ent[i] ^= se_rnd[i];
    }
    gno_bip39_indices(ent, idx);

    for (;;) {
        in = seed_show_words(idx, deadline, quit);
        if (in != SEED_HOLD) {
            break;
        }
        // Three distinct positions, asked in random order.
        int pos[SEED_CHECKS];
        for (int k = 0; k < SEED_CHECKS; k++) {
            bool dup;
            do {
                pos[k] = (int)(esp_random() % GNO_BIP39_WORDS);
                dup = false;
                for (int j = 0; j < k; j++) {
                    dup |= pos[j] == pos[k];
                }
            } while (dup);
        }
        for (int k = 0; k < SEED_CHECKS && in == SEED_HOLD; k++) {
            in = seed_check_word(idx, pos[k], deadline, quit);
        }
        if (in != SEED_NEXT) {
            break;   // all right (HOLD), cancelled or timed out
        }
        lines_reset();
        add_line(DISPLAY_RED, "Wrong word.");
        add_line(FG, "Check the words");
        add_line(FG, "you wrote down.");
        snprintf(ctl, sizeof(ctl), "%s: show words", BOARD_BTN_USER_NAME);
        in = seed_wait(deadline, seed_draw("Check failed", ctl, quit));
        if (in == SEED_CANCEL || in == SEED_TIMEOUT) {
            break;
        }
    }
    if (in != SEED_HOLD) {
        result = in == SEED_TIMEOUT ? "timeout" : "cancelled";
        goto out;
    }

derive:
    display_clear(BG);
    display_line(0, "Deriving key...", DISPLAY_WHITE, DISPLAY_BLUE);
    if (!(gno_hd_derive(ent, "", 0, 0, priv) && gno_hd_pubkey(priv, pub65) && gno_pubkey_compress(pub65, pub33) &&
          gno_address_from_pubkey(pub33, addr, sizeof(addr)))) {
        addr[0] = '\0';
        result = "derive_failed";
        goto out;
    }

    if (store) {
        lines_reset();
        add_line(DISPLAY_GREEN, import ? "Phrase valid." : "3 words correct.");
        add_line(FG, "Account 0:");
        add_wrapped(DISPLAY_YELLOW, addr, strlen(addr));
        add_line(FG, "New objects in SE:");
        add_line(DISPLAY_YELLOW, " 0x%08" PRIX32 " key", EGEKEY_SE_WALLET_KEY_ID);
        add_line(DISPLAY_YELLOW, " 0x%08" PRIX32 " seed", EGEKEY_SE_SEED_ID);
        if (st.tx_state == EGEKEY_TX_NONE) {
            add_line(DISPLAY_YELLOW, " 0x%08" PRIX32 " UserID", EGEKEY_SE_TX_AUTH_ID);
        }
        add_line(DISPLAY_GREY, "Other objects are");
        add_line(DISPLAY_GREY, "not touched.");
        printf("EGEKEY_PENDING {\"confirm\":\"%s\",\"address\":\"%s\"}\n", import ? "seedimport" : "seedcreate",
               addr);
        fflush(stdout);
        confirm_t c = confirm("Store wallet");
        if (c != CONFIRM_APPROVED) {
            result = c == CONFIRM_TIMEOUT ? "timeout" : "not_approved";
            goto out;
        }
        display_clear(BG);
        display_line(0, "Storing in SE...", DISPLAY_WHITE, DISPLAY_BLUE);
        board_led(BOARD_LED_BUSY);
        store_err = tx_secret_create(st.tx_userid);
        if (store_err == ESP_OK) {
            st.tx_secret = true;
            store_err = egekey_se_wallet_store(st.tx_userid, ent, priv, pub65, &check);
        }
        memset(priv, 0, sizeof(priv));
        memset(ent, 0, sizeof(ent));
        memset(idx, 0, sizeof(idx));
        stored = store_err == ESP_OK;
        result = stored ? "stored" : "store_failed";
        egekey_se_tx_state(&st.tx_state);
        setup_wallet();
        egekey_se_list_objects(NULL, 0, &st.se.object_count, &(bool){false});
        lines_reset();
        if (stored && st.have_wallet && strcmp(st.wallet_address, addr) == 0) {
            add_bar(DISPLAY_GREEN, "Wallet stored");
            add_line(FG, "Account 0:");
            add_wrapped(DISPLAY_YELLOW, addr, strlen(addr));
            add_line(DISPLAY_GREEN, "Key and seed in");
            add_line(DISPLAY_GREEN, "the SE; checks OK.");
        } else {
            add_bar(DISPLAY_RED, "Store FAILED");
            add_line(DISPLAY_RED, "%s", esp_err_to_name(store_err));
            add_line(FG, "Wallet %s", wallet_state_name());
        }
        snprintf(ctl, sizeof(ctl), "%s: exit", BOARD_BTN_USER_NAME);
        seed_wait(esp_timer_get_time() + (int64_t)SEED_TIMEOUT_S * 1000000, seed_draw("Recovery phrase", ctl, ""));
        goto out;
    }

    result = "verified";
    memset(priv, 0, sizeof(priv));
    memset(ent, 0, sizeof(ent));
    memset(idx, 0, sizeof(idx));
    lines_reset();
    add_line(DISPLAY_GREEN, "3 words correct.");
    add_line(FG, "Account 0:");
    add_wrapped(DISPLAY_YELLOW, addr, strlen(addr));
    add_line(DISPLAY_AMBER, "Erased, not");
    add_line(DISPLAY_AMBER, "stored.");
    snprintf(ctl, sizeof(ctl), "%s: exit", BOARD_BTN_USER_NAME);
    seed_wait(deadline, seed_draw("Dry run done", ctl, ""));

out:
    memset(ent, 0, sizeof(ent));
    memset(se_rnd, 0, sizeof(se_rnd));
    memset(priv, 0, sizeof(priv));
    memset(idx, 0, sizeof(idx));
    memset(s_lines, 0, sizeof(s_lines));
    lines_reset();
    display_clear(BG);
    board_led(store ? (stored ? BOARD_LED_OK : BOARD_LED_FAIL) : BOARD_LED_OFF);
    if (store) {
        printf("%s {\"ok\":%s,\"result\":\"%s\",\"err\":\"%s\",\"address\":\"%s\",\"checks\":{"
               "\"pubkey_match\":%s,\"sign_verified\":%s,\"seed_match\":%s,\"default_seed_read_refused\":%s,"
               "\"default_seed_read_sw\":\"%04X\",\"default_sign_refused\":%s,\"default_sign_sw\":\"%04X\"},"
               "\"objects\":%u}\n",
               tag, stored ? "true" : "false", result, store_err == ESP_OK ? "" : esp_err_to_name(store_err), addr,
               check.pubkey_match ? "true" : "false", check.sign_verified ? "true" : "false",
               check.seed_match ? "true" : "false", check.default_seed_read_refused ? "true" : "false",
               check.default_seed_read_sw, check.default_sign_refused ? "true" : "false", check.default_sign_sw,
               (unsigned)st.se.object_count);
        print_wallet();
    } else {
        printf("%s {\"result\":\"%s\",\"stored\":false,\"address\":\"%s\"}\n", tag, result, addr);
    }
    fflush(stdout);
}

// ---- attestation: read-only, no approval needed (public key, attributes, chip ID) ----
static void print_hex_field(const char *name, const uint8_t *p, size_t len, bool comma)
{
    printf("\"%s\":\"", name);
    for (size_t i = 0; i < len; i++) {
        printf("%02x", p[i]);
    }
    printf("\"%s", comma ? "," : "");
}

static void handle_attest(void)
{
    if (st.se_err != ESP_OK) {
        printf("EGEKEY_ATTEST {\"ok\":false,\"err\":\"no secure element\"}\n");
        return;
    }
    static egekey_attest_t a;
    esp_err_t err = egekey_se_attest_key(s_attest.key_id, s_attest.nonce, &a);
    if (err != ESP_OK) {
        printf("EGEKEY_ATTEST {\"ok\":false,\"key_id\":\"%08" PRIx32 "\",\"err\":\"%s\"}\n", s_attest.key_id,
               esp_err_to_name(err));
        return;
    }
    printf("EGEKEY_ATTEST {\"ok\":true,\"key\":\"%s\",\"variant\":\"%s\",\"applet\":\"%u.%u.%u\",\"key_id\":\"%08" PRIx32 "\","
           "\"attest_key_id\":\"%08" PRIx32 "\",\"address\":\"%s\",",
           a.key_id == EGEKEY_SE_TX_KEY_ID       ? "tx"
           : a.key_id == EGEKEY_SE_WALLET_KEY_ID ? "wallet"
                                                 : "test",
           st.se.variant, st.se.applet[0], st.se.applet[1], st.se.applet[2], a.key_id, EGEKEY_SE_ATTEST_KEY_ID,
           a.key_id == EGEKEY_SE_TX_KEY_ID       ? st.tx_address
           : a.key_id == EGEKEY_SE_WALLET_KEY_ID ? st.wallet_address
                                                 : st.address);
    print_hex_field("nonce_in", s_attest.nonce, sizeof(s_attest.nonce), true);
    print_hex_field("data", a.data, a.data_len, true);
    print_hex_field("attributes", a.attributes, a.attributes_len, true);
    print_hex_field("timestamp", a.timestamp, sizeof(a.timestamp), true);
    print_hex_field("nonce_out", a.nonce, a.nonce_len, true);
    print_hex_field("chip_id", a.chip_id, a.chip_id_len, true);
    print_hex_field("cmd", a.cmd, a.cmd_len, true);
    print_hex_field("obj_size", a.obj_size, a.obj_size_len, true);
    print_hex_field("signature", a.signature, a.signature_len, false);
    printf("}\n");

    static uint8_t cert[1024];
    size_t cert_len = sizeof(cert);
    err = egekey_se_attest_cert(cert, &cert_len);
    if (err != ESP_OK) {
        printf("EGEKEY_ATTEST_CERT {\"ok\":false,\"err\":\"%s\"}\n", esp_err_to_name(err));
    } else {
        printf("EGEKEY_ATTEST_CERT {\"ok\":true,\"cert_id\":\"%08" PRIx32 "\",", EGEKEY_SE_ATTEST_CERT_ID);
        print_hex_field("der", cert, cert_len, false);
        printf("}\n");
    }
    fflush(stdout);
}

// ---- input tasks ----
// ---- AHT20 ----
static void env_init(void)
{
    st.env_err = aht20_init(board_i2c_bus());
    ESP_LOGI(TAG, "AHT20: %s", esp_err_to_name(st.env_err));
}

static void env_read(void)
{
    if (!aht20_present()) {
        return;
    }
    st.env_err = aht20_read(&st.temp_centi, &st.rh_centi);
    if (st.env_err == ESP_OK) {
        st.env_reads++;
    }
}

static void print_env(void)
{
    env_read();
    if (!aht20_present()) {
        printf("EGEKEY_ENV {\"sensor\":\"aht20\",\"present\":false,\"error\":\"%s\"}\n",
               esp_err_to_name(st.env_err));
    } else if (st.env_err != ESP_OK) {
        printf("EGEKEY_ENV {\"sensor\":\"aht20\",\"present\":true,\"error\":\"%s\"}\n",
               esp_err_to_name(st.env_err));
    } else {
        int32_t t = st.temp_centi < 0 ? -st.temp_centi : st.temp_centi;
        printf("EGEKEY_ENV {\"sensor\":\"aht20\",\"present\":true,\"temp_c\":%s%" PRId32 ".%02" PRId32
               ",\"rh_pct\":%" PRId32 ".%02" PRId32 ",\"reads\":%" PRIu32 "}\n",
               st.temp_centi < 0 ? "-" : "", t / 100, t % 100, st.rh_centi / 100, st.rh_centi % 100, st.env_reads);
    }
    fflush(stdout);
}

static void send_event(event_type_t type, uint32_t held_ms, int64_t down_us)
{
    event_t ev = {.type = type, .held_ms = held_ms, .down_us = down_us};
    xQueueSend(s_events, &ev, portMAX_DELAY);
}

// Polls both buttons. The user button is reported on release with its hold time; reject on press.
static void button_task(void *arg)
{
    bool user = false, rej = false;
    int64_t user_down = 0;
    for (;;) {
        bool u = board_button_down(), r = board_reject_down();
        int64_t now = esp_timer_get_time();
        if (u && !user) {
            user_down = now;
        } else if (!u && user && now - user_down > 30000) {
            send_event(EV_USER, (uint32_t)((now - user_down) / 1000), user_down);
        }
        if (r && !rej) {
            send_event(EV_REJECT, 0, now);
        }
        user = u;
        rej = r;
        vTaskDelay(pdMS_TO_TICKS(10));
    }
}

static int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

// Decodes hex into s_req[at..]; false (with an error printed) if malformed or too long.
static bool req_hex(const char *hex, size_t at, size_t limit, size_t *added)
{
    size_t n = strlen(hex);
    if (n == 0 || n % 2 || n / 2 > SIGN_LINE_MAX || n / 2 > limit - at) {
        printf("EGEKEY_ERR sign: payload must be 1..%u bytes of hex per line, %u in all\n", SIGN_LINE_MAX,
               (unsigned)limit);
        return false;
    }
    for (size_t i = 0; i < n / 2; i++) {
        int hi = hexval(hex[2 * i]), lo = hexval(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            printf("EGEKEY_ERR sign: not hex\n");
            return false;
        }
        s_req[at + i] = (uint8_t)(hi << 4 | lo);
    }
    *added = n / 2;
    return true;
}

static void serial_sign_request(const char *hex)
{
    if (s_req_pending || !s_req) {
        printf(s_req ? "EGEKEY_BUSY\n" : "EGEKEY_ERR sign: no request buffer\n");
        return;
    }
    s_up_total = 0;
    size_t n;
    if (!req_hex(hex, 0, GNO_TX_MAX_PAYLOAD, &n)) {
        return;
    }
    s_req_len = n;
    s_req_pending = true;
    send_event(EV_SIGN, 0, 0);
}

static void serial_sign_begin(const char *arg)
{
    if (s_req_pending || !s_req) {
        printf(s_req ? "EGEKEY_BUSY\n" : "EGEKEY_ERR sign: no request buffer\n");
        return;
    }
    char *end;
    unsigned long n = strtoul(arg, &end, 10);
    if (*arg < '1' || *arg > '9' || *end || n > GNO_TX_MAX_PAYLOAD) {
        s_up_total = 0;
        printf("EGEKEY_ERR signbegin: length must be 1..%u\n", (unsigned)GNO_TX_MAX_PAYLOAD);
        return;
    }
    s_up_total = n;
    s_up_have = 0;
    printf("EGEKEY_CHUNK {\"have\":0,\"total\":%u}\n", (unsigned)s_up_total);
}

static void serial_sign_data(const char *hex)
{
    size_t n;
    if (s_req_pending || s_up_total == 0) {
        printf("EGEKEY_ERR signdata: no upload in progress\n");
        return;
    }
    if (!req_hex(hex, s_up_have, s_up_total, &n)) {
        s_up_total = 0;
        return;
    }
    s_up_have += n;
    printf("EGEKEY_CHUNK {\"have\":%u,\"total\":%u}\n", (unsigned)s_up_have, (unsigned)s_up_total);
}

static void serial_sign_end(void)
{
    if (s_req_pending || s_up_total == 0 || s_up_have != s_up_total) {
        printf("EGEKEY_ERR signend: upload incomplete\n");
        s_up_total = 0;
        return;
    }
    s_req_len = s_up_total;
    s_up_total = 0;
    s_req_pending = true;
    send_event(EV_SIGN, 0, 0);
}

// "attest <tx|test> <32 hex: 16-byte nonce>"
#if CONFIG_EGEKEY_DEV_TOOLS
// "seedimport <64 hex>": the entropy of an existing 24-word phrase (egekeytx seedimport checks the
// words and sends only the entropy). Never echoed or logged; the caller wipes the line.
static uint8_t s_import_ent[GNO_BIP39_ENTROPY_LEN];
static volatile bool s_import_pending;

static void serial_seed_import(const char *hex)
{
    if (s_import_pending) {
        printf("EGEKEY_BUSY\n");
        return;
    }
    bool ok = strlen(hex) == 2 * sizeof(s_import_ent);
    for (size_t i = 0; ok && i < sizeof(s_import_ent); i++) {
        int hi = hexval(hex[2 * i]), lo = hexval(hex[2 * i + 1]);
        ok = hi >= 0 && lo >= 0;
        s_import_ent[i] = (uint8_t)(hi << 4 | lo);
    }
    if (!ok) {
        memset(s_import_ent, 0, sizeof(s_import_ent));
        printf("EGEKEY_SEEDIMPORT {\"ok\":false,\"err\":\"want %u hex bytes of entropy\"}\n",
               (unsigned)sizeof(s_import_ent));
        return;
    }
    s_import_pending = true;
    send_event(EV_SEEDIMPORT, 0, 0);
}
#endif

static void serial_attest_request(const char *args)
{
    if (s_attest_pending) {
        printf("EGEKEY_BUSY\n");
        return;
    }
    uint32_t id;
    if (strncmp(args, "tx ", 3) == 0) {
        id = EGEKEY_SE_TX_KEY_ID;
        args += 3;
    } else if (strncmp(args, "wallet ", 7) == 0) {
        id = EGEKEY_SE_WALLET_KEY_ID;
        args += 7;
#if CONFIG_EGEKEY_DEV_TOOLS
    } else if (strncmp(args, "test ", 5) == 0) {
        id = EGEKEY_SE_TEST_KEY_ID;
        args += 5;
#endif
    } else {
        printf("EGEKEY_ERR attest: key must be tx, wallet%s\n", DEV_TOOLS ? " or test" : "");
        return;
    }
    if (strlen(args) != 2 * EGEKEY_SE_ATTEST_NONCE_LEN) {
        printf("EGEKEY_ERR attest: nonce must be %u hex bytes\n", EGEKEY_SE_ATTEST_NONCE_LEN);
        return;
    }
    for (size_t i = 0; i < EGEKEY_SE_ATTEST_NONCE_LEN; i++) {
        int hi = hexval(args[2 * i]), lo = hexval(args[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            printf("EGEKEY_ERR attest: nonce is not hex\n");
            return;
        }
        s_attest.nonce[i] = (uint8_t)(hi << 4 | lo);
    }
    s_attest.key_id = id;
    s_attest_pending = true;
    send_event(EV_ATTEST, 0, 0);
}

static void serial_task(void *arg)
{
    static char line[2 * SIGN_LINE_MAX + 16];
    size_t have = 0;     // bytes of the current line read so far
    bool skip = false;   // dropping the rest of an over-long line
    for (;;) {
        // The console hands over long lines in pieces (fgets returns at the end of the data
        // received so far): collect them until the newline.
        if (!fgets(line + have, (int)(sizeof(line) - have), stdin)) {
            clearerr(stdin);
            vTaskDelay(pdMS_TO_TICKS(20));
            continue;
        }
        have += strlen(line + have);
        bool complete = have > 0 && line[have - 1] == '\n';
        if (!complete) {
            if (have == sizeof(line) - 1) {
                skip = true;   // longer than any valid command
                have = 0;
            }
            continue;
        }
        have = 0;
        if (skip) {
            skip = false;
            printf("EGEKEY_ERR line too long\n");
            continue;
        }
        size_t len = strcspn(line, "\r\n");
        line[len] = '\0';
        if (strncmp(line, "sign ", 5) == 0) {
            serial_sign_request(line + 5);
        } else if (strncmp(line, "signbegin ", 10) == 0) {
            serial_sign_begin(line + 10);
        } else if (strncmp(line, "signdata ", 9) == 0) {
            serial_sign_data(line + 9);
        } else if (strcmp(line, "signend") == 0) {
            serial_sign_end();
        } else if (strcmp(line, "test") == 0) {
#if CONFIG_EGEKEY_DEV_TOOLS
            send_event(EV_TEST, 0, 0);
#else
            printf("EGEKEY_ERR test: not in this build\n");
#endif
        } else if (strcmp(line, "info") == 0) {
            send_event(EV_INFO, 0, 0);
        } else if (strcmp(line, "reboot") == 0) {
            send_event(EV_REBOOT, 0, 0);
        } else if (strcmp(line, "txinfo") == 0) {
            send_event(EV_TXINFO, 0, 0);
        } else if (strcmp(line, "txprovision") == 0) {
            send_event(EV_TXPROVISION, 0, 0);
        } else if (strcmp(line, "txprobe") == 0) {
#if CONFIG_EGEKEY_DEV_TOOLS
            send_event(EV_TXPROBE, 0, 0);
#else
            printf("EGEKEY_ERR txprobe: not in this build\n");
#endif
        } else if (strcmp(line, "env") == 0) {
            send_event(EV_ENV, 0, 0);
        } else if (strcmp(line, "seedcreate") == 0) {
            send_event(EV_SEEDCREATE, 0, 0);
        } else if (strcmp(line, "walletdelete") == 0) {
#if CONFIG_EGEKEY_DEV_TOOLS
            send_event(EV_WALLETDELETE, 0, 0);
#else
            printf("EGEKEY_ERR walletdelete: not in this build\n");
#endif
        } else if (strcmp(line, "pinset") == 0) {
            send_event(EV_PINSET, 0, 0);
        } else if (strcmp(line, "lock") == 0) {
            send_event(EV_LOCK, 0, 0);
        } else if (strcmp(line, "pin") == 0) {
            send_event(EV_PIN, 0, 0);
        } else if (strcmp(line, "wallet") == 0) {
            send_event(EV_WALLET, 0, 0);
        } else if (strcmp(line, "seeddemo") == 0) {
#if CONFIG_EGEKEY_DEV_TOOLS
            send_event(EV_SEEDDEMO, 0, 0);
#else
            printf("EGEKEY_ERR seeddemo: not in this build\n");
#endif
        } else if (strcmp(line, "hdtest") == 0) {
#if CONFIG_EGEKEY_DEV_TOOLS
            send_event(EV_HDTEST, 0, 0);
#else
            printf("EGEKEY_ERR hdtest: not in this build\n");
#endif
        } else if (strncmp(line, "attest ", 7) == 0) {
            serial_attest_request(line + 7);
        } else if (strncmp(line, "seedimport ", 11) == 0) {
#if CONFIG_EGEKEY_DEV_TOOLS
            serial_seed_import(line + 11);
#else
            printf("EGEKEY_ERR seedimport: not in this build\n");
#endif
            memset(line, 0, sizeof(line));
        } else if (line[0]) {
#if CONFIG_EGEKEY_DEV_TOOLS
            printf("EGEKEY_ERR unknown command (test, info, reboot, txinfo, txprovision, txprobe, env, "
                   "attest <tx|test|wallet> <nonce>, hdtest, seeddemo, seedcreate, seedimport <hex>, wallet, walletdelete, pin, pinset, lock, sign <hex>, signbegin <len> + signdata <hex>... + signend)\n");
#else
            printf("EGEKEY_ERR unknown command (info, reboot, txinfo, txprovision, env, attest <tx|wallet> <nonce>, "
                   "seedcreate, wallet, pin, pinset, lock, sign <hex>, signbegin <len> + signdata <hex>... + signend)\n");
#endif
        }
        fflush(stdout);
    }
}

static void serial_init(void)
{
#if CONFIG_ESP_CONSOLE_USB_SERIAL_JTAG
    usb_serial_jtag_driver_config_t cfg = USB_SERIAL_JTAG_DRIVER_CONFIG_DEFAULT();
    cfg.rx_buffer_size = 8192;   // a full 2 * SIGN_LINE_MAX line fits while the serial task sleeps
    ESP_ERROR_CHECK(usb_serial_jtag_driver_install(&cfg));
    usb_serial_jtag_vfs_use_driver();
#else
    // UART console through a USB-UART bridge (CH343P on the Waveshare board). The UART is
    // already set up for the console; installing the driver gives blocking, buffered stdin.
    ESP_ERROR_CHECK(uart_driver_install(CONFIG_ESP_CONSOLE_UART_NUM, 8192, 0, 0, NULL, 0));
    uart_vfs_dev_use_driver(CONFIG_ESP_CONSOLE_UART_NUM);
#endif
    setvbuf(stdin, NULL, _IONBF, 0);
}

void app_main(void)
{
    st.reset_reason = esp_reset_reason();
    nvs_boot();
    serial_init();
    ESP_ERROR_CHECK(board_init());
    board_led(BOARD_LED_BUSY);
    esp_chip_info(&st.chip);
    esp_flash_get_size(NULL, &st.flash_bytes);
#if CONFIG_SPIRAM
    st.psram_bytes = esp_psram_get_size();
#endif
    s_req = heap_caps_malloc(GNO_TX_MAX_PAYLOAD, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!s_req) {
        s_req = heap_caps_malloc(GNO_TX_MAX_PAYLOAD, MALLOC_CAP_8BIT);
    }
    if (!s_req) {
        ESP_LOGE(TAG, "no memory for the %u-byte sign request buffer: signing disabled", GNO_TX_MAX_PAYLOAD);
    }
    ESP_ERROR_CHECK(display_init());
    display_line(0, "EgeKey", DISPLAY_WHITE, DISPLAY_BLUE);
    display_line(2, "Starting...", FG, BG);
    display_line(4, "Secure element...", FG, BG);

    setup_secure_element();
    st.pin_set = st.nvs_ok && pin_is_set();
    st.locked = st.pin_set;
    if (st.nvs_ok && pin_is_blocked()) {
        pin_block(false); // repeat the erase: a power cut may have come between flag and erase
    }
    setup_tx_key();
    setup_wallet();
    env_init();
    env_read();
#if CONFIG_EGEKEY_DEV_TOOLS
    run_sign_test();
#endif
    print_info();
    print_txinfo();
    print_wallet();
    print_pin();
    board_led(self_test_ok() ? BOARD_LED_OK : BOARD_LED_FAIL);

    s_events = xQueueCreate(16, sizeof(event_t));
    xTaskCreate(button_task, "button", 3072, NULL, 5, NULL);
    xTaskCreate(serial_task, "serial", 4096, NULL, 5, NULL);

#if CONFIG_EGEKEY_DEV_TOOLS
    int screen = all_passed() ? SCR_RESULT : SCR_SE;
#else
    int screen = self_test_ok() ? SCR_TX : SCR_SE;
#endif
    int page = 0;
    int pages = draw(screen, page);
    for (;;) {
        event_t ev;
        TickType_t wait = screen == SCR_ENV && aht20_present() ? pdMS_TO_TICKS(ENV_REFRESH_MS) : portMAX_DELAY;
        const int64_t lock_at = st.last_input_us + (int64_t)CONFIG_EGEKEY_AUTOLOCK_S * 1000000;
        if (st.pin_set && !st.locked) {
            int64_t left_ms = (lock_at - esp_timer_get_time()) / 1000 + 1;
            TickType_t lock_wait = pdMS_TO_TICKS(left_ms > 0 ? left_ms : 0);
            wait = lock_wait < wait ? lock_wait : wait;
        }
        autolock_check();
        if (xQueueReceive(s_events, &ev, wait) != pdTRUE) {
            autolock_check();   // idle: the next key operation asks for the PIN again
            if (screen == SCR_ENV) {
                env_read(); // periodic refresh while the sensor screen is shown
            }
            pages = draw(screen, page);
            continue;
        }
        if (ev.type == EV_USER || ev.type == EV_REJECT) {
            st.last_input_us = esp_timer_get_time(); // only buttons keep the device unlocked
        }
        switch (ev.type) {
        case EV_USER:
            if (ev.held_ms < 1000) {
                if (++page >= pages) {
                    page = 0;
                    screen = next_screen(screen);
                }
                break;
            }
#if CONFIG_EGEKEY_DEV_TOOLS
            __attribute__((fallthrough)); // long press = signing test
        case EV_TEST:
            display_line(DISPLAY_ROWS - 1, "Signing in SE...", DISPLAY_AMBER, BG);
            run_sign_test();
            screen = SCR_SIGN;
            page = 0;
            break;
#else
            continue; // a long press does nothing outside the approval screens
        case EV_TEST:
            continue;
#endif
        case EV_REJECT:
            continue;
        case EV_INFO:
            print_info();
            continue;
        case EV_TXINFO:
            print_txinfo();
            continue;
        case EV_ENV:
            print_env();
            if (screen != SCR_ENV) {
                continue;
            }
            break;
        case EV_HDTEST:
#if CONFIG_EGEKEY_DEV_TOOLS
            handle_hdtest();
#endif
            continue;
        case EV_SEEDDEMO:
#if CONFIG_EGEKEY_DEV_TOOLS
            handle_seed(false, NULL);
#endif
            break;
        case EV_SEEDCREATE:
            handle_seed(true, NULL);
            screen = SCR_TX;
            page = 0;
            break;
#if CONFIG_EGEKEY_DEV_TOOLS
        case EV_SEEDIMPORT:
            handle_seed(true, s_import_ent);
            memset(s_import_ent, 0, sizeof(s_import_ent));
            s_import_pending = false;
            screen = SCR_TX;
            page = 0;
            break;
#endif
        case EV_WALLET:
            print_wallet();
            continue;
        case EV_PIN:
            print_pin();
            continue;
        case EV_PINSET:
            handle_pinset();
            screen = SCR_TX;
            page = 0;
            break;
        case EV_LOCK:
            st.locked = st.pin_set;
            print_pin();
            if (screen != SCR_TX) {
                continue;
            }
            break;
        case EV_WALLETDELETE:
#if CONFIG_EGEKEY_DEV_TOOLS
            handle_wallet_delete();
#endif
            screen = SCR_TX;
            page = 0;
            break;
        case EV_ATTEST:
            handle_attest();
            s_attest_pending = false;
            continue;
        case EV_TXPROBE:
#if CONFIG_EGEKEY_DEV_TOOLS
            handle_probe();
#endif
            continue;
        case EV_TXPROVISION:
            handle_provision();
            screen = SCR_TX;
            page = 0;
            break;
        case EV_SIGN:
            handle_sign();
            s_req_pending = false;
            screen = SCR_TX;
            page = 0;
            break;
        case EV_REBOOT:
            printf("EGEKEY_REBOOT\n");
            fflush(stdout);
            vTaskDelay(pdMS_TO_TICKS(100));
            esp_restart();
            break;
        }
        pages = draw(screen, page);
    }
}
