#include "pin.h"

#include <string.h>

#include "bootloader_random.h"
#include "esp_random.h"
#include "mbedtls/pkcs5.h"
#include "mbedtls/platform_util.h"
#include "nvs.h"

#define NS "egekey_pin"
#define SALT_LEN 16
#define HASH_LEN 32

static esp_err_t derive(const uint8_t digits[PIN_LEN], const uint8_t salt[SALT_LEN], uint8_t out[HASH_LEN])
{
    char text[PIN_LEN];
    for (int i = 0; i < PIN_LEN; i++) {
        if (digits[i] > 9) {
            return ESP_ERR_INVALID_ARG;
        }
        text[i] = (char)('0' + digits[i]);
    }
    int rc = mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA256, (const unsigned char *)text, PIN_LEN, salt, SALT_LEN,
                                           PIN_KDF_ROUNDS, HASH_LEN, out);
    mbedtls_platform_zeroize(text, sizeof(text));
    return rc == 0 ? ESP_OK : ESP_FAIL;
}

static esp_err_t read_record(uint8_t salt[SALT_LEN], uint8_t hash[HASH_LEN])
{
    nvs_handle_t h;
    esp_err_t err = nvs_open(NS, NVS_READONLY, &h);
    if (err != ESP_OK) {
        return err;
    }
    uint8_t rec[SALT_LEN + HASH_LEN];
    size_t rl = sizeof(rec);
    err = nvs_get_blob(h, "rec", rec, &rl);
    if (err == ESP_OK) {
        memcpy(salt, rec, SALT_LEN);
        memcpy(hash, rec + SALT_LEN, HASH_LEN);
        err = rl == sizeof(rec) ? ESP_OK : ESP_ERR_INVALID_SIZE;
    } else if (err == ESP_ERR_NVS_NOT_FOUND) {
        // First version: two separate blobs.
        size_t sl = SALT_LEN, hl = HASH_LEN;
        err = nvs_get_blob(h, "salt", salt, &sl);
        if (err == ESP_OK) {
            err = nvs_get_blob(h, "hash", hash, &hl);
        }
        if (err == ESP_OK && (sl != SALT_LEN || hl != HASH_LEN)) {
            err = ESP_ERR_INVALID_SIZE;
        }
    }
    nvs_close(h);
    return err;
}

static esp_err_t write_fails(uint32_t n)
{
    nvs_handle_t h;
    esp_err_t err = nvs_open(NS, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        return err;
    }
    err = nvs_set_u32(h, "fails", n);
    if (err == ESP_OK) {
        err = nvs_commit(h);
    }
    nvs_close(h);
    return err;
}

bool pin_is_set(void)
{
    uint8_t salt[SALT_LEN], hash[HASH_LEN];
    return read_record(salt, hash) == ESP_OK;
}

uint32_t pin_fails(void)
{
    nvs_handle_t h;
    uint32_t n = 0;
    if (nvs_open(NS, NVS_READONLY, &h) == ESP_OK) {
        if (nvs_get_u32(h, "fails", &n) != ESP_OK) {
            n = 0;
        }
        nvs_close(h);
    }
    return n;
}

esp_err_t pin_store(const uint8_t digits[PIN_LEN])
{
    uint8_t rec[SALT_LEN + HASH_LEN];
    bootloader_random_enable();
    esp_fill_random(rec, SALT_LEN);
    bootloader_random_disable();
    esp_err_t err = derive(digits, rec, rec + SALT_LEN);
    nvs_handle_t h;
    if (err == ESP_OK) {
        err = nvs_open(NS, NVS_READWRITE, &h);
    }
    if (err == ESP_OK) {
        // One blob: a single NVS write replaces salt and hash together. Then the old two-blob
        // record (if any) goes, and the fail counter is reset last.
        err = nvs_set_blob(h, "rec", rec, sizeof(rec));
        if (err == ESP_OK) {
            esp_err_t e1 = nvs_erase_key(h, "salt"), e2 = nvs_erase_key(h, "hash");
            if (e1 != ESP_OK && e1 != ESP_ERR_NVS_NOT_FOUND) {
                err = e1;
            } else if (e2 != ESP_OK && e2 != ESP_ERR_NVS_NOT_FOUND) {
                err = e2;
            }
        }
        if (err == ESP_OK) {
            err = nvs_set_u32(h, "fails", 0);
        }
        if (err == ESP_OK) {
            err = nvs_commit(h);
        }
        nvs_close(h);
    }
    mbedtls_platform_zeroize(rec, sizeof(rec));
    return err;
}

pin_result_t pin_check(const uint8_t digits[PIN_LEN], uint32_t *fails)
{
    uint8_t salt[SALT_LEN], want[HASH_LEN], got[HASH_LEN];
    *fails = pin_fails();
    if (read_record(salt, want) != ESP_OK || write_fails(*fails + 1) != ESP_OK) {
        return PIN_ERROR;
    }
    if (derive(digits, salt, got) != ESP_OK) {
        return PIN_ERROR;
    }
    uint8_t diff = 0;
    for (int i = 0; i < HASH_LEN; i++) {
        diff |= (uint8_t)(got[i] ^ want[i]);
    }
    mbedtls_platform_zeroize(got, sizeof(got));
    if (diff != 0) {
        *fails += 1;
        return PIN_WRONG;
    }
    *fails = 0;
    return write_fails(0) == ESP_OK ? PIN_OK : PIN_ERROR;
}

bool pin_is_blocked(void)
{
    nvs_handle_t h;
    uint8_t b = 0;
    if (nvs_open(NS, NVS_READONLY, &h) == ESP_OK) {
        if (nvs_get_u8(h, "blocked", &b) != ESP_OK) {
            b = 0;
        }
        nvs_close(h);
    }
    return b != 0;
}

esp_err_t pin_set_blocked(void)
{
    nvs_handle_t h;
    esp_err_t err = nvs_open(NS, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        return err;
    }
    err = nvs_set_u8(h, "blocked", 1);
    if (err == ESP_OK) {
        err = nvs_commit(h);
    }
    nvs_close(h);
    return err;
}
