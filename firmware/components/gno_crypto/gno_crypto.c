#include "gno_crypto.h"

#include <string.h>

// secp256k1 group order n and n/2 (big-endian).
static const uint8_t N[32] = {
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
    0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41,
};
static const uint8_t HALF_N[32] = {
    0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0x5D, 0x57, 0x6E, 0x73, 0x57, 0xA4, 0x50, 0x1D, 0xDF, 0xE9, 0x2F, 0x46, 0x68, 0x1B, 0x20, 0xA0,
};

static int cmp32(const uint8_t *a, const uint8_t *b)
{
    return memcmp(a, b, 32); // big-endian, equal length: lexicographic == numeric
}

static bool is_zero32(const uint8_t *a)
{
    for (int i = 0; i < 32; i++) {
        if (a[i]) {
            return false;
        }
    }
    return true;
}

bool gno_pubkey_compress(const uint8_t in[65], uint8_t out[33])
{
    if (in[0] != 0x04) {
        return false;
    }
    out[0] = (in[64] & 1) ? 0x03 : 0x02;
    memcpy(out + 1, in + 1, 32);
    return true;
}

// Reads one DER INTEGER (positive, minimal encoding) into a 32-byte big-endian buffer.
static bool der_int(const uint8_t **p, const uint8_t *end, uint8_t out[32])
{
    if (end - *p < 2 || (*p)[0] != 0x02) {
        return false;
    }
    size_t len = (*p)[1];
    const uint8_t *v = *p + 2;
    if (len == 0 || len > 33 || (size_t)(end - v) < len) {
        return false;
    }
    if (v[0] & 0x80) {
        return false; // negative
    }
    if (len > 1 && v[0] == 0x00 && !(v[1] & 0x80)) {
        return false; // non-minimal padding
    }
    if (len == 33) {
        if (v[0] != 0x00) {
            return false;
        }
        v++;
        len--;
    }
    memset(out, 0, 32);
    memcpy(out + 32 - len, v, len);
    *p = v + len;
    return true;
}

bool gno_der_to_rs(const uint8_t *der, size_t der_len, uint8_t rs[64])
{
    if (der_len < 8 || der_len > 72 || der[0] != 0x30 || der[1] != der_len - 2) {
        return false;
    }
    const uint8_t *p = der + 2, *end = der + der_len;
    if (!der_int(&p, end, rs) || !der_int(&p, end, rs + 32) || p != end) {
        return false;
    }
    return !is_zero32(rs) && !is_zero32(rs + 32) && cmp32(rs, N) < 0 && cmp32(rs + 32, N) < 0;
}

bool gno_rs_normalize_low_s(uint8_t rs[64])
{
    uint8_t *s = rs + 32;
    if (cmp32(s, HALF_N) <= 0) {
        return false;
    }
    // s = n - s
    int borrow = 0;
    for (int i = 31; i >= 0; i--) {
        int d = (int)N[i] - (int)s[i] - borrow;
        borrow = d < 0;
        s[i] = (uint8_t)(d + (borrow ? 256 : 0));
    }
    return true;
}

bool gno_rs_is_canonical(const uint8_t rs[64])
{
    return !is_zero32(rs) && !is_zero32(rs + 32) && cmp32(rs, N) < 0 && cmp32(rs + 32, HALF_N) <= 0;
}

// ---- bech32 (BIP-173) ----
static const char CHARSET[] = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

static uint32_t polymod_step(uint32_t pre)
{
    uint8_t b = pre >> 25;
    return ((pre & 0x1FFFFFF) << 5) ^ (-((b >> 0) & 1) & 0x3b6a57b2UL) ^ (-((b >> 1) & 1) & 0x26508e6dUL) ^
           (-((b >> 2) & 1) & 0x1ea119faUL) ^ (-((b >> 3) & 1) & 0x3d4233ddUL) ^ (-((b >> 4) & 1) & 0x2a1462b3UL);
}

bool gno_address_from_hash160(const uint8_t h160[20], char *out, size_t out_len)
{
    // 20 bytes -> 32 five-bit groups.
    uint8_t data[32];
    size_t n = 0;
    uint32_t acc = 0;
    int bits = 0;
    for (int i = 0; i < 20; i++) {
        acc = (acc << 8) | h160[i];
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            data[n++] = (acc >> bits) & 31;
        }
    }
    // 160 bits is a multiple of 5: no padding group.
    const char *hrp = GNO_ADDR_HRP;
    size_t hrp_len = strlen(hrp);
    if (out_len < hrp_len + 1 + n + 6 + 1) {
        return false;
    }
    uint32_t chk = 1;
    for (size_t i = 0; i < hrp_len; i++) {
        chk = polymod_step(chk) ^ ((uint8_t)hrp[i] >> 5);
    }
    chk = polymod_step(chk);
    for (size_t i = 0; i < hrp_len; i++) {
        chk = polymod_step(chk) ^ ((uint8_t)hrp[i] & 31);
    }
    char *o = out;
    memcpy(o, hrp, hrp_len);
    o += hrp_len;
    *o++ = '1';
    for (size_t i = 0; i < n; i++) {
        chk = polymod_step(chk) ^ data[i];
        *o++ = CHARSET[data[i]];
    }
    for (int i = 0; i < 6; i++) {
        chk = polymod_step(chk);
    }
    chk ^= 1;
    for (int i = 0; i < 6; i++) {
        *o++ = CHARSET[(chk >> ((5 - i) * 5)) & 31];
    }
    *o = '\0';
    return true;
}

bool gno_address_valid(const char *s, size_t len)
{
    // "g1" + 32 data characters + 6 checksum characters, lower case only.
    if (len != 40 || s[0] != 'g' || s[1] != '1') {
        return false;
    }
    uint8_t h160[20];
    size_t n = 0;
    uint32_t acc = 0;
    int bits = 0;
    for (size_t i = 2; i < 34; i++) {
        const char *c = s[i] ? strchr(CHARSET, s[i]) : NULL;
        if (!c) {
            return false;
        }
        acc = (acc << 5) | (uint32_t)(c - CHARSET);
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            h160[n++] = (acc >> bits) & 0xFF;
        }
    }
    // Re-encoding the decoded hash must give the same string: this checks the character set,
    // the checksum and the canonical (lower-case) form at once.
    char again[GNO_ADDR_MAX];
    return n == 20 && gno_address_from_hash160(h160, again, sizeof(again)) && memcmp(again, s, 40) == 0 &&
           again[40] == '\0';
}

void gno_hex(const uint8_t *data, size_t len, char *out)
{
    static const char hx[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[2 * i] = hx[data[i] >> 4];
        out[2 * i + 1] = hx[data[i] & 15];
    }
    out[2 * len] = '\0';
}
