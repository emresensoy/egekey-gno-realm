// Gno.land (tm2) secp256k1 helpers.
//
// tm2 rules (gnolang/gno tm2/pkg/crypto/secp256k1, checked at a9d308e5):
//  - public key: 33-byte compressed SEC1
//  - address:    bech32("g", RIPEMD160(SHA256(compressed pubkey)))
//  - signature:  64 bytes R || S over SHA256(msg), S must be in the lower half of the order
//
// gno_crypto.c is plain C without dependencies (host-testable); gno_hash.c uses mbedTLS.
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define GNO_ADDR_HRP "g"
#define GNO_ADDR_MAX 64   // "g1" + 32 data chars + 6 checksum chars + NUL fits easily

// 0x04||X||Y -> 0x02/0x03||X. Returns false if the input is not an uncompressed point.
bool gno_pubkey_compress(const uint8_t in[65], uint8_t out[33]);

// Strict DER ECDSA signature -> 64-byte R || S (each left-padded to 32 bytes).
bool gno_der_to_rs(const uint8_t *der, size_t der_len, uint8_t rs[64]);

// If S > n/2 replaces S with n - S. Returns true if S was changed.
bool gno_rs_normalize_low_s(uint8_t rs[64]);

// True if S <= n/2 and 0 < R,S < n.
bool gno_rs_is_canonical(const uint8_t rs[64]);

// bech32 address from a 20-byte hash: writes a NUL-terminated string.
bool gno_address_from_hash160(const uint8_t h160[20], char *out, size_t out_len);

// True if s[0..len) is a canonical lower-case "g1..." address of a 20-byte hash with a valid
// bech32 checksum.
bool gno_address_valid(const char *s, size_t len);

// SHA-256 and the full address derivation (gno_hash.c, mbedTLS).
void gno_sha256(const uint8_t *data, size_t len, uint8_t out[32]);
bool gno_address_from_pubkey(const uint8_t pub33[33], char *out, size_t out_len);

// Lower-case hex encoding; out must hold 2 * len + 1 bytes.
void gno_hex(const uint8_t *data, size_t len, char *out);

// Software ECDSA *verification* (mbedTLS) of a 64-byte R || S over a digest with an
// uncompressed public key. Used only to check the hardware signature on the device;
// there is no software signing anywhere in the firmware.
bool gno_verify_digest(const uint8_t pub65[65], const uint8_t digest[32], const uint8_t rs[64]);
