// BIP39 mnemonic and BIP32/BIP44 key derivation, exactly as gnokey does it
// (gnolang/gno tm2/pkg/crypto: bip39.NewMnemonic, bip39.NewSeed, hd.ComputeMastersFromSeed,
// hd.DerivePrivateKeyForPath with path 44'/118'/account'/0/index).
//
// Used once at onboarding: the device makes the entropy (SE TRNG XOR ESP32 RNG), shows the 24
// words, derives the key here and imports it into the secure element. No signing happens here;
// every signature is made by the SE. Callers wipe every secret buffer after use.
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define GNO_BIP39_ENTROPY_LEN 32   // 256 bits -> 24 words
#define GNO_BIP39_WORDS 24
#define GNO_BIP39_MNEMONIC_MAX (GNO_BIP39_WORDS * 9)   // 8 letters + separator per word, NUL
#define GNO_HD_COIN_TYPE 118u
#define GNO_HD_PASSPHRASE_MAX 128

// The 24 word indices (0..2047) for 32 bytes of entropy (checksum: first byte of SHA-256).
void gno_bip39_indices(const uint8_t entropy[GNO_BIP39_ENTROPY_LEN], uint16_t idx[GNO_BIP39_WORDS]);

// English word for an index, NULL if index >= 2048.
const char *gno_bip39_word(uint16_t index);

// Index of an English word, -1 if it is not in the list.
int gno_bip39_index(const char *word);

// Mnemonic (words separated by single spaces) for the entropy. out must hold
// GNO_BIP39_MNEMONIC_MAX bytes. Returns the length.
size_t gno_bip39_mnemonic(const uint8_t entropy[GNO_BIP39_ENTROPY_LEN], char out[GNO_BIP39_MNEMONIC_MAX]);

// Private key of m/44'/118'/account'/0/index for the mnemonic of `entropy` and a BIP39
// passphrase ("" for none, ASCII only, at most GNO_HD_PASSPHRASE_MAX bytes). Returns false if
// an argument is invalid or the derived key is zero (probability ~2^-256).
bool gno_hd_derive(const uint8_t entropy[GNO_BIP39_ENTROPY_LEN], const char *passphrase, uint32_t account,
                   uint32_t index, uint8_t priv[32]);

// Uncompressed public key (0x04 || X || Y) of a private key, to check the key the SE reports
// after import. Returns false for an invalid key.
bool gno_hd_pubkey(const uint8_t priv[32], uint8_t pub65[65]);
