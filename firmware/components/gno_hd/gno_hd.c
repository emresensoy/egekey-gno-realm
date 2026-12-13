#include "gno_hd.h"

#include <string.h>

#include "bip39_english.h"
#include "mbedtls/bignum.h"
#include "mbedtls/ecp.h"
#include "mbedtls/hmac_drbg.h"
#include "mbedtls/md.h"
#include "mbedtls/pkcs5.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/sha256.h"

#define HARDENED 0x80000000u

static void wipe(void *p, size_t n)
{
    mbedtls_platform_zeroize(p, n);
}

void gno_bip39_indices(const uint8_t entropy[GNO_BIP39_ENTROPY_LEN], uint16_t idx[GNO_BIP39_WORDS])
{
    uint8_t buf[GNO_BIP39_ENTROPY_LEN + 1], h[32];
    memcpy(buf, entropy, GNO_BIP39_ENTROPY_LEN);
    mbedtls_sha256(entropy, GNO_BIP39_ENTROPY_LEN, h, 0);
    buf[GNO_BIP39_ENTROPY_LEN] = h[0];   // 256 bits of entropy + 8 checksum bits = 24 x 11 bits
    for (int i = 0; i < GNO_BIP39_WORDS; i++) {
        uint16_t v = 0;
        for (int b = 0; b < 11; b++) {
            int bit = i * 11 + b;
            v = (uint16_t)(v << 1 | ((buf[bit / 8] >> (7 - bit % 8)) & 1));
        }
        idx[i] = v;
    }
    wipe(buf, sizeof(buf));
    wipe(h, sizeof(h));
}

const char *gno_bip39_word(uint16_t index)
{
    return index < 2048 ? BIP39_ENGLISH[index] : NULL;
}

int gno_bip39_index(const char *word)
{
    int lo = 0, hi = 2047;   // the list is sorted
    while (lo <= hi) {
        int mid = (lo + hi) / 2;
        int c = strcmp(word, BIP39_ENGLISH[mid]);
        if (c == 0) {
            return mid;
        }
        if (c < 0) {
            hi = mid - 1;
        } else {
            lo = mid + 1;
        }
    }
    return -1;
}

size_t gno_bip39_mnemonic(const uint8_t entropy[GNO_BIP39_ENTROPY_LEN], char out[GNO_BIP39_MNEMONIC_MAX])
{
    uint16_t idx[GNO_BIP39_WORDS];
    gno_bip39_indices(entropy, idx);
    size_t n = 0;
    for (int i = 0; i < GNO_BIP39_WORDS; i++) {
        const char *w = BIP39_ENGLISH[idx[i]];
        size_t l = strlen(w);
        if (i) {
            out[n++] = ' ';
        }
        memcpy(out + n, w, l);
        n += l;
    }
    out[n] = '\0';
    wipe(idx, sizeof(idx));
    return n;
}

static int hmac_sha512(const uint8_t *key, size_t key_len, const uint8_t *data, size_t len, uint8_t out[64])
{
    return mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA512), key, key_len, data, len, out);
}

// Blinding RNG for the scalar multiplication: HMAC-DRBG seeded from the key itself (the values
// only randomise the computation; they do not need to be secret from the key's owner).
static int drbg_rng(void *ctx, unsigned char *out, size_t len)
{
    return mbedtls_hmac_drbg_random(ctx, out, len);
}

// Public key of k in the given format (33 bytes compressed or 65 bytes uncompressed).
static bool point_of(mbedtls_ecp_group *grp, const mbedtls_mpi *k, uint8_t *out, size_t out_len, int format)
{
    uint8_t seed[32];
    if (mbedtls_mpi_write_binary(k, seed, sizeof(seed)) != 0) {
        return false;
    }
    mbedtls_hmac_drbg_context drbg;
    mbedtls_hmac_drbg_init(&drbg);
    mbedtls_ecp_point q;
    mbedtls_ecp_point_init(&q);
    size_t olen = 0;
    bool ok = mbedtls_hmac_drbg_seed_buf(&drbg, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), seed, sizeof(seed)) == 0 &&
              mbedtls_ecp_mul(grp, &q, k, &grp->G, drbg_rng, &drbg) == 0 &&
              mbedtls_ecp_point_write_binary(grp, &q, format, &olen, out, out_len) == 0 && olen == out_len;
    mbedtls_ecp_point_free(&q);
    mbedtls_hmac_drbg_free(&drbg);
    wipe(seed, sizeof(seed));
    return ok;
}

bool gno_hd_derive(const uint8_t entropy[GNO_BIP39_ENTROPY_LEN], const char *passphrase, uint32_t account,
                   uint32_t index, uint8_t priv[32])
{
    size_t plen = passphrase ? strlen(passphrase) : 0;
    if (plen > GNO_HD_PASSPHRASE_MAX || account >= HARDENED) {
        return false;
    }
    char mnemonic[GNO_BIP39_MNEMONIC_MAX];
    uint8_t salt[8 + GNO_HD_PASSPHRASE_MAX];
    uint8_t seed[64], I[64], data[37], k_bytes[32], chain[32];
    size_t mlen = gno_bip39_mnemonic(entropy, mnemonic);
    memcpy(salt, "mnemonic", 8);
    if (plen) {
        memcpy(salt + 8, passphrase, plen);
    }

    mbedtls_ecp_group grp;
    mbedtls_mpi k, il;
    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&k);
    mbedtls_mpi_init(&il);

    // BIP39 seed: PBKDF2-HMAC-SHA512, 2048 rounds, salt "mnemonic" + passphrase.
    bool ok = mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA512, (const unsigned char *)mnemonic, mlen, salt, 8 + plen,
                                            2048, sizeof(seed), seed) == 0 &&
              // BIP32 master key: HMAC-SHA512("Bitcoin seed", seed).
              hmac_sha512((const uint8_t *)"Bitcoin seed", 12, seed, sizeof(seed), I) == 0 &&
              mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256K1) == 0 &&
              mbedtls_mpi_read_binary(&k, I, 32) == 0;
    memcpy(chain, I + 32, 32);

    const uint32_t path[5] = {44 | HARDENED, GNO_HD_COIN_TYPE | HARDENED, account | HARDENED, 0, index};
    for (int i = 0; ok && i < 5; i++) {
        size_t dlen;
        if (path[i] & HARDENED) {
            data[0] = 0;
            ok = mbedtls_mpi_write_binary(&k, data + 1, 32) == 0;
            dlen = 33;
        } else {
            ok = point_of(&grp, &k, data, 33, MBEDTLS_ECP_PF_COMPRESSED);
            dlen = 33;
        }
        data[dlen++] = (uint8_t)(path[i] >> 24);
        data[dlen++] = (uint8_t)(path[i] >> 16);
        data[dlen++] = (uint8_t)(path[i] >> 8);
        data[dlen++] = (uint8_t)path[i];
        // child = (IL + k) mod n, chain = IR. Like gno's addScalars, IL >= n is not rejected.
        ok = ok && hmac_sha512(chain, sizeof(chain), data, dlen, I) == 0 && mbedtls_mpi_read_binary(&il, I, 32) == 0 &&
             mbedtls_mpi_add_mpi(&k, &k, &il) == 0 && mbedtls_mpi_mod_mpi(&k, &k, &grp.N) == 0;
        memcpy(chain, I + 32, 32);
    }
    ok = ok && mbedtls_mpi_cmp_int(&k, 0) != 0 && mbedtls_mpi_write_binary(&k, k_bytes, 32) == 0;
    if (ok) {
        memcpy(priv, k_bytes, 32);
    }

    mbedtls_mpi_free(&il);
    mbedtls_mpi_free(&k);   // mbedtls_mpi_free zeroizes the limbs
    mbedtls_ecp_group_free(&grp);
    wipe(mnemonic, sizeof(mnemonic));
    wipe(salt, sizeof(salt));
    wipe(seed, sizeof(seed));
    wipe(I, sizeof(I));
    wipe(data, sizeof(data));
    wipe(k_bytes, sizeof(k_bytes));
    wipe(chain, sizeof(chain));
    return ok;
}

bool gno_hd_pubkey(const uint8_t priv[32], uint8_t pub65[65])
{
    mbedtls_ecp_group grp;
    mbedtls_mpi k;
    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&k);
    bool ok = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256K1) == 0 && mbedtls_mpi_read_binary(&k, priv, 32) == 0 &&
              mbedtls_ecp_check_privkey(&grp, &k) == 0 &&
              point_of(&grp, &k, pub65, 65, MBEDTLS_ECP_PF_UNCOMPRESSED);
    mbedtls_mpi_free(&k);
    mbedtls_ecp_group_free(&grp);
    return ok;
}
