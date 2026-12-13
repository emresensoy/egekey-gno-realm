#include "gno_crypto.h"

#include "mbedtls/ripemd160.h"
#include "mbedtls/sha256.h"

void gno_sha256(const uint8_t *data, size_t len, uint8_t out[32])
{
    mbedtls_sha256(data, len, out, 0);
}

bool gno_address_from_pubkey(const uint8_t pub33[33], char *out, size_t out_len)
{
    uint8_t sha[32], h160[20];
    gno_sha256(pub33, 33, sha);
    if (mbedtls_ripemd160(sha, sizeof(sha), h160) != 0) {
        return false;
    }
    return gno_address_from_hash160(h160, out, out_len);
}

#include "mbedtls/ecdsa.h"

bool gno_verify_digest(const uint8_t pub65[65], const uint8_t digest[32], const uint8_t rs[64])
{
    mbedtls_ecp_group grp;
    mbedtls_ecp_point q;
    mbedtls_mpi r, s;
    mbedtls_ecp_group_init(&grp);
    mbedtls_ecp_point_init(&q);
    mbedtls_mpi_init(&r);
    mbedtls_mpi_init(&s);
    bool ok = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256K1) == 0 &&
              mbedtls_ecp_point_read_binary(&grp, &q, pub65, 65) == 0 &&
              mbedtls_ecp_check_pubkey(&grp, &q) == 0 &&
              mbedtls_mpi_read_binary(&r, rs, 32) == 0 &&
              mbedtls_mpi_read_binary(&s, rs + 32, 32) == 0 &&
              mbedtls_ecdsa_verify(&grp, digest, 32, &q, &r, &s) == 0;
    mbedtls_mpi_free(&s);
    mbedtls_mpi_free(&r);
    mbedtls_ecp_point_free(&q);
    mbedtls_ecp_group_free(&grp);
    return ok;
}
