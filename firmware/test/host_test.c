// Host test for components/gno_crypto/gno_crypto.c against vectors made with the official
// gnolang/gno crypto code:  host/gnoverify/gnoverify -vectors vectors.txt
// Build and run: tools/test_host.sh
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "gno_crypto.h"

static int failures;
#define CHECK(c, ...) do { if (!(c)) { failures++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

static size_t unhex(const char *s, uint8_t *out, size_t max)
{
    size_t n = strlen(s) / 2;
    if (n > max) return 0;
    for (size_t i = 0; i < n; i++) sscanf(s + 2 * i, "%2hhx", &out[i]);
    return n;
}

int main(int argc, char **argv)
{
    FILE *f = fopen(argc > 1 ? argv[1] : "vectors.txt", "r");
    if (!f) { perror("vectors"); return 2; }
    char line[1024];
    int keys = 0, sigs = 0;
    while (fgets(line, sizeof(line), f)) {
        char a[200], b[200], c[200], d[200];
        if (line[0] == 'K' && sscanf(line, "K %199s %199s %199s %199s", a, b, c, d) == 4) {
            uint8_t pub65[65], want33[33], h160[20], got33[33];
            unhex(a, pub65, 65); unhex(b, want33, 33); unhex(c, h160, 20);
            CHECK(gno_pubkey_compress(pub65, got33) && memcmp(got33, want33, 33) == 0, "compress %s", a);
            char addr[GNO_ADDR_MAX];
            CHECK(gno_address_from_hash160(h160, addr, sizeof(addr)) && strcmp(addr, d) == 0, "address %s != %s", addr, d);
            keys++;
        } else if (line[0] == 'S' && sscanf(line, "S %199s %199s %199s", a, b, c) == 3) {
            uint8_t der[80], want[64], rs[64];
            size_t der_len = unhex(a, der, sizeof(der));
            unhex(b, want, 64);
            CHECK(gno_der_to_rs(der, der_len, rs), "der parse %s", a);
            int changed = gno_rs_normalize_low_s(rs);
            CHECK(changed == atoi(c), "low-S changed %d want %s", changed, c);
            CHECK(memcmp(rs, want, 64) == 0, "rs mismatch for %s", a);
            CHECK(gno_rs_is_canonical(rs), "not canonical");
            CHECK(!gno_rs_normalize_low_s(rs), "normalize not idempotent");
            // Malformed DER must be rejected.
            der[1] ^= 1;
            CHECK(!gno_der_to_rs(der, der_len, rs), "bad length accepted");
            der[1] ^= 1;
            der[0] = 0x31;
            CHECK(!gno_der_to_rs(der, der_len, rs), "bad tag accepted");
            CHECK(!gno_der_to_rs(der, der_len - 1, rs), "truncated accepted");
            sigs++;
        }
    }
    fclose(f);
    // 65-byte input that is not an uncompressed point.
    uint8_t bad[65] = {0x02};
    uint8_t out[33];
    CHECK(!gno_pubkey_compress(bad, out), "compressed input accepted");
    printf("%d keys, %d signatures, %d failures\n", keys, sigs, failures);
    return failures || keys == 0 || sigs == 0;
}
