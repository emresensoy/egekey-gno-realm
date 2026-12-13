// Host test: firmware BIP39 / BIP32 code (components/gno_hd) against vectors made with the
// official gno code and gnokey's keybase (gnoverify -hdvectors).
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "gno_crypto.h"
#include "gno_hd.h"

static int hexbytes(const char *s, uint8_t *out, size_t max)
{
    size_t n = strlen(s);
    if (n % 2 || n / 2 > max) {
        return -1;
    }
    for (size_t i = 0; i < n / 2; i++) {
        unsigned v;
        if (sscanf(s + 2 * i, "%2x", &v) != 1) {
            return -1;
        }
        out[i] = (uint8_t)v;
    }
    return (int)(n / 2);
}

int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "usage: hd_test vectors.txt\n");
        return 2;
    }
    FILE *f = fopen(argv[1], "r");
    if (!f) {
        perror(argv[1]);
        return 2;
    }
    static char line[4096];
    int n = 0, fail = 0;
    while (fgets(line, sizeof(line), f)) {
        char ent_h[80], pass_h[300], words[400], priv_h[80], pub_h[80], addr[80];
        unsigned account, index;
        if (sscanf(line, "H %79s %299s %u %u %399s %79s %79s %79s", ent_h, pass_h, &account, &index, words, priv_h,
                   pub_h, addr) != 8) {
            continue;
        }
        n++;
        uint8_t ent[32], want_priv[32], want_pub[33];
        char pass[GNO_HD_PASSPHRASE_MAX + 1] = "";
        if (hexbytes(ent_h, ent, 32) != 32 || hexbytes(priv_h, want_priv, 32) != 32 ||
            hexbytes(pub_h, want_pub, 33) != 33 ||
            (strcmp(pass_h, "-") && hexbytes(pass_h, (uint8_t *)pass, GNO_HD_PASSPHRASE_MAX) < 0)) {
            printf("vector %d: bad line\n", n);
            fail++;
            continue;
        }
        // Mnemonic, word by word, and the reverse lookup.
        char m[GNO_BIP39_MNEMONIC_MAX];
        gno_bip39_mnemonic(ent, m);
        for (char *p = words; *p; p++) {
            if (*p == ',') {
                *p = ' ';
            }
        }
        uint16_t idx[GNO_BIP39_WORDS];
        gno_bip39_indices(ent, idx);
        int lookup_ok = 1;
        for (int i = 0; i < GNO_BIP39_WORDS; i++) {
            lookup_ok &= gno_bip39_index(gno_bip39_word(idx[i])) == idx[i];
        }
        uint8_t priv[32], pub65[65], pub33[33];
        char a[GNO_ADDR_MAX];
        int ok = strcmp(m, words) == 0 && lookup_ok && gno_hd_derive(ent, pass, account, index, priv) &&
                 memcmp(priv, want_priv, 32) == 0 && gno_hd_pubkey(priv, pub65) && gno_pubkey_compress(pub65, pub33) &&
                 memcmp(pub33, want_pub, 33) == 0 && gno_address_from_pubkey(pub33, a, sizeof(a)) &&
                 strcmp(a, addr) == 0;
        if (!ok) {
            printf("vector %d FAILED (account %u index %u, %s)\n", n, account, index, addr);
            fail++;
        }
    }
    fclose(f);
    // Not in the list / bad input.
    int neg = gno_bip39_index("bitcoins") == -1 && gno_bip39_index("") == -1 && gno_bip39_word(2048) == NULL &&
              gno_bip39_index("abandon") == 0 && gno_bip39_index("zoo") == 2047;
    uint8_t z[32] = {0}, p[32], pub[65];
    char longpass[GNO_HD_PASSPHRASE_MAX + 2];
    memset(longpass, 'a', sizeof(longpass) - 1);
    longpass[sizeof(longpass) - 1] = '\0';
    neg = neg && !gno_hd_derive(z, longpass, 0, 0, p) && !gno_hd_derive(z, "", 0x80000000u, 0, p) && !gno_hd_pubkey(z, pub);
    if (!neg) {
        printf("negative checks FAILED\n");
        fail++;
    }
    printf("%d BIP39/BIP32 vectors (gnokey derivation), %d failures\n", n, fail);
    printf("RESULT: %s\n", fail == 0 && n > 0 ? "PASS" : "FAIL");
    return fail == 0 && n > 0 ? 0 : 1;
}
