// Mutation fuzzer for components/gno_tx (sign payload parser), for builds with
// -fsanitize=address,undefined. Two entry points share the checks below:
//   - built with -DLIBFUZZER and clang -fsanitize=fuzzer: coverage-guided libFuzzer target
//     (corpus from the vectors, dictionary fuzz_tx.dict);
//   - otherwise its own random mutator (plain gcc, no coverage). Seeds are the vectors written by
// "egekeytx vectors -gen" (P and X lines). Each round mutates a seed with JSON- and
// escape-aware edits, copies it into a buffer of exactly its length (so any read past the end
// hits ASan's redzone) and parses it. For every accepted payload it checks:
//   - serialising the parsed fields gives the input byte for byte;
//   - every string points inside the payload and every count / size is within its limit;
//   - each file body, decoded by an independent permissive JSON decoder, has the size and
//     SHA-256 the parser reported, and the package hash matches;
//   - a second parse gives the same result.
// Accepted mutants join the seed pool. A failing input is written to fuzz_fail.bin and the
// program aborts.
//
//   fuzz_tx <vectors> <rng seed> <seconds>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "gno_tx.h"
#include "mbedtls/sha256.h"

#define MAX_SEEDS 30000

static uint8_t *seeds[MAX_SEEDS];
static size_t seed_len[MAX_SEEDS];
static size_t nseeds;
static uint64_t rng;

static uint64_t rnd(void)
{
    rng ^= rng << 13;
    rng ^= rng >> 7;
    rng ^= rng << 17;
    return rng;
}

static size_t below(size_t n)
{
    return n ? (size_t)(rnd() % n) : 0;
}

static void add_seed(const uint8_t *p, size_t n)
{
    if (nseeds == MAX_SEEDS) {
        size_t i = below(MAX_SEEDS);
        free(seeds[i]);
        seeds[i] = malloc(n ? n : 1);
        memcpy(seeds[i], p, n);
        seed_len[i] = n;
        return;
    }
    seeds[nseeds] = malloc(n ? n : 1);
    memcpy(seeds[nseeds], p, n);
    seed_len[nseeds++] = n;
}

static const char *const TOKENS[] = {
    "\\", "\\\\", "\\\"", "\\n", "\\t", "\\r", "\\b", "\\f", "\\/", "\\u", "\\u00", "\\u0000", "\\u001f",
    "\\u003c", "\\u003C", "\\u003e", "\\u0026", "\\u0041", "\\u2028", "\\u2029", "\\ufffd", "\\ud800",
    "\\u00e9", "\\uDC00", "\"", "{", "}", "[", "]", ",", ":", "\"\"", "0", "00", "-1", "1e3",
    "18446744073709551615", "18446744073709551616", "9223372036854775807", "9223372036854775808",
    "ugnot", "1ugnot", "0ugnot", "\xc2\x80", "\xc0\x80", "\xe2\x80\xa8", "\xe2\x80\xa9", "\xed\xa0\x80",
    "\xef\xbf\xbd", "\xf0\x9f\x98\x80", "\xf4\x90\x80\x80", "\xf5\x80\x80\x80", "\xff", "\x80", "\x7f",
    "\x00", " ", "\n", "<", ">", "&",
    ",\"type\":{\"@type\":\"/gno.MemPackageType\",\"value\":\"MPUserAll\"}",
    ",\"type\":{\"@type\":\"/gno.MemPackageType\",\"value\":\"MPStdlibAll\"}",
    ",\"info\":null", ",\"max_send\":\"1ugnot\"", "\"max_send\":\"1ugnot\",",
    "{\"body\":\"\",\"name\":\"a.gno\"}", ",{\"body\":\"x\",\"name\":\"a.gno\"}",
    "/vm.m_run", "/vm.m_addpkg", "/vm.m_call", "/bank.MsgSend", "gno.land/r/", "gno.land/p/", "main",
    "g1qyqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqewm776",
};
#define NTOKENS (sizeof(TOKENS) / sizeof(TOKENS[0]))

// Mutates b[0..*n) in place (capacity cap).
static void mutate(uint8_t *b, size_t *n, size_t cap)
{
    int rounds = 1 + (int)below(6);
    for (int r = 0; r < rounds; r++) {
        size_t len = *n, at = below(len + 1);
        switch (below(11)) {
        case 0: // flip a bit
            if (len) b[below(len)] ^= (uint8_t)(1u << below(8));
            break;
        case 1: // random byte
            if (len) b[below(len)] = (uint8_t)rnd();
            break;
        case 2: // insert a token
        case 3: {
            const char *t = TOKENS[below(NTOKENS)];
            size_t tl = strlen(t);
            if (t[0] == 0) tl = 1;   // the "\x00" token
            if (len + tl <= cap) {
                memmove(b + at + tl, b + at, len - at);
                memcpy(b + at, t, tl);
                *n = len + tl;
            }
            break;
        }
        case 4: { // delete a range
            size_t k = 1 + below(16);
            if (at + k <= len) {
                memmove(b + at, b + at + k, len - at - k);
                *n = len - k;
            }
            break;
        }
        case 5: { // duplicate a range
            size_t k = 1 + below(64);
            if (at + k <= len && len + k <= cap) {
                memmove(b + at + k, b + at, len - at);
                *n = len + k;
            }
            break;
        }
        case 6: { // splice the tail of another seed
            size_t s = below(nseeds), from = below(seed_len[s] + 1);
            size_t k = seed_len[s] - from;
            if (at + k <= cap) {
                memcpy(b + at, seeds[s] + from, k);
                *n = at + k;
            }
            break;
        }
        case 7: // truncate
            *n = at;
            break;
        case 8: { // corrupt the character after an escape
            for (size_t i = at; i + 1 < len; i++) {
                if (b[i] == '\\') {
                    static const char repl[] = "uUnN0aAfFgx\"\\/ 9";
                    b[i + 1 + below(len - i - 1 < 5 ? len - i - 1 : 5)] = (uint8_t)repl[below(sizeof(repl) - 1)];
                    break;
                }
            }
            break;
        }
        case 9: // change a digit
            for (size_t i = at; i < len; i++) {
                if (b[i] >= '0' && b[i] <= '9') {
                    b[i] = (uint8_t)('0' + below(10));
                    break;
                }
            }
            break;
        case 10: { // swap two bytes
            if (len > 1) {
                size_t i = below(len), j = below(len);
                uint8_t t = b[i];
                b[i] = b[j];
                b[j] = t;
            }
            break;
        }
        }
    }
}

static void fail(const char *why, const uint8_t *p, size_t n)
{
    fprintf(stderr, "INVARIANT FAILED: %s (len %zu)\n", why, n);
    FILE *f = fopen("fuzz_fail.bin", "wb");
    if (f) {
        fwrite(p, 1, n, f);
        fclose(f);
    }
    abort();
}

static int hexv(uint8_t c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

// Independent, permissive JSON string decoder (any standard escape, surrogate pairs) into SHA-256.
static size_t ref_decode(gno_str_t s, uint8_t out[32])
{
    mbedtls_sha256_context c;
    mbedtls_sha256_init(&c);
    mbedtls_sha256_starts(&c, 0);
    size_t size = 0;
    const uint8_t *p = (const uint8_t *)s.p;
    for (size_t i = 0; i < s.len;) {
        uint8_t o[4];
        size_t no = 0;
        if (p[i] != '\\') {
            o[no++] = p[i++];
        } else {
            uint8_t e = p[i + 1];
            i += 2;
            switch (e) {
            case 'n': o[no++] = '\n'; break;
            case 't': o[no++] = '\t'; break;
            case 'r': o[no++] = '\r'; break;
            case 'b': o[no++] = '\b'; break;
            case 'f': o[no++] = '\f'; break;
            case '/': o[no++] = '/'; break;
            case 'u': {
                unsigned v = 0;
                for (int k = 0; k < 4; k++) v = v << 4 | (unsigned)hexv(p[i + k]);
                i += 4;
                if (v < 0x80) {
                    o[no++] = (uint8_t)v;
                } else if (v < 0x800) {
                    o[no++] = (uint8_t)(0xC0 | v >> 6);
                    o[no++] = (uint8_t)(0x80 | (v & 63));
                } else {
                    o[no++] = (uint8_t)(0xE0 | v >> 12);
                    o[no++] = (uint8_t)(0x80 | ((v >> 6) & 63));
                    o[no++] = (uint8_t)(0x80 | (v & 63));
                }
                break;
            }
            default: o[no++] = e;
            }
        }
        mbedtls_sha256_update(&c, o, no);
        size += no;
    }
    mbedtls_sha256_finish(&c, out);
    mbedtls_sha256_free(&c);
    return size;
}

static int name_cmp(gno_str_t a, gno_str_t b)
{
    size_t n = a.len < b.len ? a.len : b.len;
    int r = memcmp(a.p, b.p, n);
    return r ? r : (a.len < b.len ? -1 : a.len > b.len);
}

static void in_payload(gno_str_t s, const uint8_t *p, size_t n, const char *what)
{
    if (s.len && ((const uint8_t *)s.p < p || (const uint8_t *)s.p + s.len > p + n)) fail(what, p, n);
}

static void check_accepted(const uint8_t *p, size_t n, const gno_tx_t *tx)
{
    static char again[GNO_TX_MAX_PAYLOAD + 1];
    size_t m = gno_tx_serialize(tx, again, sizeof(again));
    if (m != n || memcmp(again, p, n) != 0) fail("re-serialisation differs", p, n);
    in_payload(tx->chain_id, p, n, "chain_id");
    in_payload(tx->memo, p, n, "memo");
    if (tx->nargs > GNO_TX_MAX_ARGS || tx->nfiles > GNO_TX_MAX_FILES) fail("count limit", p, n);
    for (size_t i = 0; i < tx->nargs; i++) in_payload(tx->args[i], p, n, "arg");
    if (tx->type == GNO_MSG_RUN || tx->type == GNO_MSG_ADDPKG) {
        if (tx->nfiles == 0 || tx->pkg_bytes > GNO_TX_MAX_PKG_BYTES) fail("package limits", p, n);
        size_t total = 0;
        static const char hexd[] = "0123456789abcdef";
        mbedtls_sha256_context c;
        mbedtls_sha256_init(&c);
        mbedtls_sha256_starts(&c, 0);
        // package hash, recomputed with a simple selection order
        int used[GNO_TX_MAX_FILES] = {0};
        for (size_t k = 0; k < tx->nfiles; k++) {
            size_t best = SIZE_MAX;
            for (size_t i = 0; i < tx->nfiles; i++) {
                if (!used[i] && (best == SIZE_MAX || name_cmp(tx->files[i].name, tx->files[best].name) < 0)) best = i;
            }
            used[best] = 1;
            const gno_tx_file_t *f = &tx->files[best];
            char h[66];
            for (int b = 0; b < 32; b++) {
                h[2 * b] = hexd[f->sha256[b] >> 4];
                h[2 * b + 1] = hexd[f->sha256[b] & 15];
            }
            h[64] = h[65] = ' ';
            mbedtls_sha256_update(&c, (const unsigned char *)h, 66);
            mbedtls_sha256_update(&c, (const unsigned char *)f->name.p, f->name.len);
            mbedtls_sha256_update(&c, (const unsigned char *)"\n", 1);
        }
        uint8_t ph[32];
        mbedtls_sha256_finish(&c, ph);
        mbedtls_sha256_free(&c);
        if (memcmp(ph, tx->pkg_sha256, 32) != 0) fail("package hash", p, n);
        for (size_t i = 0; i < tx->nfiles; i++) {
            const gno_tx_file_t *f = &tx->files[i];
            in_payload(f->name, p, n, "file name");
            in_payload(f->body, p, n, "file body");
            uint8_t h[32];
            size_t sz = ref_decode(f->body, h);
            if (sz != f->size || memcmp(h, f->sha256, 32) != 0) fail("decoded body differs", p, n);
            for (size_t j = 0; j < i; j++) {
                if (name_cmp(tx->files[j].name, f->name) == 0) fail("duplicate file name accepted", p, n);
            }
            total += f->size;
        }
        if (total != tx->pkg_bytes) fail("pkg_bytes", p, n);
    }
}

#ifdef LIBFUZZER
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t n)
{
    static gno_tx_t tx, tx2;
    if (n > GNO_TX_MAX_PAYLOAD + 64) {
        return 0;
    }
    uint8_t *p = malloc(n ? n : 1);   // exactly n bytes
    memcpy(p, data, n);
    size_t off = 0;
    if (gno_tx_parse(p, n, &tx, &off) == GNO_TX_OK) {
        check_accepted(p, n, &tx);
        size_t off2;
        if (gno_tx_parse(p, n, &tx2, &off2) != GNO_TX_OK || memcmp(&tx, &tx2, sizeof(tx)) != 0) {
            fail("second parse differs", p, n);
        }
    } else if (off > n) {
        fail("error offset past the end", p, n);
    }
    free(p);
    return 0;
}
#else
int main(int argc, char **argv)
{
    if (argc != 4) {
        fprintf(stderr, "usage: fuzz_tx vectors seed seconds\n");
        return 2;
    }
    rng = strtoull(argv[2], NULL, 10) * 0x9E3779B97F4A7C15ull | 1;
    int seconds = atoi(argv[3]);
    FILE *f = fopen(argv[1], "r");
    if (!f) {
        perror(argv[1]);
        return 2;
    }
    static char line[4 * GNO_TX_MAX_PAYLOAD + 8];
    static uint8_t tmp[2 * GNO_TX_MAX_PAYLOAD];
    while (fgets(line, sizeof(line), f)) {
        if (line[0] != 'P' && line[0] != 'X') continue;
        size_t hl = strcspn(line + 2, "\r\n"), n = hl / 2;
        if (n > sizeof(tmp)) continue;
        for (size_t i = 0; i < n; i++) tmp[i] = (uint8_t)(hexv((uint8_t)line[2 + 2 * i]) << 4 | hexv((uint8_t)line[3 + 2 * i]));
        add_seed(tmp, n);
    }
    fclose(f);
    printf("%zu seeds\n", nseeds);

    static gno_tx_t tx, tx2;
    uint64_t execs = 0, accepted = 0, accepted_pkg = 0;
    time_t start = time(NULL), last = start;
    for (;;) {
        size_t s = below(nseeds), n = seed_len[s];
        memcpy(tmp, seeds[s], n);
        mutate(tmp, &n, sizeof(tmp));
        uint8_t *p = malloc(n ? n : 1);   // exactly n bytes: reads past the end hit ASan
        memcpy(p, tmp, n);
        size_t off = 0;
        gno_tx_err_t err = gno_tx_parse(p, n, &tx, &off);
        execs++;
        if (err == GNO_TX_OK) {
            accepted++;
            if (tx.type == GNO_MSG_RUN || tx.type == GNO_MSG_ADDPKG) accepted_pkg++;
            check_accepted(p, n, &tx);
            size_t off2;
            if (gno_tx_parse(p, n, &tx2, &off2) != GNO_TX_OK || memcmp(&tx, &tx2, sizeof(tx)) != 0) {
                fail("second parse differs", p, n);
            }
            add_seed(p, n);
        } else if (off > n) {
            fail("error offset past the end", p, n);
        }
        free(p);
        if ((execs & 1023) == 0) {
            time_t now = time(NULL);
            if (now - last >= 60) {
                printf("%ld s: %" PRIu64 " execs, %" PRIu64 " accepted (%" PRIu64 " packages), %zu seeds\n",
                       (long)(now - start), execs, accepted, accepted_pkg, nseeds);
                fflush(stdout);
                last = now;
            }
            if (now - start >= seconds) break;
        }
    }
    printf("DONE: %" PRIu64 " execs, %" PRIu64 " accepted (%" PRIu64 " packages), no failures\n", execs, accepted,
           accepted_pkg);
    return 0;
}
#endif
