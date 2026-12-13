// Host test for components/gno_tx (sign payload parser). Reads the vectors written by
// "egekeytx vectors -gen" and prints one result line per vector:
//   A <json of the parsed fields>   accepted
//   R <error> @<offset>             rejected
// "egekeytx vectors -check" then rebuilds every accepted payload from the printed fields
// with the official gno code. This program also fails on its own if a P (valid) vector is
// rejected or an X (must-reject) vector is accepted.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>

#include "gno_tx.h"

static size_t unhex(const char *s, size_t n, uint8_t *out, size_t max)
{
    if (n % 2 || n / 2 > max) return (size_t)-1;
    for (size_t i = 0; i < n / 2; i++) {
        unsigned v;
        if (sscanf(s + 2 * i, "%2x", &v) != 1) return (size_t)-1;
        out[i] = (uint8_t)v;
    }
    return n / 2;
}

static void hexstr(FILE *o, gno_str_t s)
{
    fputc('"', o);
    for (size_t i = 0; i < s.len; i++) fprintf(o, "%02x", (uint8_t)s.p[i]);
    fputc('"', o);
}

int main(int argc, char **argv)
{
    if (argc != 3) { fprintf(stderr, "usage: tx_test vectors results\n"); return 2; }
    FILE *f = fopen(argv[1], "r"), *o = fopen(argv[2], "w");
    if (!f || !o) { perror("open"); return 2; }
    static char line[4 * GNO_TX_MAX_PAYLOAD + 8];
    static uint8_t buf[2 * GNO_TX_MAX_PAYLOAD];
    int failures = 0, n = 0;
    while (fgets(line, sizeof(line), f)) {
        size_t hl = strcspn(line + 2, "\r\n");
        size_t len = unhex(line + 2, hl, buf, sizeof(buf));
        if (len == (size_t)-1) { fprintf(stderr, "bad vector line %d\n", n + 1); return 2; }
        n++;
        static gno_tx_t tx;
        size_t off = 0;
        gno_tx_err_t err = gno_tx_parse(buf, len, &tx, &off);
        if (err) {
            fprintf(o, "R %s @%zu\n", gno_tx_err_name(err), off);
            if (line[0] == 'P') { failures++; printf("FAIL line %d: valid payload rejected (%s @%zu)\n", n, gno_tx_err_name(err), off); }
            continue;
        }
        if (line[0] == 'X') { failures++; printf("FAIL line %d: must-reject payload accepted\n", n); }
        fprintf(o, "A {\"account_number\":\"%" PRIu64 "\",\"sequence\":\"%" PRIu64 "\",\"chain_id\":", tx.account_number, tx.sequence);
        hexstr(o, tx.chain_id);
        fprintf(o, ",\"fee\":\"%" PRIu64 "\",\"gas\":\"%" PRIu64 "\",\"memo\":", tx.fee_ugnot, tx.gas_wanted);
        hexstr(o, tx.memo);
        if (tx.type == GNO_MSG_SEND) {
            fprintf(o, ",\"type\":\"send\",\"from\":");
            hexstr(o, tx.from);
            fprintf(o, ",\"to\":");
            hexstr(o, tx.to);
            fprintf(o, ",\"amount\":\"%" PRIu64 "\"}\n", tx.amount_ugnot);
        } else if (tx.type == GNO_MSG_RUN || tx.type == GNO_MSG_ADDPKG) {
            if (tx.type == GNO_MSG_RUN) {
                fprintf(o, ",\"type\":\"run\",\"caller\":");
                hexstr(o, tx.caller);
                fprintf(o, ",\"max_send\":\"%" PRIu64 "\"", tx.max_send_ugnot);
            } else {
                fprintf(o, ",\"type\":\"addpkg\",\"creator\":");
                hexstr(o, tx.creator);
            }
            fprintf(o, ",\"pkg\":");
            hexstr(o, tx.pkg_path);
            fprintf(o, ",\"pkg_name\":");
            hexstr(o, tx.pkg_name);
            fprintf(o, ",\"pkg_type\":\"%.*s\"", (int)tx.pkg_type.len, tx.pkg_type.p);
            fprintf(o, ",\"send\":\"%" PRIu64 "\",\"max_deposit\":\"%" PRIu64 "\",\"files\":[", tx.send_ugnot,
                    tx.max_deposit_ugnot);
            size_t total = 0;
            for (size_t i = 0; i < tx.nfiles; i++) {
                fprintf(o, "%s{\"name\":", i ? "," : "");
                hexstr(o, tx.files[i].name);
                fprintf(o, ",\"size\":%zu,\"sha256\":\"", tx.files[i].size);
                for (int k = 0; k < 32; k++) fprintf(o, "%02x", tx.files[i].sha256[k]);
                fprintf(o, "\"}");
                total += tx.files[i].size;
            }
            fprintf(o, "],\"pkg_sha256\":\"");
            for (int k = 0; k < 32; k++) fprintf(o, "%02x", tx.pkg_sha256[k]);
            fprintf(o, "\"}\n");
            if (total != tx.pkg_bytes) { failures++; printf("FAIL line %d: pkg_bytes %zu != %zu\n", n, tx.pkg_bytes, total); }
        } else {
            fprintf(o, ",\"type\":\"call\",\"caller\":");
            hexstr(o, tx.caller);
            fprintf(o, ",\"pkg\":");
            hexstr(o, tx.pkg_path);
            fprintf(o, ",\"func\":");
            hexstr(o, tx.func);
            fprintf(o, ",\"send\":\"%" PRIu64 "\",\"max_deposit\":\"%" PRIu64 "\",\"args\":[", tx.send_ugnot, tx.max_deposit_ugnot);
            for (size_t i = 0; i < tx.nargs; i++) { if (i) fputc(',', o); hexstr(o, tx.args[i]); }
            fprintf(o, "]}\n");
        }
    }
    fclose(f);
    fclose(o);

    char t[32];
    struct { uint64_t v; const char *want; } fmt[] = {
        {0, "0 GNOT"}, {1, "0.000001 GNOT"}, {1000000, "1 GNOT"}, {1500000, "1.5 GNOT"},
        {123456789, "123.456789 GNOT"}, {UINT64_MAX, "18446744073709.551615 GNOT"},
    };
    for (size_t i = 0; i < sizeof(fmt) / sizeof(fmt[0]); i++) {
        gno_tx_format_gnot(fmt[i].v, t, sizeof(t));
        if (strcmp(t, fmt[i].want)) { failures++; printf("FAIL format %s != %s\n", t, fmt[i].want); }
    }
    printf("%d payloads parsed, %d failures\n", n, failures);
    return failures ? 1 : 0;
}
