#include "gno_tx.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#include "gno_crypto.h"
#include "mbedtls/sha256.h"

#define I64_MAX ((uint64_t)INT64_MAX)

typedef struct {
    const char *s;
    size_t len;
    size_t pos;
    gno_tx_err_t err;
} cursor_t;

static bool fail(cursor_t *c, gno_tx_err_t err)
{
    if (c->err == GNO_TX_OK) {
        c->err = err;
    }
    return false;
}

static bool lit(cursor_t *c, const char *want)
{
    size_t n = strlen(want);
    if (c->err || c->len - c->pos < n || memcmp(c->s + c->pos, want, n) != 0) {
        return fail(c, GNO_TX_ERR_SYNTAX);
    }
    c->pos += n;
    return true;
}

static bool peek(const cursor_t *c, const char *want)
{
    size_t n = strlen(want);
    return !c->err && c->len - c->pos >= n && memcmp(c->s + c->pos, want, n) == 0;
}

// Printable ASCII that encoding/json writes unescaped (Go escapes <, > and & by default).
static bool plain_char(char ch)
{
    return ch >= 0x20 && ch <= 0x7E && ch != '"' && ch != '\\' && ch != '<' && ch != '>' && ch != '&';
}

// Reads the characters of a JSON string value up to (not including) its closing quote.
static bool text(cursor_t *c, gno_str_t *out, size_t max_len)
{
    if (c->err) {
        return false;
    }
    size_t start = c->pos;
    while (c->pos < c->len && c->s[c->pos] != '"') {
        if (!plain_char(c->s[c->pos])) {
            return fail(c, GNO_TX_ERR_TEXT);
        }
        c->pos++;
    }
    if (c->pos >= c->len) {
        return fail(c, GNO_TX_ERR_SYNTAX);
    }
    out->p = c->s + start;
    out->len = c->pos - start;
    if (out->len > max_len) {
        c->pos = start;
        return fail(c, GNO_TX_ERR_TEXT);
    }
    return true;
}

static bool digits_value(const char *p, size_t n, uint64_t max, uint64_t *v)
{
    if (n == 0 || n > 20 || (n > 1 && p[0] == '0')) {
        return false;
    }
    uint64_t x = 0;
    for (size_t i = 0; i < n; i++) {
        if (p[i] < '0' || p[i] > '9') {
            return false;
        }
        uint64_t d = (uint64_t)(p[i] - '0');
        if (x > (UINT64_MAX - d) / 10) {
            return false;
        }
        x = x * 10 + d;
    }
    if (x > max) {
        return false;
    }
    *v = x;
    return true;
}

// Decimal number inside a JSON string (amino renders 64-bit integers as strings).
static bool number(cursor_t *c, uint64_t *v, uint64_t max)
{
    gno_str_t s;
    if (!text(c, &s, 20)) {
        return fail(c, GNO_TX_ERR_NUMBER);
    }
    if (!digits_value(s.p, s.len, max, v)) {
        c->pos -= s.len;
        return fail(c, GNO_TX_ERR_NUMBER);
    }
    return true;
}

// "<n>ugnot" with n > 0 (std.Coin / one-coin std.Coins), or "" if allow_empty (no coins).
static bool coins(cursor_t *c, uint64_t *v, bool allow_empty)
{
    gno_str_t s;
    if (!text(c, &s, 32)) {
        return fail(c, GNO_TX_ERR_COIN);
    }
    *v = 0;
    if (s.len == 0 && allow_empty) {
        return true;
    }
    if (s.len > 5 && memcmp(s.p + s.len - 5, "ugnot", 5) == 0 && digits_value(s.p, s.len - 5, I64_MAX, v) &&
        *v > 0) {
        return true;
    }
    c->pos -= s.len;
    return fail(c, GNO_TX_ERR_COIN);
}

static bool address(cursor_t *c, gno_str_t *out)
{
    if (!text(c, out, 40)) {
        return fail(c, GNO_TX_ERR_ADDRESS);
    }
    if (!gno_address_valid(out->p, out->len)) {
        c->pos -= out->len;
        return fail(c, GNO_TX_ERR_ADDRESS);
    }
    return true;
}

static bool chain_id_ok(gno_str_t s)
{
    if (s.len == 0 || s.len > GNO_TX_MAX_CHAIN_ID) {
        return false;
    }
    for (size_t i = 0; i < s.len; i++) {
        char ch = s.p[i];
        if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '.' || ch == '_')) {
            return false;
        }
    }
    return true;
}

static bool func_ok(gno_str_t s)
{
    if (s.len == 0 || s.len > GNO_TX_MAX_FUNC || (s.p[0] >= '0' && s.p[0] <= '9')) {
        return false;
    }
    for (size_t i = 0; i < s.len; i++) {
        char ch = s.p[i];
        if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_')) {
            return false;
        }
    }
    return true;
}

// Realm paths ("gno.land/r/"), and with allow_pure also pure packages ("gno.land/p/"),
// followed by lower-case path segments.
static bool pkg_path_ok(gno_str_t s, bool allow_pure)
{
    static const char prefix[] = "gno.land/r/";
    size_t pl = sizeof(prefix) - 1;
    if (s.len <= pl || memcmp(s.p, prefix, pl - 2) != 0 || s.p[s.len - 1] == '/' || s.p[pl - 1] != '/' ||
        !(s.p[pl - 2] == 'r' || (allow_pure && s.p[pl - 2] == 'p'))) {
        return false;
    }
    for (size_t i = pl; i < s.len; i++) {
        char ch = s.p[i];
        if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_' || ch == '-' || ch == '.' ||
              ch == '/')) {
            return false;
        }
        if (ch == '/' && s.p[i - 1] == '/') {
            return false;
        }
    }
    return true;
}

static bool checked(cursor_t *c, bool ok, size_t len, gno_tx_err_t err)
{
    if (c->err) {
        return false;
    }
    if (!ok) {
        c->pos -= len;
        return fail(c, err);
    }
    return true;
}

static void parse_send(cursor_t *c, gno_tx_t *tx)
{
    tx->type = GNO_MSG_SEND;
    lit(c, "\",\"amount\":\"");
    coins(c, &tx->amount_ugnot, false);
    lit(c, "\",\"from_address\":\"");
    address(c, &tx->from);
    lit(c, "\",\"to_address\":\"");
    address(c, &tx->to);
    lit(c, "\"}");
}

static void parse_call(cursor_t *c, gno_tx_t *tx)
{
    tx->type = GNO_MSG_CALL;
    lit(c, "\",");
    if (peek(c, "\"args\":[")) {
        lit(c, "\"args\":[");
        for (;;) {
            if (tx->nargs == GNO_TX_MAX_ARGS) {
                fail(c, GNO_TX_ERR_TEXT);
                return;
            }
            lit(c, "\"");
            text(c, &tx->args[tx->nargs++], GNO_TX_MAX_TEXT);
            lit(c, "\"");
            if (c->err || !peek(c, ",")) {
                break;
            }
            lit(c, ",");
        }
        lit(c, "],");
    }
    lit(c, "\"caller\":\"");
    address(c, &tx->caller);
    lit(c, "\",\"func\":\"");
    text(c, &tx->func, GNO_TX_MAX_FUNC);
    checked(c, func_ok(tx->func), tx->func.len, GNO_TX_ERR_FIELD);
    lit(c, "\",\"max_deposit\":\"");
    coins(c, &tx->max_deposit_ugnot, true);
    lit(c, "\",\"pkg_path\":\"");
    text(c, &tx->pkg_path, GNO_TX_MAX_TEXT);
    checked(c, pkg_path_ok(tx->pkg_path, false), tx->pkg_path.len, GNO_TX_ERR_FIELD);
    lit(c, "\",\"send\":\"");
    coins(c, &tx->send_ugnot, true);
    lit(c, "\"}");
}

// ---- packages (MsgRun, MsgAddPackage) ----

static int hex_digit(char ch)
{
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    return -1;   // Go writes lower-case hex only
}

// Length of the valid UTF-8 sequence (2..4 bytes) at p, or 0. Rejects what Go's utf8.DecodeRune
// rejects (overlong forms, surrogates, above U+10FFFF) and U+2028 / U+2029, which Go escapes.
static size_t utf8_seq(const unsigned char *p, size_t avail)
{
    unsigned char b = p[0];
    size_t n;
    unsigned char lo = 0x80, hi = 0xBF;
    if (b >= 0xC2 && b <= 0xDF) {
        n = 2;
    } else if (b >= 0xE0 && b <= 0xEF) {
        n = 3;
        if (b == 0xE0) lo = 0xA0;
        if (b == 0xED) hi = 0x9F;
    } else if (b >= 0xF0 && b <= 0xF4) {
        n = 4;
        if (b == 0xF0) lo = 0x90;
        if (b == 0xF4) hi = 0x8F;
    } else {
        return 0;
    }
    if (avail < n || p[1] < lo || p[1] > hi) {
        return 0;
    }
    for (size_t i = 2; i < n; i++) {
        if (p[i] < 0x80 || p[i] > 0xBF) {
            return 0;
        }
    }
    if (n == 3 && b == 0xE2 && p[1] == 0x80 && (p[2] == 0xA8 || p[2] == 0xA9)) {
        return 0;
    }
    return n;
}

// A file body: a JSON string exactly as Go's encoding/json writes it (see gno_tx.h). Decodes it
// into SHA-256 without keeping the decoded bytes. *budget is what the package may still hold.
static bool body(cursor_t *c, gno_tx_file_t *f, size_t *budget)
{
    if (c->err) {
        return false;
    }
    const unsigned char *s = (const unsigned char *)c->s;
    size_t start = c->pos, size = 0;
    mbedtls_sha256_context sha;
    mbedtls_sha256_init(&sha);
    mbedtls_sha256_starts(&sha, 0);
    uint8_t buf[64];
    size_t nb = 0;
    bool ok = true, too_big = false;
    while (ok && c->pos < c->len && s[c->pos] != '"') {
        uint8_t out[4];
        size_t no = 0;
        unsigned char ch = s[c->pos];
        if (ch == '\\') {
            char e = c->pos + 1 < c->len ? (char)s[c->pos + 1] : 0;
            size_t adv = 2;
            switch (e) {
            case '"': out[no++] = '"'; break;
            case '\\': out[no++] = '\\'; break;
            case 'b': out[no++] = 0x08; break;
            case 'f': out[no++] = 0x0C; break;
            case 'n': out[no++] = '\n'; break;
            case 'r': out[no++] = '\r'; break;
            case 't': out[no++] = '\t'; break;
            case 'u': {
                unsigned v = 0;
                for (int i = 0; i < 4; i++) {
                    int d = c->pos + 2 + i < c->len ? hex_digit((char)s[c->pos + 2 + i]) : -1;
                    if (d < 0) {
                        ok = false;
                        break;
                    }
                    v = v << 4 | (unsigned)d;
                }
                adv = 6;
                if (!ok) {
                    break;
                }
                if ((v < 0x20 && v != 0x08 && v != 0x09 && v != 0x0A && v != 0x0C && v != 0x0D) || v == '<' ||
                    v == '>' || v == '&') {
                    out[no++] = (uint8_t)v;
                } else if (v == 0x2028 || v == 0x2029) {
                    out[no++] = 0xE2;
                    out[no++] = 0x80;
                    out[no++] = (uint8_t)(v == 0x2028 ? 0xA8 : 0xA9);
                } else {
                    ok = false;   // includes \ufffd: the sender's file was not valid UTF-8
                }
                break;
            }
            default:
                ok = false;
            }
            if (ok) {
                c->pos += adv;
            }
        } else if (ch < 0x80) {
            if (ch < 0x20 || ch == '<' || ch == '>' || ch == '&') {
                ok = false;
            } else {
                out[no++] = ch;
                c->pos++;
            }
        } else {
            size_t n = utf8_seq(s + c->pos, c->len - c->pos);
            if (n == 0) {
                ok = false;
            } else {
                memcpy(out, s + c->pos, n);
                no = n;
                c->pos += n;
            }
        }
        if (ok && no > *budget - size) {
            ok = false;
            too_big = true;
        }
        for (size_t i = 0; ok && i < no; i++) {
            buf[nb++] = out[i];
            if (nb == sizeof(buf)) {
                mbedtls_sha256_update(&sha, buf, nb);
                nb = 0;
            }
        }
        size += no;
    }
    if (ok && c->pos >= c->len) {
        mbedtls_sha256_free(&sha);
        return fail(c, GNO_TX_ERR_SYNTAX);
    }
    if (!ok) {
        mbedtls_sha256_free(&sha);
        return fail(c, too_big ? GNO_TX_ERR_PACKAGE : GNO_TX_ERR_TEXT);
    }
    mbedtls_sha256_update(&sha, buf, nb);
    mbedtls_sha256_finish(&sha, f->sha256);
    mbedtls_sha256_free(&sha);
    f->body.p = c->s + start;
    f->body.len = c->pos - start;
    f->size = size;
    *budget -= size;
    return true;
}

// gno's file name pattern, limited to GNO_TX_MAX_FILE_NAME characters of [A-Za-z0-9._-].
static bool file_name_ok(gno_str_t s)
{
    if (s.len == 0 || s.len > GNO_TX_MAX_FILE_NAME) {
        return false;
    }
    for (size_t i = 0; i < s.len; i++) {
        char ch = s.p[i];
        if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_' ||
              ch == '-' || ch == '.')) {
            return false;
        }
    }
    return true;
}

static bool pkg_name_ok(gno_str_t s)
{
    if (s.len == 0 || s.len > GNO_TX_MAX_PKG_NAME || s.p[0] < 'a' || s.p[0] > 'z') {
        return false;
    }
    for (size_t i = 1; i < s.len; i++) {
        char ch = s.p[i];
        if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_')) {
            return false;
        }
    }
    return true;
}

static int str_cmp(gno_str_t a, gno_str_t b)
{
    size_t n = a.len < b.len ? a.len : b.len;
    int r = memcmp(a.p, b.p, n);
    return r ? r : (a.len < b.len ? -1 : a.len > b.len);
}

// SHA-256 of "<hex>  <name>\n" lines sorted by name; false on a duplicate name.
static bool package_hash(gno_tx_t *tx)
{
    uint8_t order[GNO_TX_MAX_FILES];
    for (size_t i = 0; i < tx->nfiles; i++) {
        size_t j = i;
        while (j > 0 && str_cmp(tx->files[order[j - 1]].name, tx->files[i].name) > 0) {
            order[j] = order[j - 1];
            j--;
        }
        order[j] = (uint8_t)i;
    }
    mbedtls_sha256_context sha;
    mbedtls_sha256_init(&sha);
    mbedtls_sha256_starts(&sha, 0);
    static const char hexd[] = "0123456789abcdef";
    bool ok = true;
    for (size_t k = 0; k < tx->nfiles; k++) {
        const gno_tx_file_t *f = &tx->files[order[k]];
        if (k > 0 && str_cmp(tx->files[order[k - 1]].name, f->name) == 0) {
            ok = false;
            break;
        }
        char h[66];
        for (int i = 0; i < 32; i++) {
            h[2 * i] = hexd[f->sha256[i] >> 4];
            h[2 * i + 1] = hexd[f->sha256[i] & 15];
        }
        h[64] = ' ';
        h[65] = ' ';
        mbedtls_sha256_update(&sha, (const unsigned char *)h, sizeof(h));
        mbedtls_sha256_update(&sha, (const unsigned char *)f->name.p, f->name.len);
        mbedtls_sha256_update(&sha, (const unsigned char *)"\n", 1);
    }
    mbedtls_sha256_finish(&sha, tx->pkg_sha256);
    mbedtls_sha256_free(&sha);
    return ok;
}

// "package":{"files":[...],"name":"...","path":"..."} (the leading "package": already read).
static void parse_package(cursor_t *c, gno_tx_t *tx, bool run)
{
    size_t budget = GNO_TX_MAX_PKG_BYTES;
    lit(c, "{\"files\":[");
    for (;;) {
        if (c->err) {
            return;
        }
        if (tx->nfiles == GNO_TX_MAX_FILES) {
            fail(c, GNO_TX_ERR_PACKAGE);
            return;
        }
        gno_tx_file_t *f = &tx->files[tx->nfiles++];
        lit(c, "{\"body\":\"");
        body(c, f, &budget);
        lit(c, "\",\"name\":\"");
        text(c, &f->name, GNO_TX_MAX_FILE_NAME);
        checked(c, file_name_ok(f->name), f->name.len, GNO_TX_ERR_PACKAGE);
        lit(c, "\"}");
        if (c->err || !peek(c, ",")) {
            break;
        }
        lit(c, ",");
    }
    tx->pkg_bytes = GNO_TX_MAX_PKG_BYTES - budget;
    lit(c, "],\"name\":\"");
    text(c, &tx->pkg_name, GNO_TX_MAX_PKG_NAME);
    checked(c, run ? tx->pkg_name.len == 4 && memcmp(tx->pkg_name.p, "main", 4) == 0 : pkg_name_ok(tx->pkg_name),
            tx->pkg_name.len, GNO_TX_ERR_FIELD);
    lit(c, "\",\"path\":\"");
    text(c, &tx->pkg_path, GNO_TX_MAX_TEXT);
    checked(c, run ? tx->pkg_path.len == 0 : pkg_path_ok(tx->pkg_path, true), tx->pkg_path.len, GNO_TX_ERR_FIELD);
    lit(c, "\"");
    if (peek(c, ",\"type\":")) {
        lit(c, ",\"type\":{\"@type\":\"/gno.MemPackageType\",\"value\":\"");
        text(c, &tx->pkg_type, 16);
        gno_str_t t = tx->pkg_type;
        bool known = (t.len == 9 && memcmp(t.p, "MPUserAll", 9) == 0) || (t.len == 10 && memcmp(t.p, "MPUserProd", 10) == 0) ||
                     (t.len == 10 && memcmp(t.p, "MPUserTest", 10) == 0);
        checked(c, known, t.len, GNO_TX_ERR_FIELD);
        lit(c, "\"}");
    }
    lit(c, "}");
    if (!c->err && !package_hash(tx)) {
        fail(c, GNO_TX_ERR_PACKAGE);
    }
}

static void parse_run(cursor_t *c, gno_tx_t *tx)
{
    tx->type = GNO_MSG_RUN;
    lit(c, "\",\"caller\":\"");
    address(c, &tx->caller);
    lit(c, "\",\"max_deposit\":\"");
    coins(c, &tx->max_deposit_ugnot, true);
    lit(c, "\",");
    if (peek(c, "\"max_send\":\"")) {
        lit(c, "\"max_send\":\"");
        coins(c, &tx->max_send_ugnot, false);
        lit(c, "\",");
    }
    lit(c, "\"package\":");
    parse_package(c, tx, true);
    lit(c, ",\"send\":\"");
    coins(c, &tx->send_ugnot, true);
    lit(c, "\"}");
}

static void parse_addpkg(cursor_t *c, gno_tx_t *tx)
{
    tx->type = GNO_MSG_ADDPKG;
    lit(c, "\",\"creator\":\"");
    address(c, &tx->creator);
    lit(c, "\",\"max_deposit\":\"");
    coins(c, &tx->max_deposit_ugnot, true);
    lit(c, "\",\"package\":");
    parse_package(c, tx, false);
    lit(c, ",\"send\":\"");
    coins(c, &tx->send_ugnot, true);
    lit(c, "\"}");
}

static bool writer_check(const gno_tx_t *tx, const uint8_t *payload, size_t len);

gno_tx_err_t gno_tx_parse(const uint8_t *payload, size_t len, gno_tx_t *tx, size_t *err_offset)
{
    memset(tx, 0, sizeof(*tx));
    cursor_t c = {.s = (const char *)payload, .len = len};
    if (len == 0 || len > GNO_TX_MAX_PAYLOAD) {
        c.err = GNO_TX_ERR_LENGTH;
        goto out;
    }

    lit(&c, "{\"account_number\":\"");
    number(&c, &tx->account_number, UINT64_MAX);
    lit(&c, "\",\"chain_id\":\"");
    text(&c, &tx->chain_id, GNO_TX_MAX_CHAIN_ID);
    checked(&c, chain_id_ok(tx->chain_id), tx->chain_id.len, GNO_TX_ERR_FIELD);
    lit(&c, "\",\"fee\":{\"gas_fee\":\"");
    coins(&c, &tx->fee_ugnot, false);
    lit(&c, "\",\"gas_wanted\":\"");
    number(&c, &tx->gas_wanted, I64_MAX);
    lit(&c, "\"},\"memo\":\"");
    text(&c, &tx->memo, GNO_TX_MAX_TEXT);
    lit(&c, "\",\"msgs\":[{\"@type\":\"");
    gno_str_t type;
    if (text(&c, &type, 32)) {
        if (type.len == 13 && memcmp(type.p, "/bank.MsgSend", 13) == 0) {
            parse_send(&c, tx);
        } else if (type.len == 10 && memcmp(type.p, "/vm.m_call", 10) == 0) {
            parse_call(&c, tx);
        } else if (type.len == 9 && memcmp(type.p, "/vm.m_run", 9) == 0) {
            parse_run(&c, tx);
        } else if (type.len == 12 && memcmp(type.p, "/vm.m_addpkg", 12) == 0) {
            parse_addpkg(&c, tx);
        } else {
            c.pos -= type.len;
            fail(&c, GNO_TX_ERR_MSG_TYPE);
        }
    }
    lit(&c, "],\"sequence\":\"");
    number(&c, &tx->sequence, UINT64_MAX);
    lit(&c, "\"}");
    if (!c.err && c.pos != c.len) {
        fail(&c, GNO_TX_ERR_SYNTAX);
    }

    if (!c.err && !writer_check(tx, payload, len)) {
        // The structure above leaves no freedom, but compare anyway: one reading only.
        c.err = GNO_TX_ERR_CANONICAL;
        c.pos = 0;
    }
out:
    if (err_offset) {
        *err_offset = c.pos;
    }
    if (c.err) {
        memset(tx, 0, sizeof(*tx));
    }
    return c.err;
}

// ---- serialiser ----
// Writes into o, or with cmp set compares with cmp[0..cap) instead (no second buffer needed
// for the canonical check of a large payload).
typedef struct {
    char *o;
    const char *cmp;
    size_t cap;
    size_t n;
    bool ok;
} writer_t;

static void put(writer_t *w, const char *p, size_t len)
{
    if (w->cmp) {
        if (!w->ok || w->cap - w->n < len || memcmp(w->cmp + w->n, p, len) != 0) {
            w->ok = false;
            return;
        }
        w->n += len;
        return;
    }
    if (!w->ok || w->cap - w->n < len + 1) {
        w->ok = false;
        return;
    }
    memcpy(w->o + w->n, p, len);
    w->n += len;
    w->o[w->n] = '\0';
}

static void puts_(writer_t *w, const char *s)
{
    put(w, s, strlen(s));
}

static void put_str(writer_t *w, gno_str_t s)
{
    put(w, s.p, s.len);
}

static void put_u64(writer_t *w, uint64_t v)
{
    char buf[24];
    snprintf(buf, sizeof(buf), "%" PRIu64, v);
    puts_(w, buf);
}

static void put_coins(writer_t *w, uint64_t v)
{
    if (v) {
        put_u64(w, v);
        puts_(w, "ugnot");
    }
}

static void put_package(writer_t *w, const gno_tx_t *tx)
{
    puts_(w, "\"package\":{\"files\":[");
    for (size_t i = 0; i < tx->nfiles; i++) {
        puts_(w, i ? ",{\"body\":\"" : "{\"body\":\"");
        put_str(w, tx->files[i].body);
        puts_(w, "\",\"name\":\"");
        put_str(w, tx->files[i].name);
        puts_(w, "\"}");
    }
    puts_(w, "],\"name\":\"");
    put_str(w, tx->pkg_name);
    puts_(w, "\",\"path\":\"");
    put_str(w, tx->pkg_path);
    puts_(w, "\"");
    if (tx->pkg_type.len) {
        puts_(w, ",\"type\":{\"@type\":\"/gno.MemPackageType\",\"value\":\"");
        put_str(w, tx->pkg_type);
        puts_(w, "\"}");
    }
    puts_(w, "},\"send\":\"");
    put_coins(w, tx->send_ugnot);
}

static void serialize(writer_t *w, const gno_tx_t *tx);

size_t gno_tx_serialize(const gno_tx_t *tx, char *out, size_t cap)
{
    writer_t w = {.o = out, .cap = cap, .ok = cap > 0};
    serialize(&w, tx);
    return w.ok ? w.n : 0;
}

static bool writer_check(const gno_tx_t *tx, const uint8_t *payload, size_t len)
{
    writer_t w = {.cmp = (const char *)payload, .cap = len, .ok = true};
    serialize(&w, tx);
    return w.ok && w.n == len;
}

static void serialize(writer_t *w0, const gno_tx_t *tx)
{
    writer_t w = *w0;
    puts_(&w, "{\"account_number\":\"");
    put_u64(&w, tx->account_number);
    puts_(&w, "\",\"chain_id\":\"");
    put_str(&w, tx->chain_id);
    puts_(&w, "\",\"fee\":{\"gas_fee\":\"");
    put_coins(&w, tx->fee_ugnot);
    puts_(&w, "\",\"gas_wanted\":\"");
    put_u64(&w, tx->gas_wanted);
    puts_(&w, "\"},\"memo\":\"");
    put_str(&w, tx->memo);
    puts_(&w, "\",\"msgs\":[{\"@type\":\"");
    if (tx->type == GNO_MSG_SEND) {
        puts_(&w, "/bank.MsgSend\",\"amount\":\"");
        put_coins(&w, tx->amount_ugnot);
        puts_(&w, "\",\"from_address\":\"");
        put_str(&w, tx->from);
        puts_(&w, "\",\"to_address\":\"");
        put_str(&w, tx->to);
    } else if (tx->type == GNO_MSG_RUN) {
        puts_(&w, "/vm.m_run\",\"caller\":\"");
        put_str(&w, tx->caller);
        puts_(&w, "\",\"max_deposit\":\"");
        put_coins(&w, tx->max_deposit_ugnot);
        if (tx->max_send_ugnot) {
            puts_(&w, "\",\"max_send\":\"");
            put_coins(&w, tx->max_send_ugnot);
        }
        puts_(&w, "\",");
        put_package(&w, tx);
    } else if (tx->type == GNO_MSG_ADDPKG) {
        puts_(&w, "/vm.m_addpkg\",\"creator\":\"");
        put_str(&w, tx->creator);
        puts_(&w, "\",\"max_deposit\":\"");
        put_coins(&w, tx->max_deposit_ugnot);
        puts_(&w, "\",");
        put_package(&w, tx);
    } else {
        puts_(&w, "/vm.m_call\",");
        if (tx->nargs) {
            puts_(&w, "\"args\":[");
            for (size_t i = 0; i < tx->nargs; i++) {
                puts_(&w, i ? ",\"" : "\"");
                put_str(&w, tx->args[i]);
                puts_(&w, "\"");
            }
            puts_(&w, "],");
        }
        puts_(&w, "\"caller\":\"");
        put_str(&w, tx->caller);
        puts_(&w, "\",\"func\":\"");
        put_str(&w, tx->func);
        puts_(&w, "\",\"max_deposit\":\"");
        put_coins(&w, tx->max_deposit_ugnot);
        puts_(&w, "\",\"pkg_path\":\"");
        put_str(&w, tx->pkg_path);
        puts_(&w, "\",\"send\":\"");
        put_coins(&w, tx->send_ugnot);
    }
    puts_(&w, "\"}],\"sequence\":\"");
    put_u64(&w, tx->sequence);
    puts_(&w, "\"}");
    *w0 = w;
}

const char *gno_tx_err_name(gno_tx_err_t err)
{
    switch (err) {
    case GNO_TX_OK: return "ok";
    case GNO_TX_ERR_LENGTH: return "length";
    case GNO_TX_ERR_SYNTAX: return "syntax";
    case GNO_TX_ERR_MSG_TYPE: return "message type";
    case GNO_TX_ERR_TEXT: return "text";
    case GNO_TX_ERR_NUMBER: return "number";
    case GNO_TX_ERR_COIN: return "coin";
    case GNO_TX_ERR_ADDRESS: return "address";
    case GNO_TX_ERR_FIELD: return "field";
    case GNO_TX_ERR_CANONICAL: return "canonical";
    case GNO_TX_ERR_PACKAGE: return "package";
    }
    return "?";
}

void gno_tx_format_gnot(uint64_t ugnot, char *out, size_t cap)
{
    uint64_t whole = ugnot / 1000000u, frac = ugnot % 1000000u;
    if (!frac) {
        snprintf(out, cap, "%" PRIu64 " GNOT", whole);
        return;
    }
    char f[8];
    snprintf(f, sizeof(f), "%06" PRIu64, frac);
    for (int i = 5; i > 0 && f[i] == '0'; i--) {
        f[i] = '\0';
    }
    snprintf(out, cap, "%" PRIu64 ".%s GNOT", whole, f);
}
