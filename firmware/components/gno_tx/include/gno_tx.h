// Strict parser for Gno.land (tm2, gno v1.8.1) transaction sign payloads.
//
// The bytes a tm2 account signs are the sorted amino JSON of std.SignDoc. EgeKey accepts
// exactly one shape of it, the "legacy" fee rendering (std.GetSignaturePayloadLegacy), which
// the v1.8.1 ante handler verifies through std.VerifySignaturePayload:
//
//   {"account_number":"<u64>","chain_id":"<id>","fee":{"gas_fee":"<n>ugnot","gas_wanted":"<i64>"},
//    "memo":"<text>","msgs":[<msg>],"sequence":"<u64>"}
//
// with exactly one <msg>, one of
//   {"@type":"/bank.MsgSend","amount":"<n>ugnot","from_address":"<addr>","to_address":"<addr>"}
//   {"@type":"/vm.m_call","args":["<text>",...],"caller":"<addr>","func":"<ident>",
//    "max_deposit":"<coins>","pkg_path":"gno.land/r/...","send":"<coins>"}
//   {"@type":"/vm.m_run","caller":"<addr>","max_deposit":"<coins>","max_send":"<n>ugnot",
//    "package":{"files":[<file>,...],"name":"main","path":""<type>},"send":"<coins>"}
//   {"@type":"/vm.m_addpkg","creator":"<addr>","max_deposit":"<coins>",
//    "package":{"files":[<file>,...],"name":"<pkgname>","path":"gno.land/{r,p}/..."<type>},
//    "send":"<coins>"}
// with <file> = {"body":"<json string>","name":"<file name>"} and <type> either nothing or
// ,"type":{"@type":"/gno.MemPackageType","value":"MPUserAll|MPUserProd|MPUserTest"} (gnokey's
// package reader sets it).
// ("args" and "max_send" are left out when empty, as amino's omitempty does; <coins> is "" or
// "<n>ugnot"; the package's "info" must be absent.)
//
// File bodies are the only strings that may hold escapes, and only the ones Go's encoding/json
// writes (amino uses it for strings): \" \\ \b \f \n \r \t, \u00XX for the other control
// characters and for < > &, \u2028 and \u2029; any other byte must be valid UTF-8 written as is.
// "\ufffd" (what Go writes for invalid UTF-8) is refused, so a decoded body is always the file
// that was sent. The device cannot show source code: it shows file names and sizes and the
// package hash, computed on the device from the decoded bodies:
//   SHA-256 of the lines "<sha256 hex of the body>  <name>\n", sorted by name (bytewise),
// which is what `LC_ALL=C sha256sum <files sorted by name> | sha256sum` prints on any computer.
//
// Anything else is rejected: other message types, more than one message, whitespace, key
// order or key sets that differ, JSON numbers, escapes outside file bodies, characters JSON
// would escape, other
// denominations, malformed addresses, out-of-range numbers or leading zeros. After parsing,
// the fields are serialised again and must give the input byte for byte, so what the screen
// shows is the only reading of the signed bytes.
//
// Plain C without dependencies besides gno_crypto (address checks) and mbedTLS (SHA-256):
// host-testable.
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define GNO_TX_MAX_PAYLOAD 98304   // room for GNO_TX_MAX_PKG_BYTES of escaped file text
#define GNO_TX_MAX_PKG_BYTES 65536 // decoded file bytes of one MsgRun / MsgAddPackage
#define GNO_TX_MAX_FILES 32
#define GNO_TX_MAX_FILE_NAME 64
#define GNO_TX_MAX_PKG_NAME 64
#define GNO_TX_MAX_ARGS 8
#define GNO_TX_MAX_TEXT 256     // memo, one call argument, package path
#define GNO_TX_MAX_CHAIN_ID 50
#define GNO_TX_MAX_FUNC 64

typedef enum { GNO_MSG_SEND, GNO_MSG_CALL, GNO_MSG_RUN, GNO_MSG_ADDPKG } gno_msg_type_t;

// A string inside the payload buffer (not NUL-terminated).
typedef struct {
    const char *p;
    size_t len;
} gno_str_t;

typedef struct {
    gno_str_t name;
    gno_str_t body;        // as in the payload (JSON-escaped)
    size_t size;           // decoded bytes
    uint8_t sha256[32];    // of the decoded bytes
} gno_tx_file_t;

typedef struct {
    uint64_t account_number;
    uint64_t sequence;
    gno_str_t chain_id;
    uint64_t fee_ugnot;
    uint64_t gas_wanted;
    gno_str_t memo;

    gno_msg_type_t type;
    // GNO_MSG_SEND
    gno_str_t from, to;
    uint64_t amount_ugnot;
    // GNO_MSG_CALL (caller, pkg_path, func, args, send, max_deposit), GNO_MSG_RUN (caller, send,
    // max_deposit, max_send, package) and GNO_MSG_ADDPKG (creator, send, max_deposit, package)
    gno_str_t caller, pkg_path, func;
    uint64_t send_ugnot;          // 0 = nothing sent ("")
    uint64_t max_deposit_ugnot;   // 0 = no deposit limit given ("")
    size_t nargs;
    gno_str_t args[GNO_TX_MAX_ARGS];
    gno_str_t creator;
    uint64_t max_send_ugnot;      // MsgRun: 0 = the script may send nothing out of the account
    gno_str_t pkg_name;           // pkg_path is "" for MsgRun
    gno_str_t pkg_type;           // "MPUserAll", "MPUserProd", "MPUserTest" or empty (absent)
    size_t nfiles;
    gno_tx_file_t files[GNO_TX_MAX_FILES];
    size_t pkg_bytes;             // sum of the decoded file sizes
    uint8_t pkg_sha256[32];       // package hash (see above)
} gno_tx_t;

typedef enum {
    GNO_TX_OK = 0,
    GNO_TX_ERR_LENGTH,      // empty or longer than GNO_TX_MAX_PAYLOAD
    GNO_TX_ERR_SYNTAX,      // not the one accepted structure
    GNO_TX_ERR_MSG_TYPE,    // a message type other than MsgSend / MsgCall / MsgRun / MsgAddPackage
    GNO_TX_ERR_TEXT,        // forbidden character or text too long
    GNO_TX_ERR_NUMBER,      // malformed or out-of-range number
    GNO_TX_ERR_COIN,        // not a positive ugnot amount
    GNO_TX_ERR_ADDRESS,     // not a valid g1 address
    GNO_TX_ERR_FIELD,       // chain ID, package path or function name not allowed
    GNO_TX_ERR_CANONICAL,   // re-serialisation differs from the input
    GNO_TX_ERR_PACKAGE,     // package: file count, file name, duplicate name or size limit
} gno_tx_err_t;

// Parses payload[0..len). On success the gno_str_t fields point into payload, which must stay
// unchanged while tx is used. On failure *err_offset (if not NULL) is the byte offset where
// parsing stopped.
gno_tx_err_t gno_tx_parse(const uint8_t *payload, size_t len, gno_tx_t *tx, size_t *err_offset);

// Writes the canonical payload for tx. Returns its length, or 0 if it does not fit in cap.
size_t gno_tx_serialize(const gno_tx_t *tx, char *out, size_t cap);

const char *gno_tx_err_name(gno_tx_err_t err);

// "1.5 GNOT" style text for an ugnot amount (exact, trailing zeros trimmed).
void gno_tx_format_gnot(uint64_t ugnot, char *out, size_t cap);
