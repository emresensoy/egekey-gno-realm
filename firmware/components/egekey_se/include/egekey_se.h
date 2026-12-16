// EgeKey secure element API.
//
// One interface for the SE050C1 (ESER development board, applet 3.x) and the SE050E2
// (EgeKey target, applet 7.x). The variant is a build option (menuconfig, "EgeKey secure
// element"); at run time the applet version must match it or egekey_se_open() fails.
//
// Safety rules enforced here:
//  - Only the EgeKey objects below are ever created or used: the test key, the transaction key,
//    the recovery phrase wallet key and seed (owner approval 2026-12-13) and the UserID
//    authentication object that guards them. The one exception is
//    read-only: NXP's factory attestation key signs attested reads of those EgeKey keys, and its
//    certificate is read (owner approval 2026-12-13). Neither NXP object is ever changed.
//  - An existing object is never overwritten, regenerated or deleted. The one deletion is of the
//    two wallet objects a failed egekey_se_wallet_store() call has just created itself, and, in
//    development builds after an on-device approval, the wallet objects (egekey_se_wallet_delete).
//  - The default session is plain. No existing authentication object is read, written or
//    changed; the only one EgeKey creates is EGEKEY_SE_TX_AUTH_ID. The secure element is never
//    reset to factory state.
//  - There is no software fallback: if the secure element cannot sign, signing fails.
#pragma once
#include "sdkconfig.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"

// Dedicated object ID of the Gno.land test key ("EGK" 0x01). Inside the SE05x user range
// (below the NXP-reserved 0x7FFF0000..), not used by NXP examples or by any other EgeKey code.
#define EGEKEY_SE_TEST_KEY_ID ((uint32_t)0x45474B01u)

// Transaction key ("EGK" 0x02) and the UserID authentication object ("EGK" 0x10) that alone may
// sign with it. The default session can only read the public key and verify. Both IDs come from
// Kconfig (defaults 0x45474B02 / 0x45474B10); see EGEKEY_SE_TX_KEY_ID there for when to change them.
#define EGEKEY_SE_TX_KEY_ID ((uint32_t)CONFIG_EGEKEY_SE_TX_KEY_ID)
#define EGEKEY_SE_TX_AUTH_ID ((uint32_t)CONFIG_EGEKEY_SE_TX_AUTH_ID)
#define EGEKEY_SE_USERID_LEN 16

typedef struct {
    const char *variant;      // build variant: "SE050C1" or "SE050E2"
    uint8_t applet[3];        // applet major.minor.patch reported by the chip
    uint16_t applet_config;   // feature bits (kSE05x_AppletConfig_*)
    bool has_ecdsa;           // applet_config has ECDSA/ECDH
    bool secp256k1_present;   // secp256k1 curve already created in the chip
    uint8_t uid[18];
    size_t uid_len;
    uint32_t free_persistent; // bytes
    size_t object_count;      // objects listed by ReadIDList (first page)
} egekey_se_info_t;

typedef enum {
    EGEKEY_KEY_ABSENT,        // ID unused: the test key can be created
    EGEKEY_KEY_PRESENT,       // ID holds a persistent secp256k1 key pair
    EGEKEY_KEY_CONFLICT,      // ID holds another object type: never touched
} egekey_key_state_t;

// Opens the I2C link and a plain session, reads chip information. Fails if the applet
// major version does not match the build variant.
esp_err_t egekey_se_open(egekey_se_info_t *info);
void egekey_se_close(void);

// Lists the object IDs the default session can see (first page only). ids may be NULL.
esp_err_t egekey_se_list_objects(uint32_t *ids, size_t max_ids, size_t *count, bool *more);

esp_err_t egekey_se_test_key_state(egekey_key_state_t *state);

// Generates the test key inside the secure element. Refuses (ESP_ERR_INVALID_STATE) if
// anything already exists at EGEKEY_SE_TEST_KEY_ID. Policy for the default session:
// sign, verify, read public part, delete; no export, no write, no regeneration.
esp_err_t egekey_se_test_key_create(void);

// Reads the public key as uncompressed SEC1 (0x04 || X || Y).
esp_err_t egekey_se_test_key_pubkey(uint8_t out[65]);

// Hardware ECDSA with the test key over a 32-byte SHA-256 digest. The secure element signs
// the digest as given (no second hash). Writes the DER signature (max 72 bytes).
esp_err_t egekey_se_test_key_sign_digest(const uint8_t digest[32], uint8_t *der, size_t *der_len);

// ---- transaction key ----

typedef enum {
    EGEKEY_TX_NONE,       // neither object exists: can be provisioned
    EGEKEY_TX_AUTH_ONLY,  // UserID exists, key not yet generated (interrupted provisioning)
    EGEKEY_TX_READY,      // UserID + persistent secp256k1 key
    EGEKEY_TX_CONFLICT,   // other objects at these IDs, or a key without its UserID: never touched
} egekey_tx_state_t;

esp_err_t egekey_se_tx_state(egekey_tx_state_t *state);

// Creates whatever is missing: the UserID object (value userid; no session may rewrite it, only
// its own session may delete it) and then the key, generated inside the SE. Checks that userid
// opens a session before binding the key to it. Refuses on EGEKEY_TX_CONFLICT.
esp_err_t egekey_se_tx_provision(const uint8_t userid[EGEKEY_SE_USERID_LEN]);

esp_err_t egekey_se_tx_pubkey(uint8_t out[65]);

// Opens a UserID session, signs the 32-byte digest (no second hash) and closes the session.
esp_err_t egekey_se_tx_sign_digest(const uint8_t userid[EGEKEY_SE_USERID_LEN], const uint8_t digest[32],
                                   uint8_t *der, size_t *der_len);

typedef struct {
    bool default_sign_refused;  // the plain session cannot sign with the transaction key
    uint16_t default_sign_sw;
    bool wrong_userid_refused;  // a different UserID value does not open a session
    uint16_t wrong_userid_sw;
    bool right_userid_ok;       // the stored UserID does
    uint16_t right_userid_sw;
} egekey_tx_probe_t;

// Policy check on the real chip. Signs nothing but a fixed probe digest that no transaction
// can have, and only if the policy were broken.
esp_err_t egekey_se_tx_probe(const uint8_t userid[EGEKEY_SE_USERID_LEN], egekey_tx_probe_t *p);

// Random bytes from the secure element's TRNG.
esp_err_t egekey_se_random(uint8_t *out, size_t len);

// ---- recovery phrase wallet (owner approval 2026-12-13) ----
// The account key derived on the ESP32 from the 24 words (m/44'/118'/0'/0/0) is imported into
// the SE ("EGK" 0x03, origin EXTERNAL) and the 32-byte BIP39 entropy is kept in a binary object
// ("EGK" 0x20). Both are bound to the UserID object EGEKEY_SE_TX_AUTH_ID: only its session may
// sign with the key or read the seed; the default session may read the public key and verify.
#define EGEKEY_SE_WALLET_KEY_ID ((uint32_t)CONFIG_EGEKEY_SE_WALLET_KEY_ID)   // Kconfig, default 0x45474B03
#define EGEKEY_SE_SEED_ID ((uint32_t)CONFIG_EGEKEY_SE_SEED_ID)   // Kconfig, default 0x45474B20
#define EGEKEY_SE_SEED_LEN 32

typedef enum {
    EGEKEY_WALLET_NONE,      // neither object: a wallet can be stored
    EGEKEY_WALLET_READY,     // seed, key and UserID present
    EGEKEY_WALLET_PARTIAL,   // only some of them (interrupted store): nothing is changed
    EGEKEY_WALLET_CONFLICT,  // other object types at these IDs: never touched
} egekey_wallet_state_t;

typedef struct {
    bool pubkey_match;              // the SE reports the public key derived on the ESP32
    bool sign_verified;             // a UserID-session signature verifies with that public key
    bool seed_match;                // the seed reads back in the UserID session
    bool default_seed_read_refused; // the default session cannot read the seed
    uint16_t default_seed_read_sw;
    bool default_sign_refused;      // the default session cannot sign with the key
    uint16_t default_sign_sw;
} egekey_wallet_check_t;

esp_err_t egekey_se_wallet_state(egekey_wallet_state_t *state);

// Creates the UserID object if needed, then the seed and the key, and runs the checks above.
// Refuses unless the state is EGEKEY_WALLET_NONE. If a check fails, removes the two objects this
// call created and returns an error. The caller wipes entropy and priv afterwards.
esp_err_t egekey_se_wallet_store(const uint8_t userid[EGEKEY_SE_USERID_LEN], const uint8_t entropy[EGEKEY_SE_SEED_LEN],
                                 const uint8_t priv[32], const uint8_t pub65[65], egekey_wallet_check_t *check);

esp_err_t egekey_se_wallet_pubkey(uint8_t out[65]);

// Signs a 32-byte digest with the wallet key in a UserID session (no second hash).
esp_err_t egekey_se_wallet_sign_digest(const uint8_t userid[EGEKEY_SE_USERID_LEN], const uint8_t digest[32],
                                       uint8_t *der, size_t *der_len);

// Development builds only: deletes the wallet key, the seed and the UserID object (the UserID
// only if no transaction key exists) through the default session, which these builds allow.
// SW 0 = not attempted (object absent).
typedef struct {
    bool key_deleted, seed_deleted, userid_deleted;
    uint16_t key_sw, seed_sw, userid_sw;
} egekey_wallet_delete_t;
esp_err_t egekey_se_wallet_delete(egekey_wallet_delete_t *r);

// Reads the seed in a UserID session (to show the words again or derive more accounts).
esp_err_t egekey_se_wallet_read_seed(const uint8_t userid[EGEKEY_SE_USERID_LEN], uint8_t out[EGEKEY_SE_SEED_LEN]);

// ---- attestation (read-only) ----

// NXP factory objects (SE050 family): the ECC attestation key and its X.509 certificate (DER).
#define EGEKEY_SE_ATTEST_KEY_ID ((uint32_t)0xF0000012u)
#define EGEKEY_SE_ATTEST_CERT_ID ((uint32_t)0xF0000013u)
#define EGEKEY_SE_ATTEST_NONCE_LEN 16

typedef struct {
    uint32_t key_id;          // attested EgeKey key
    uint8_t data[80];         // TAG_1: the object as read (public key, 65 bytes 0x04 || X || Y)
    size_t data_len;
    uint8_t attributes[64];   // object attributes: ID, class, auth fields, policy, origin
    size_t attributes_len;
    uint8_t timestamp[12];    // relative SE timestamp
    uint8_t nonce[EGEKEY_SE_ATTEST_NONCE_LEN]; // freshness random echoed by the SE (applet 3.x)
    size_t nonce_len;
    uint8_t chip_id[18];
    size_t chip_id_len;
    uint8_t cmd[64];          // applet 7.x: the C-APDU, part of the signed data
    size_t cmd_len;
    uint8_t obj_size[8];      // applet 7.x: TAG_4 of the response
    size_t obj_size_len;
    uint8_t signature[80];    // ECDSA (SHA-256) by EGEKEY_SE_ATTEST_KEY_ID, DER
    size_t signature_len;
} egekey_attest_t;

// Reads the public key of an EgeKey key (test, transaction or wallet key only) with
// attestation by the NXP attestation key, with the caller's 16-byte freshness nonce. Changes
// nothing in the SE. Verification is done by the host (host/gnoverify -attest).
esp_err_t egekey_se_attest_key(uint32_t key_id, const uint8_t nonce[EGEKEY_SE_ATTEST_NONCE_LEN],
                               egekey_attest_t *out);

// Reads the NXP attestation certificate (DER). *len: buffer size in, certificate size out.
esp_err_t egekey_se_attest_cert(uint8_t *der, size_t *len);
