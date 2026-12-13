#include "egekey_se.h"
#include "gno_crypto.h"

#include <string.h>

#include <inttypes.h>

#include "esp_check.h"
#include "esp_log.h"
#include "fsl_sss_api.h"
#include "fsl_sss_se05x_apis.h"
#include "fsl_sss_se05x_policy.h"
#include "fsl_sss_se05x_types.h"
#include "se05x_APDU.h"
#include "se05x_enums.h"
#include "sdkconfig.h"

#if !defined(SSS_HAVE_SE05X_VER_GTE_07_02) || !defined(SSS_HAVE_SE05X_VER_GTE_03_XX)
#error "middleware feature header (fsl_sss_ftr.h) not included"
#endif
#if CONFIG_EGEKEY_SE_SE050E2 != SSS_HAVE_SE05X_VER_GTE_07_02
#error "middleware applet version does not match the EgeKey secure element variant"
#endif

static const char *TAG = "egekey_se";

// Development builds (owner decision 2026-12-13): the default session may also delete the UserID,
// wallet key and seed objects these builds create, so they can always be removed from a
// development board, even if the UserID value in NVS is lost (no factory reset is allowed).
// Deleting is all it may do: it still cannot sign, read the seed or rewrite anything. Objects
// keep the policy they were created with, also under a later production build.
#if CONFIG_EGEKEY_DEV_TOOLS
#define DEV_DEFAULT_DELETE 1
#else
#define DEV_DEFAULT_DELETE 0
#endif

#if CONFIG_EGEKEY_SE_SE050E2
#define VARIANT_NAME "SE050E2"
#define VARIANT_APPLET_MAJOR 7
#else
#define VARIANT_NAME "SE050C1"
#define VARIANT_APPLET_MAJOR 3
#endif

static sss_session_t s_session;
static sss_key_store_t s_ks;
static bool s_open;

static Se05xSession_t *se(void)
{
    return &((sss_se05x_session_t *)&s_session)->s_ctx;
}

static esp_err_t sm_err(smStatus_t st, const char *what)
{
    if (st == SM_OK) {
        return ESP_OK;
    }
    ESP_LOGE(TAG, "%s failed: SW 0x%04X", what, (unsigned)st);
    return ESP_FAIL;
}

esp_err_t egekey_se_open(egekey_se_info_t *info)
{
    memset(info, 0, sizeof(*info));
    info->variant = VARIANT_NAME;
    if (s_open) {
        egekey_se_close();
    }

    SE_Connect_Ctx_t cc = {0};
    cc.connType = kType_SE_Conn_Type_T1oI2C;
    cc.portName = NULL;
    cc.auth.authType = kSSS_AuthType_None;
    sss_status_t st = sss_session_open(&s_session, kType_SSS_SE_SE05x, 0, kSSS_ConnectionType_Plain, &cc);
    if (st != kStatus_SSS_Success) {
        ESP_LOGE(TAG, "session open failed (0x%X): no answer from the secure element", (unsigned)st);
        return ESP_ERR_NOT_FOUND;
    }
    s_open = true;
    if (sss_key_store_context_init(&s_ks, &s_session) != kStatus_SSS_Success ||
        sss_key_store_allocate(&s_ks, __LINE__) != kStatus_SSS_Success) {
        ESP_LOGE(TAG, "key store init failed");
        egekey_se_close();
        return ESP_FAIL;
    }

    uint8_t ver[64];
    size_t ver_len = sizeof(ver);
    if (sm_err(Se05x_API_GetVersion(se(), ver, &ver_len), "GetVersion") != ESP_OK || ver_len < 5) {
        egekey_se_close();
        return ESP_FAIL;
    }
    memcpy(info->applet, ver, 3);
    info->applet_config = (uint16_t)((ver[3] << 8) | ver[4]);
    info->has_ecdsa = (info->applet_config & kSE05x_AppletConfig_ECDSA_ECDH_ECDHE) != 0;
    ESP_LOGI(TAG, "applet %u.%u.%u config 0x%04X (build variant %s)", ver[0], ver[1], ver[2],
             info->applet_config, VARIANT_NAME);
    if (ver[0] != VARIANT_APPLET_MAJOR) {
        ESP_LOGE(TAG, "applet major %u does not match build variant %s (expects %u); rebuild with "
                      "the right variant",
                 ver[0], VARIANT_NAME, VARIANT_APPLET_MAJOR);
        egekey_se_close();
        return ESP_ERR_NOT_SUPPORTED;
    }

    info->uid_len = sizeof(info->uid);
    if (Se05x_API_ReadObject(se(), kSE05x_AppletResID_UNIQUE_ID, 0, 0, info->uid, &info->uid_len) != SM_OK) {
        info->uid_len = 0;
    }
    if (Se05x_API_GetFreeMemory(se(), kSE05x_MemoryType_PERSISTENT, &info->free_persistent) != SM_OK) {
        info->free_persistent = 0;
    }

    uint8_t curves[kSE05x_ECCurve_Total_Weierstrass_Curves] = {0};
    size_t curves_len = sizeof(curves);
    if (Se05x_API_ReadECCurveList(se(), curves, &curves_len) == SM_OK &&
        curves_len >= kSE05x_ECCurve_Secp256k1) {
        info->secp256k1_present = curves[kSE05x_ECCurve_Secp256k1 - 1] == kSE05x_SetIndicator_SET;
    }

    bool more = false;
    egekey_se_list_objects(NULL, 0, &info->object_count, &more);
    return ESP_OK;
}

void egekey_se_close(void)
{
    if (!s_open) {
        return;
    }
    sss_key_store_context_free(&s_ks);
    sss_session_close(&s_session);
    s_open = false;
}

esp_err_t egekey_se_list_objects(uint32_t *ids, size_t max_ids, size_t *count, bool *more)
{
    if (!s_open) {
        return ESP_ERR_INVALID_STATE;
    }
    uint8_t list[1024];
    size_t len = sizeof(list);
    uint8_t m = 0;
    esp_err_t err = sm_err(Se05x_API_ReadIDList(se(), 0, 0xFF, &m, list, &len), "ReadIDList");
    if (err != ESP_OK) {
        return err;
    }
    *count = len / 4;
    *more = m == kSE05x_MoreIndicator_MORE;
    for (size_t i = 0; ids && i < *count && i < max_ids; i++) {
        ids[i] = ((uint32_t)list[4 * i] << 24) | ((uint32_t)list[4 * i + 1] << 16) |
                 ((uint32_t)list[4 * i + 2] << 8) | list[4 * i + 3];
    }
    return ESP_OK;
}

// State of a secp256k1 key pair object: absent, present (persistent, secp256k1) or anything else.
static esp_err_t key_state(uint32_t id, egekey_key_state_t *state)
{
    if (!s_open) {
        return ESP_ERR_INVALID_STATE;
    }
    SE05x_Result_t exists = kSE05x_Result_NA;
    ESP_RETURN_ON_FALSE(Se05x_API_CheckObjectExists(se(), id, &exists) == SM_OK, ESP_FAIL, TAG,
                        "CheckObjectExists failed");
    if (exists != kSE05x_Result_SUCCESS) {
        *state = EGEKEY_KEY_ABSENT;
        return ESP_OK;
    }
    SE05x_SecureObjectType_t type = 0;
    uint8_t transient = 0;
    ESP_RETURN_ON_FALSE(Se05x_API_ReadType(se(), id, &type, &transient, kSE05x_AttestationType_None) == SM_OK,
                        ESP_FAIL, TAG, "ReadType failed");
    // Applet 3.x reports a generic EC key pair; 7.x reports a curve-specific type. Both must
    // also carry the secp256k1 curve ID.
#if SSS_HAVE_SE05X_VER_GTE_07_02
    bool keypair = type == kSE05x_SecObjTyp_EC_KEY_PAIR_Secp256k1;
#else
    bool keypair = type == kSE05x_SecObjTyp_EC_KEY_PAIR;
#endif
    uint8_t curve = 0;
    if (keypair && Se05x_API_GetECCurveId(se(), id, &curve) != SM_OK) {
        curve = 0;
    }
    if (keypair && curve == kSE05x_ECCurve_Secp256k1 && transient == kSE05x_TransientIndicator_PERSISTENT) {
        *state = EGEKEY_KEY_PRESENT;
    } else {
        ESP_LOGE(TAG, "object 0x%08" PRIX32 " exists with type 0x%02X curve 0x%02X (persistence indicator %u): "
                      "not an EgeKey key, left untouched",
                 id, (unsigned)type, curve, transient);
        *state = EGEKEY_KEY_CONFLICT;
    }
    return ESP_OK;
}

esp_err_t egekey_se_test_key_state(egekey_key_state_t *state)
{
    return key_state(EGEKEY_SE_TEST_KEY_ID, state);
}

// Generates a persistent secp256k1 key pair inside the SE. The caller has checked that id is free.
static esp_err_t generate_k1(uint32_t id, sss_policy_t *policy)
{
    sss_object_t obj;
    ESP_RETURN_ON_FALSE(sss_key_object_init(&obj, &s_ks) == kStatus_SSS_Success, ESP_FAIL, TAG, "object init");
    ESP_RETURN_ON_FALSE(sss_key_object_allocate_handle(&obj, id, kSSS_KeyPart_Pair, kSSS_CipherType_EC_NIST_K, 32,
                                                       kKeyObject_Mode_Persistent) == kStatus_SSS_Success,
                        ESP_FAIL, TAG, "allocate handle");
    sss_status_t st = sss_key_store_generate_key(&s_ks, &obj, 256, policy);
    sss_key_object_free(&obj);
    if (st != kStatus_SSS_Success) {
        ESP_LOGE(TAG, "secp256k1 key generation at 0x%08" PRIX32 " failed (0x%X)", id, (unsigned)st);
        return ESP_FAIL;
    }
    return ESP_OK;
}

esp_err_t egekey_se_test_key_create(void)
{
    egekey_key_state_t state;
    ESP_RETURN_ON_ERROR(egekey_se_test_key_state(&state), TAG, "state");
    if (state != EGEKEY_KEY_ABSENT) {
        ESP_LOGE(TAG, "refusing to create: object 0x%08" PRIX32 " already exists", EGEKEY_SE_TEST_KEY_ID);
        return ESP_ERR_INVALID_STATE;
    }

    // Default (unauthenticated) session = auth object 0.
    const sss_policy_u key_pol = {
        .type = KPolicy_Asym_Key,
        .auth_obj_id = 0,
        .policy.asymmkey = {
            .can_Sign = 1,
            .can_Verify = 1,
            .can_Read = 1,           // reading a key pair returns only the public key
            .can_Import_Export = 0,  // no (wrapped) export of the private key
            .can_Write = 0,          // no overwrite
            .can_Gen = 0,            // no regeneration in place
            .can_KA = 0,
            .can_Attest = 0,
            .can_Encrypt = 0,
            .can_Decrypt = 0,
            .can_KD = 0,
            .can_Wrap = 0,
            .forbid_Derived_Output = 1,
        },
    };
    const sss_policy_u common_pol = {
        .type = KPolicy_Common,
        .auth_obj_id = 0,
        .policy.common = {
            .forbid_All = 0,
            .can_Read = 1,
            .can_Write = 0,
            .can_Delete = 1,         // a developer may remove the test key on purpose
            .req_Sm = 0,
        },
    };
    sss_policy_t policy = {
        .nPolicies = 2,
        .policies = {&key_pol, &common_pol},
    };
    ESP_RETURN_ON_ERROR(generate_k1(EGEKEY_SE_TEST_KEY_ID, &policy), TAG, "test key");
    ESP_LOGI(TAG, "test key 0x%08" PRIX32 " generated inside the secure element", EGEKEY_SE_TEST_KEY_ID);
    return ESP_OK;
}

static esp_err_t require_key(uint32_t id)
{
    egekey_key_state_t state;
    ESP_RETURN_ON_ERROR(key_state(id, &state), TAG, "state");
    return state == EGEKEY_KEY_PRESENT ? ESP_OK : ESP_ERR_NOT_FOUND;
}

static esp_err_t read_pubkey(uint32_t id, uint8_t out[65])
{
    ESP_RETURN_ON_ERROR(require_key(id), TAG, "no key at 0x%08" PRIX32, id);
    uint8_t buf[80];
    size_t len = sizeof(buf);
    ESP_RETURN_ON_ERROR(sm_err(Se05x_API_ReadObject(se(), id, 0, 0, buf, &len), "ReadObject"), TAG,
                        "read public key");
    if (len != 65 || buf[0] != 0x04) {
        ESP_LOGE(TAG, "unexpected public key format (len %u, first 0x%02X)", (unsigned)len, buf[0]);
        return ESP_ERR_INVALID_RESPONSE;
    }
    memcpy(out, buf, 65);
    return ESP_OK;
}

esp_err_t egekey_se_test_key_pubkey(uint8_t out[65])
{
    return read_pubkey(EGEKEY_SE_TEST_KEY_ID, out);
}

esp_err_t egekey_se_test_key_sign_digest(const uint8_t digest[32], uint8_t *der, size_t *der_len)
{
    ESP_RETURN_ON_ERROR(require_key(EGEKEY_SE_TEST_KEY_ID), TAG, "no test key");
    // ECSignatureAlgo SHA_256: the input is already a SHA-256 digest; the SE does not hash it again.
    return sm_err(Se05x_API_ECDSASign(se(), EGEKEY_SE_TEST_KEY_ID, kSE05x_ECSignatureAlgo_SHA_256, digest, 32, der,
                                      der_len),
                  "ECDSASign");
}

// ---- transaction key: signing only inside a UserID session ----

esp_err_t egekey_se_random(uint8_t *out, size_t len)
{
    if (!s_open) {
        return ESP_ERR_INVALID_STATE;
    }
    size_t got = len;
    ESP_RETURN_ON_ERROR(sm_err(Se05x_API_GetRandom(se(), (uint16_t)len, out, &got), "GetRandom"), TAG, "random");
    return got == len ? ESP_OK : ESP_ERR_INVALID_SIZE;
}

// 0: absent, 1: a UserID object, -1: some other object (never touched).
static esp_err_t auth_state(int *state)
{
    SE05x_Result_t exists = kSE05x_Result_NA;
    ESP_RETURN_ON_FALSE(Se05x_API_CheckObjectExists(se(), EGEKEY_SE_TX_AUTH_ID, &exists) == SM_OK, ESP_FAIL, TAG,
                        "CheckObjectExists failed");
    if (exists != kSE05x_Result_SUCCESS) {
        *state = 0;
        return ESP_OK;
    }
    SE05x_SecureObjectType_t type = 0;
    uint8_t transient = 0;
    ESP_RETURN_ON_FALSE(Se05x_API_ReadType(se(), EGEKEY_SE_TX_AUTH_ID, &type, &transient,
                                           kSE05x_AttestationType_None) == SM_OK,
                        ESP_FAIL, TAG, "ReadType failed");
    *state = (type == kSE05x_SecObjTyp_UserID && transient == kSE05x_TransientIndicator_PERSISTENT) ? 1 : -1;
    if (*state < 0) {
        ESP_LOGE(TAG, "object 0x%08" PRIX32 " is type 0x%02X, not an EgeKey UserID: left untouched",
                 EGEKEY_SE_TX_AUTH_ID, (unsigned)type);
    }
    return ESP_OK;
}

esp_err_t egekey_se_tx_state(egekey_tx_state_t *state)
{
    if (!s_open) {
        return ESP_ERR_INVALID_STATE;
    }
    int auth;
    egekey_key_state_t key;
    ESP_RETURN_ON_ERROR(auth_state(&auth), TAG, "auth state");
    ESP_RETURN_ON_ERROR(key_state(EGEKEY_SE_TX_KEY_ID, &key), TAG, "key state");
    if (auth < 0 || key == EGEKEY_KEY_CONFLICT || (auth == 0 && key == EGEKEY_KEY_PRESENT)) {
        *state = EGEKEY_TX_CONFLICT;
    } else if (auth == 0) {
        *state = EGEKEY_TX_NONE;
    } else {
        *state = key == EGEKEY_KEY_PRESENT ? EGEKEY_TX_READY : EGEKEY_TX_AUTH_ONLY;
    }
    return ESP_OK;
}

// Opens a second, UserID-authenticated session next to the plain default one. APDUs sent
// through *us are wrapped with its session ID; the plain session stays as it is.
static esp_err_t userid_session_open(Se05xSession_t *us, const uint8_t *userid, size_t len, uint16_t *sw)
{
    *us = *se();
    us->hasSession = 0;
    memset(us->value, 0, sizeof(us->value));
    size_t id_len = sizeof(us->value);
    smStatus_t st = Se05x_API_CreateSession(us, EGEKEY_SE_TX_AUTH_ID, us->value, &id_len);
    if (st != SM_OK || id_len != sizeof(us->value)) {
        if (sw) {
            *sw = (uint16_t)st;
        }
        ESP_LOGE(TAG, "CreateSession failed: SW 0x%04X", (unsigned)st);
        return ESP_FAIL;
    }
    us->hasSession = 1;
    us->authType = kSSS_AuthType_ID;
    us->auth_id = EGEKEY_SE_TX_AUTH_ID;
    st = Se05x_API_VerifySessionUserID(us, userid, len);
    if (sw) {
        *sw = (uint16_t)st;
    }
    if (st != SM_OK) {
        Se05x_API_CloseSession(us);
        return ESP_ERR_INVALID_STATE;
    }
    return ESP_OK;
}

static void userid_session_close(Se05xSession_t *us)
{
    smStatus_t st = Se05x_API_CloseSession(us);
    if (st != SM_OK) {
        ESP_LOGW(TAG, "CloseSession: SW 0x%04X", (unsigned)st);
    }
}

// Creates the UserID object if it is absent, then checks that `userid` opens a session with it.
// Refuses if another kind of object sits at EGEKEY_SE_TX_AUTH_ID.
static esp_err_t userid_ensure(const uint8_t userid[EGEKEY_SE_USERID_LEN])
{
    int auth;
    ESP_RETURN_ON_ERROR(auth_state(&auth), TAG, "auth state");
    if (auth < 0) {
        return ESP_ERR_INVALID_STATE;
    }
    if (auth == 0) {
        // UserID policy: no session may rewrite it; only a session authenticated with this very
        // UserID may delete it. Every other session (auth object 0 = default) gets no rights.
        const sss_policy_u self_pol = {
            .type = KPolicy_Common,
            .auth_obj_id = EGEKEY_SE_TX_AUTH_ID,
            .policy.common = {.can_Delete = 1},
        };
        const sss_policy_u others_pin = {
            .type = KPolicy_UserID,
            .auth_obj_id = 0,
            .policy.pin = {.can_Write = 0},
        };
        const sss_policy_u others_common = {
            .type = KPolicy_Common,
            .auth_obj_id = 0,
            .policy.common = {.can_Read = 0, .can_Write = 0, .can_Delete = DEV_DEFAULT_DELETE},
        };
        sss_policy_t policy = {.nPolicies = 3, .policies = {&self_pol, &others_pin, &others_common}};
        uint8_t buf[MAX_POLICY_BUFFER_SIZE];
        size_t buf_len = sizeof(buf);
        ESP_RETURN_ON_FALSE(sss_se05x_create_object_policy_buffer(&policy, buf, &buf_len) == kStatus_SSS_Success,
                            ESP_FAIL, TAG, "policy buffer");
        Se05xPolicy_t pol = {.value = buf, .value_len = buf_len};
        // INS_AUTH_OBJECT (kSE05x_AttestationType_AUTH) makes it an authentication object that can open
        // sessions; without it the applet refuses the write (SW 6985, seen on the SE050C1).
        // Max attempts 0: unlimited. A counter that runs out would lock the transaction key on this
        // development board for good (no factory reset is allowed).
        ESP_RETURN_ON_ERROR(sm_err(Se05x_API_WriteUserID(se(), &pol, 0, EGEKEY_SE_TX_AUTH_ID, userid,
                                                         EGEKEY_SE_USERID_LEN, kSE05x_AttestationType_AUTH),
                                   "WriteUserID"),
                            TAG, "create UserID");
        ESP_LOGI(TAG, "UserID auth object 0x%08" PRIX32 " created", EGEKEY_SE_TX_AUTH_ID);
    }

    // The UserID in the SE must be the one we hold before a key is bound to it.
    Se05xSession_t us;
    ESP_RETURN_ON_ERROR(userid_session_open(&us, userid, EGEKEY_SE_USERID_LEN, NULL), TAG,
                        "stored UserID does not open a session");
    userid_session_close(&us);
    return ESP_OK;
}

esp_err_t egekey_se_tx_provision(const uint8_t userid[EGEKEY_SE_USERID_LEN])
{
    egekey_tx_state_t state;
    ESP_RETURN_ON_ERROR(egekey_se_tx_state(&state), TAG, "state");
    if (state == EGEKEY_TX_READY) {
        return ESP_OK;
    }
    if (state == EGEKEY_TX_CONFLICT) {
        ESP_LOGE(TAG, "refusing to provision: 0x%08" PRIX32 "/0x%08" PRIX32 " hold other objects",
                 EGEKEY_SE_TX_KEY_ID, EGEKEY_SE_TX_AUTH_ID);
        return ESP_ERR_INVALID_STATE;
    }
    ESP_RETURN_ON_ERROR(userid_ensure(userid), TAG, "UserID");

    // Key policy: sign only in the UserID session; the default session may read the public key
    // and verify, nothing else (no sign, no delete, no export, no overwrite).
    const sss_policy_u owner_key = {
        .type = KPolicy_Asym_Key,
        .auth_obj_id = EGEKEY_SE_TX_AUTH_ID,
        .policy.asymmkey = {.can_Sign = 1, .can_Verify = 1, .can_Read = 1, .forbid_Derived_Output = 1},
    };
    const sss_policy_u owner_common = {
        .type = KPolicy_Common,
        .auth_obj_id = EGEKEY_SE_TX_AUTH_ID,
        .policy.common = {.can_Read = 1, .can_Delete = 1},
    };
    const sss_policy_u others_key = {
        .type = KPolicy_Asym_Key,
        .auth_obj_id = 0,
        .policy.asymmkey = {.can_Verify = 1, .can_Read = 1, .forbid_Derived_Output = 1},
    };
    const sss_policy_u others_common = {
        .type = KPolicy_Common,
        .auth_obj_id = 0,
        .policy.common = {.can_Read = 1},
    };
    sss_policy_t policy = {.nPolicies = 4, .policies = {&owner_key, &owner_common, &others_key, &others_common}};
    ESP_RETURN_ON_ERROR(generate_k1(EGEKEY_SE_TX_KEY_ID, &policy), TAG, "tx key");
    ESP_LOGI(TAG, "transaction key 0x%08" PRIX32 " generated inside the secure element", EGEKEY_SE_TX_KEY_ID);
    return ESP_OK;
}

esp_err_t egekey_se_tx_pubkey(uint8_t out[65])
{
    return read_pubkey(EGEKEY_SE_TX_KEY_ID, out);
}

esp_err_t egekey_se_tx_sign_digest(const uint8_t userid[EGEKEY_SE_USERID_LEN], const uint8_t digest[32],
                                   uint8_t *der, size_t *der_len)
{
    ESP_RETURN_ON_ERROR(require_key(EGEKEY_SE_TX_KEY_ID), TAG, "no transaction key");
    Se05xSession_t us;
    ESP_RETURN_ON_ERROR(userid_session_open(&us, userid, EGEKEY_SE_USERID_LEN, NULL), TAG, "UserID session");
    // ECSignatureAlgo SHA_256: the input is already the SHA-256 digest; no second hash.
    esp_err_t err = sm_err(Se05x_API_ECDSASign(&us, EGEKEY_SE_TX_KEY_ID, kSE05x_ECSignatureAlgo_SHA_256, digest, 32,
                                               der, der_len),
                           "ECDSASign (UserID session)");
    userid_session_close(&us);
    return err;
}

esp_err_t egekey_se_tx_probe(const uint8_t userid[EGEKEY_SE_USERID_LEN], egekey_tx_probe_t *p)
{
    memset(p, 0, sizeof(*p));
    ESP_RETURN_ON_ERROR(require_key(EGEKEY_SE_TX_KEY_ID), TAG, "no transaction key");
    // A fixed digest that is no transaction: SHA-256("EgeKey policy probe: must be refused").
    static const uint8_t probe[32] = {
        0x08, 0x8c, 0x05, 0xa7, 0x9d, 0xd9, 0xca, 0xb6, 0x62, 0xb5, 0x6d, 0x97, 0x82, 0xee, 0x0c, 0xa4,
        0xb2, 0x8b, 0x09, 0xf4, 0xa6, 0x44, 0x18, 0x6c, 0x0c, 0xd8, 0x62, 0xce, 0x71, 0xdb, 0x45, 0x76,
    };
    uint8_t der[80];
    size_t der_len = sizeof(der);
    p->default_sign_sw = (uint16_t)Se05x_API_ECDSASign(se(), EGEKEY_SE_TX_KEY_ID, kSE05x_ECSignatureAlgo_SHA_256,
                                                        probe, 32, der, &der_len);
    p->default_sign_refused = p->default_sign_sw != SM_OK;

    uint8_t wrong[EGEKEY_SE_USERID_LEN];
    memcpy(wrong, userid, sizeof(wrong));
    wrong[0] ^= 0x01;
    Se05xSession_t us;
    esp_err_t err = userid_session_open(&us, wrong, sizeof(wrong), &p->wrong_userid_sw);
    if (err == ESP_OK) {
        userid_session_close(&us);
    }
    p->wrong_userid_refused = err != ESP_OK;

    err = userid_session_open(&us, userid, EGEKEY_SE_USERID_LEN, &p->right_userid_sw);
    if (err == ESP_OK) {
        userid_session_close(&us);
    }
    p->right_userid_ok = err == ESP_OK;
    return ESP_OK;
}

// ---- recovery phrase wallet: imported key and stored entropy ----

// 0: absent, 1: a persistent binary file of EGEKEY_SE_SEED_LEN bytes, -1: anything else.
static esp_err_t seed_state(int *state)
{
    SE05x_Result_t exists = kSE05x_Result_NA;
    ESP_RETURN_ON_FALSE(Se05x_API_CheckObjectExists(se(), EGEKEY_SE_SEED_ID, &exists) == SM_OK, ESP_FAIL, TAG,
                        "CheckObjectExists failed");
    if (exists != kSE05x_Result_SUCCESS) {
        *state = 0;
        return ESP_OK;
    }
    SE05x_SecureObjectType_t type = 0;
    uint8_t transient = 0;
    smStatus_t st = Se05x_API_ReadType(se(), EGEKEY_SE_SEED_ID, &type, &transient, kSE05x_AttestationType_None);
    *state = (st == SM_OK && type == kSE05x_SecObjTyp_BINARY_FILE && transient == kSE05x_TransientIndicator_PERSISTENT)
                 ? 1
                 : -1;
    if (*state < 0) {
        ESP_LOGE(TAG, "object 0x%08" PRIX32 " (SW 0x%04X, type 0x%02X) is not the EgeKey seed: left untouched",
                 EGEKEY_SE_SEED_ID, (unsigned)st, (unsigned)type);
    }
    return ESP_OK;
}

esp_err_t egekey_se_wallet_state(egekey_wallet_state_t *state)
{
    if (!s_open) {
        return ESP_ERR_INVALID_STATE;
    }
    int seed, auth;
    egekey_key_state_t key;
    ESP_RETURN_ON_ERROR(seed_state(&seed), TAG, "seed state");
    ESP_RETURN_ON_ERROR(key_state(EGEKEY_SE_WALLET_KEY_ID, &key), TAG, "key state");
    ESP_RETURN_ON_ERROR(auth_state(&auth), TAG, "auth state");
    if (seed < 0 || key == EGEKEY_KEY_CONFLICT || auth < 0) {
        *state = EGEKEY_WALLET_CONFLICT;
    } else if (seed == 0 && key == EGEKEY_KEY_ABSENT) {
        *state = EGEKEY_WALLET_NONE;
    } else if (seed == 1 && key == EGEKEY_KEY_PRESENT && auth == 1) {
        *state = EGEKEY_WALLET_READY;
    } else {
        *state = EGEKEY_WALLET_PARTIAL;
    }
    return ESP_OK;
}

esp_err_t egekey_se_wallet_pubkey(uint8_t out[65])
{
    return read_pubkey(EGEKEY_SE_WALLET_KEY_ID, out);
}

esp_err_t egekey_se_wallet_sign_digest(const uint8_t userid[EGEKEY_SE_USERID_LEN], const uint8_t digest[32],
                                       uint8_t *der, size_t *der_len)
{
    ESP_RETURN_ON_ERROR(require_key(EGEKEY_SE_WALLET_KEY_ID), TAG, "no wallet key");
    Se05xSession_t us;
    ESP_RETURN_ON_ERROR(userid_session_open(&us, userid, EGEKEY_SE_USERID_LEN, NULL), TAG, "UserID session");
    esp_err_t err = sm_err(Se05x_API_ECDSASign(&us, EGEKEY_SE_WALLET_KEY_ID, kSE05x_ECSignatureAlgo_SHA_256, digest,
                                               32, der, der_len),
                           "ECDSASign (UserID session)");
    userid_session_close(&us);
    return err;
}

esp_err_t egekey_se_wallet_read_seed(const uint8_t userid[EGEKEY_SE_USERID_LEN], uint8_t out[EGEKEY_SE_SEED_LEN])
{
    if (!s_open) {
        return ESP_ERR_INVALID_STATE;
    }
    Se05xSession_t us;
    ESP_RETURN_ON_ERROR(userid_session_open(&us, userid, EGEKEY_SE_USERID_LEN, NULL), TAG, "UserID session");
    size_t len = EGEKEY_SE_SEED_LEN;
    esp_err_t err = sm_err(Se05x_API_ReadObject(&us, EGEKEY_SE_SEED_ID, 0, EGEKEY_SE_SEED_LEN, out, &len),
                           "ReadObject seed (UserID session)");
    userid_session_close(&us);
    if (err == ESP_OK && len != EGEKEY_SE_SEED_LEN) {
        err = ESP_ERR_INVALID_SIZE;
    }
    return err;
}

// Deletes the wallet objects created by a store call that failed its checks. UserID session
// only (the default session has no delete right on them); touches nothing else.
static void wallet_discard(const uint8_t userid[EGEKEY_SE_USERID_LEN], bool seed_created, bool key_created)
{
    Se05xSession_t us;
    if (userid_session_open(&us, userid, EGEKEY_SE_USERID_LEN, NULL) != ESP_OK) {
        ESP_LOGE(TAG, "cannot open the UserID session to remove the incomplete wallet");
        return;
    }
    if (key_created) {
        smStatus_t st = Se05x_API_DeleteSecureObject(&us, EGEKEY_SE_WALLET_KEY_ID);
        ESP_LOGW(TAG, "incomplete wallet: key 0x%08" PRIX32 " removed (SW 0x%04X)", EGEKEY_SE_WALLET_KEY_ID,
                 (unsigned)st);
    }
    if (seed_created) {
        smStatus_t st = Se05x_API_DeleteSecureObject(&us, EGEKEY_SE_SEED_ID);
        ESP_LOGW(TAG, "incomplete wallet: seed 0x%08" PRIX32 " removed (SW 0x%04X)", EGEKEY_SE_SEED_ID,
                 (unsigned)st);
    }
    userid_session_close(&us);
}

esp_err_t egekey_se_wallet_store(const uint8_t userid[EGEKEY_SE_USERID_LEN], const uint8_t entropy[EGEKEY_SE_SEED_LEN],
                                 const uint8_t priv[32], const uint8_t pub65[65], egekey_wallet_check_t *check)
{
    memset(check, 0, sizeof(*check));
    egekey_wallet_state_t state;
    ESP_RETURN_ON_ERROR(egekey_se_wallet_state(&state), TAG, "state");
    if (state != EGEKEY_WALLET_NONE) {
        ESP_LOGE(TAG, "refusing to store: wallet objects 0x%08" PRIX32 "/0x%08" PRIX32 " are not both absent",
                 EGEKEY_SE_WALLET_KEY_ID, EGEKEY_SE_SEED_ID);
        return ESP_ERR_INVALID_STATE;
    }
    ESP_RETURN_ON_ERROR(userid_ensure(userid), TAG, "UserID");

    // Seed policy: only the UserID session may read or delete it; nobody may rewrite it; the
    // default session has no right at all.
    // READ comes from the file policy: the middleware applies a common-policy READ only on
    // applet 7.x, so on the SE050C1 (3.x) a common READ was silently dropped and the UserID
    // session got SW 6986 (seen on ESER 2026-12-13). DELETE is a common right on both.
    const sss_policy_u seed_owner_file = {
        .type = KPolicy_File,
        .auth_obj_id = EGEKEY_SE_TX_AUTH_ID,
        .policy.file = {.can_Read = 1, .can_Write = 0},
    };
    const sss_policy_u seed_owner = {
        .type = KPolicy_Common,
        .auth_obj_id = EGEKEY_SE_TX_AUTH_ID,
        .policy.common = {.can_Delete = 1},
    };
    const sss_policy_u seed_others = {
        .type = KPolicy_Common,
        .auth_obj_id = 0,
        .policy.common = {.can_Read = 0, .can_Write = 0, .can_Delete = DEV_DEFAULT_DELETE},
    };
    sss_policy_t seed_policy = {.nPolicies = 3, .policies = {&seed_owner_file, &seed_owner, &seed_others}};
    // Key policy as for the transaction key: sign only in the UserID session; the default
    // session may read the public key and verify. No export, no overwrite.
    const sss_policy_u key_owner = {
        .type = KPolicy_Asym_Key,
        .auth_obj_id = EGEKEY_SE_TX_AUTH_ID,
        .policy.asymmkey = {.can_Sign = 1, .can_Verify = 1, .can_Read = 1, .forbid_Derived_Output = 1},
    };
    const sss_policy_u key_owner_common = {
        .type = KPolicy_Common,
        .auth_obj_id = EGEKEY_SE_TX_AUTH_ID,
        .policy.common = {.can_Read = 1, .can_Delete = 1},
    };
    const sss_policy_u key_others = {
        .type = KPolicy_Asym_Key,
        .auth_obj_id = 0,
        .policy.asymmkey = {.can_Verify = 1, .can_Read = 1, .forbid_Derived_Output = 1},
    };
    const sss_policy_u key_others_common = {
        .type = KPolicy_Common,
        .auth_obj_id = 0,
        .policy.common = {.can_Read = 1, .can_Delete = DEV_DEFAULT_DELETE},
    };
    sss_policy_t key_policy = {.nPolicies = 4,
                               .policies = {&key_owner, &key_owner_common, &key_others, &key_others_common}};

    uint8_t pbuf[MAX_POLICY_BUFFER_SIZE];
    size_t plen = sizeof(pbuf);
    ESP_RETURN_ON_FALSE(sss_se05x_create_object_policy_buffer(&seed_policy, pbuf, &plen) == kStatus_SSS_Success,
                        ESP_FAIL, TAG, "seed policy buffer");
    Se05xPolicy_t pol = {.value = pbuf, .value_len = plen};
    ESP_RETURN_ON_ERROR(sm_err(Se05x_API_WriteBinary(se(), &pol, EGEKEY_SE_SEED_ID, 0, EGEKEY_SE_SEED_LEN, entropy,
                                                     EGEKEY_SE_SEED_LEN),
                               "WriteBinary seed"),
                        TAG, "store seed");
    ESP_LOGI(TAG, "seed object 0x%08" PRIX32 " created", EGEKEY_SE_SEED_ID);

    // The private key crosses the I2C bus once here (plain APDU; see docs section 16).
    plen = sizeof(pbuf);
    esp_err_t err = sss_se05x_create_object_policy_buffer(&key_policy, pbuf, &plen) == kStatus_SSS_Success
                        ? ESP_OK
                        : ESP_FAIL;
    pol.value_len = plen;
    if (err == ESP_OK) {
        err = sm_err(Se05x_API_WriteECKey(se(), &pol, 0, EGEKEY_SE_WALLET_KEY_ID, kSE05x_ECCurve_Secp256k1, priv, 32,
                                          pub65, 65, kSE05x_INS_NA, kSE05x_KeyPart_Pair),
                     "WriteECKey wallet");
    }
    bool key_created = err == ESP_OK;
    if (key_created) {
        ESP_LOGI(TAG, "wallet key 0x%08" PRIX32 " imported", EGEKEY_SE_WALLET_KEY_ID);
    }

    // Checks: the SE reports the expected public key; the seed reads back in the UserID session;
    // the default session can neither read the seed nor sign with the key.
    uint8_t got[65], seed[EGEKEY_SE_SEED_LEN], der[80];
    size_t len = sizeof(seed), der_len = sizeof(der);
    if (err == ESP_OK) {
        check->pubkey_match = egekey_se_wallet_pubkey(got) == ESP_OK && memcmp(got, pub65, 65) == 0;
        check->seed_match = egekey_se_wallet_read_seed(userid, seed) == ESP_OK &&
                            memcmp(seed, entropy, EGEKEY_SE_SEED_LEN) == 0;
        check->default_seed_read_sw = (uint16_t)Se05x_API_ReadObject(se(), EGEKEY_SE_SEED_ID, 0, 0, seed, &len);
        check->default_seed_read_refused = check->default_seed_read_sw != SM_OK;
        static const uint8_t probe[32] = {0};   // zero digest: never a transaction hash
        check->default_sign_sw = (uint16_t)Se05x_API_ECDSASign(se(), EGEKEY_SE_WALLET_KEY_ID,
                                                                kSE05x_ECSignatureAlgo_SHA_256, probe, 32, der,
                                                                &der_len);
        check->default_sign_refused = check->default_sign_sw != SM_OK;
        // The SE holds the matching private key: a UserID-session signature over a fixed check
        // digest (SHA-256 of a constant text, no transaction) verifies with pub65.
        static const char text[] = "EgeKey wallet import check";
        uint8_t digest[32], rs[64];
        gno_sha256((const uint8_t *)text, sizeof(text) - 1, digest);
        der_len = sizeof(der);
        check->sign_verified = egekey_se_wallet_sign_digest(userid, digest, der, &der_len) == ESP_OK &&
                               gno_der_to_rs(der, der_len, rs) && gno_verify_digest(pub65, digest, rs);
        if (!(check->pubkey_match && check->sign_verified && check->seed_match && check->default_seed_read_refused &&
              check->default_sign_refused)) {
            err = ESP_ERR_INVALID_RESPONSE;
        }
    }
    memset(seed, 0, sizeof(seed));
    if (err != ESP_OK) {
        wallet_discard(userid, true, key_created);
    }
    return err;
}

#if CONFIG_EGEKEY_DEV_TOOLS
esp_err_t egekey_se_wallet_delete(egekey_wallet_delete_t *r)
{
    memset(r, 0, sizeof(*r));
    if (!s_open) {
        return ESP_ERR_INVALID_STATE;
    }
    egekey_wallet_state_t state;
    egekey_key_state_t tx;
    ESP_RETURN_ON_ERROR(egekey_se_wallet_state(&state), TAG, "state");
    ESP_RETURN_ON_ERROR(key_state(EGEKEY_SE_TX_KEY_ID, &tx), TAG, "tx key state");
    if (state == EGEKEY_WALLET_CONFLICT || tx == EGEKEY_KEY_CONFLICT) {
        return ESP_ERR_INVALID_STATE;   // other object types at our IDs: never touched
    }
    if (require_key(EGEKEY_SE_WALLET_KEY_ID) == ESP_OK) {
        r->key_sw = (uint16_t)Se05x_API_DeleteSecureObject(se(), EGEKEY_SE_WALLET_KEY_ID);
        r->key_deleted = r->key_sw == SM_OK;
    }
    int seed, auth;
    if (seed_state(&seed) == ESP_OK && seed == 1) {
        r->seed_sw = (uint16_t)Se05x_API_DeleteSecureObject(se(), EGEKEY_SE_SEED_ID);
        r->seed_deleted = r->seed_sw == SM_OK;
    }
    // The UserID also guards the transaction key: it stays while that key exists.
    if (tx == EGEKEY_KEY_ABSENT && auth_state(&auth) == ESP_OK && auth == 1) {
        r->userid_sw = (uint16_t)Se05x_API_DeleteSecureObject(se(), EGEKEY_SE_TX_AUTH_ID);
        r->userid_deleted = r->userid_sw == SM_OK;
    }
    ESP_LOGW(TAG, "wallet delete: key SW %04X, seed SW %04X, UserID SW %04X", r->key_sw, r->seed_sw, r->userid_sw);
    return ESP_OK;
}
#endif

// ---- attestation (read-only) ----

esp_err_t egekey_se_attest_key(uint32_t key_id, const uint8_t nonce[EGEKEY_SE_ATTEST_NONCE_LEN],
                               egekey_attest_t *out)
{
    memset(out, 0, sizeof(*out));
    if (key_id != EGEKEY_SE_TEST_KEY_ID && key_id != EGEKEY_SE_TX_KEY_ID && key_id != EGEKEY_SE_WALLET_KEY_ID) {
        return ESP_ERR_INVALID_ARG;
    }
    ESP_RETURN_ON_ERROR(require_key(key_id), TAG, "no key at 0x%08" PRIX32, key_id);
    out->key_id = key_id;
    out->data_len = sizeof(out->data);
    out->attributes_len = sizeof(out->attributes);
    out->chip_id_len = sizeof(out->chip_id);
    out->signature_len = sizeof(out->signature);
    SE05x_TimeStamp_t ts;
    smStatus_t st;
#if SSS_HAVE_SE05X_VER_GTE_07_02
    out->cmd_len = sizeof(out->cmd);
    out->obj_size_len = sizeof(out->obj_size);
    st = Se05x_API_ReadObject_W_Attst_V2(se(), key_id, 0, 0, EGEKEY_SE_ATTEST_KEY_ID,
                                         kSE05x_AttestationAlgo_EC_SHA_256, nonce, EGEKEY_SE_ATTEST_NONCE_LEN,
                                         out->data, &out->data_len, out->attributes, &out->attributes_len, &ts,
                                         out->chip_id, &out->chip_id_len, out->cmd, &out->cmd_len, out->obj_size,
                                         &out->obj_size_len, out->signature, &out->signature_len);
#else
    out->nonce_len = sizeof(out->nonce);
    st = Se05x_API_ReadObject_W_Attst(se(), key_id, 0, 0, EGEKEY_SE_ATTEST_KEY_ID, kSE05x_AttestationAlgo_EC_SHA_256,
                                      nonce, EGEKEY_SE_ATTEST_NONCE_LEN, out->data, &out->data_len, out->attributes,
                                      &out->attributes_len, &ts, out->nonce, &out->nonce_len, out->chip_id,
                                      &out->chip_id_len, out->signature, &out->signature_len);
#endif
    ESP_RETURN_ON_ERROR(sm_err(st, "ReadObject with attestation"), TAG, "attest");
    _Static_assert(sizeof(ts) == sizeof(out->timestamp), "timestamp size");
    memcpy(out->timestamp, &ts, sizeof(out->timestamp));
    return ESP_OK;
}

esp_err_t egekey_se_attest_cert(uint8_t *der, size_t *len)
{
    if (!s_open) {
        return ESP_ERR_INVALID_STATE;
    }
    uint16_t size = 0;
    ESP_RETURN_ON_ERROR(sm_err(Se05x_API_ReadSize(se(), EGEKEY_SE_ATTEST_CERT_ID, &size), "ReadSize"), TAG,
                        "certificate size");
    if (size == 0 || size > *len) {
        ESP_LOGE(TAG, "attestation certificate is %u bytes (buffer %u)", (unsigned)size, (unsigned)*len);
        return ESP_ERR_INVALID_SIZE;
    }
    // Chunks well below the 892-byte response limit.
    for (uint16_t off = 0; off < size;) {
        uint16_t n = size - off > 256 ? 256 : size - off;
        size_t got = n;
        ESP_RETURN_ON_ERROR(sm_err(Se05x_API_ReadObject(se(), EGEKEY_SE_ATTEST_CERT_ID, off, n, der + off, &got),
                                   "ReadObject cert"),
                            TAG, "certificate");
        if (got != n) {
            return ESP_ERR_INVALID_RESPONSE;
        }
        off += n;
    }
    *len = size;
    return ESP_OK;
}

