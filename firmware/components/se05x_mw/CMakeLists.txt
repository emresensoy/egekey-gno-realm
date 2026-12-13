# NXP Plug & Trust middleware (mini package, BSD-3-Clause) built for ESP-IDF.
# Sources live in third_party/plug-and-trust (pinned by tools/fetch_deps.sh).
# Plain (unauthenticated) T=1oI2C session, no host crypto. The applet / version
# pair is chosen by the EgeKey secure element variant in menuconfig.

set(PNT ${CMAKE_CURRENT_LIST_DIR}/../../../third_party/plug-and-trust)
if(NOT EXISTS ${PNT}/sss/inc/fsl_sss_ftr.h.in)
    message(FATAL_ERROR "Plug & Trust middleware missing at ${PNT}. Run tools/fetch_deps.sh")
endif()

set(HL ${PNT}/hostlib/hostLib)
set(srcs
    ${PNT}/sss/src/fsl_sss_apis.c
    ${PNT}/sss/src/fsl_sss_util_asn1_der.c
    ${PNT}/sss/src/fsl_sss_util_rsa_sign_utils.c
    ${PNT}/sss/src/se05x/fsl_sss_se05x_apis.c
    ${PNT}/sss/src/se05x/fsl_sss_se05x_mw.c
    ${PNT}/sss/src/se05x/fsl_sss_se05x_policy.c
    ${HL}/libCommon/infra/global_platf.c
    ${HL}/libCommon/infra/sm_apdu.c
    ${HL}/libCommon/infra/sm_connect.c
    ${HL}/libCommon/infra/sm_errors.c
    ${HL}/libCommon/infra/sm_printf.c
    ${HL}/libCommon/log/nxLog.c
    ${HL}/libCommon/smCom/smCom.c
    ${HL}/libCommon/smCom/smComT1oI2C.c
    ${HL}/libCommon/smCom/T1oI2C/phNxpEse_Api.c
    ${HL}/libCommon/smCom/T1oI2C/phNxpEsePal_i2c.c
    ${HL}/libCommon/smCom/T1oI2C/phNxpEseProto7816_3.c
    ${HL}/se05x/src/se05x_ECC_curves.c
    ${HL}/se05x/src/se05x_mw.c
    ${HL}/se05x/src/se05x_tlv.c
    ${HL}/se05x_03_xx_xx/se05x_APDU.c
    port/i2c_a7_esp32.c
    port/sm_timer_esp32.c
)

idf_component_register(SRCS ${srcs}
    INCLUDE_DIRS
        ${PNT}/sss/inc
        ${PNT}/sss/port/default
        ${PNT}/sss/ex/inc
        ${HL}/inc
        ${HL}/libCommon/infra
        ${HL}/libCommon/log
        ${HL}/libCommon/smCom
        ${HL}/libCommon/smCom/T1oI2C
        ${HL}/se05x_03_xx_xx
        ${HL}/platform/inc
    REQUIRES board
    PRIV_REQUIRES esp_driver_i2c pthread log)

# ---- fsl_sss_ftr.h: same values as the mini package's simwlib_cmake_options.cmake ----
foreach(v SSS_HAVE_APPLET_NONE SSS_HAVE_APPLET_SE05X_A SSS_HAVE_APPLET_SE05X_B SSS_HAVE_APPLET_SE05X_C
          SSS_HAVE_APPLET_SE051_H SSS_HAVE_APPLET_AUTH SSS_HAVE_APPLET_SE050_E SSS_HAVE_APPLET_LOOPBACK
          SSS_HAVE_SE05X_VER_03_XX SSS_HAVE_SE05X_VER_07_02
          SSS_HAVE_HOSTCRYPTO_MBEDTLS SSS_HAVE_HOSTCRYPTO_OPENSSL SSS_HAVE_HOSTCRYPTO_USER
          SSS_HAVE_MBEDTLS_ALT_SSS SSS_HAVE_MBEDTLS_ALT_PSA SSS_HAVE_SCP_SCP03_SSS
          SSS_HAVE_FIPS_SE050 SSS_HAVE_FIPS_140_2 SSS_HAVE_FIPS_140_3 SSS_HAVE_SBL_SBL_LPC55S
          SSS_HAVE_SE05X_AUTH_USERID SSS_HAVE_SE05X_AUTH_PLATFSCP03 SSS_HAVE_SE05X_AUTH_AESKEY
          SSS_HAVE_SE05X_AUTH_ECKEY SSS_HAVE_SE05X_AUTH_USERID_PLATFSCP03
          SSS_HAVE_SE05X_AUTH_AESKEY_PLATFSCP03 SSS_HAVE_SE05X_AUTH_ECKEY_PLATFSCP03
          SSS_HAVE_OPENSSL_1_1_1 SSS_HAVE_OPENSSL_3_0 SSS_HAVE_MBEDTLS_2_X SSS_HAVE_MBEDTLS_3_X
          SSS_HAVE_SE_RESET_LOGIC_0 SSSFTR_SE05X_AuthSession SSS_HAVE_NXPNFCRDLIB)
    set(${v} 0)
endforeach()
foreach(v SSS_HAVE_HOSTCRYPTO_NONE SSS_HAVE_MBEDTLS_ALT_NONE SSS_HAVE_SCP_NONE SSS_HAVE_FIPS_NONE
          SSS_HAVE_SBL_NONE SSS_HAVE_SE05X_AUTH_NONE SSS_HAVE_SE_RESET_LOGIC_1
          SSSFTR_SE05X_AES SSSFTR_SE05X_ECC SSSFTR_SE05X_RSA SSSFTR_SE05X_KEY_SET SSSFTR_SE05X_KEY_GET
          SSSFTR_SE05X_AuthECKey SSSFTR_SE05X_CREATE_DELETE_CRYPTOOBJ
          SSSFTR_SW_AES SSSFTR_SW_ECC SSSFTR_SW_RSA SSSFTR_SW_KEY_SET SSSFTR_SW_KEY_GET
          SSSFTR_SW_TESTCOUNTERPART SSS_HAVE_ECC SSS_HAVE_RSA SSS_HAVE_EC_ED SSS_HAVE_EC_MONT
          SSS_HAVE_TLS_HANDSHAKE SSS_HAVE_IMPORT SSS_HAVE_MIFARE_DESFIRE SSS_HAVE_PBKDF2)
    set(${v} 1)
endforeach()
if(CONFIG_EGEKEY_SE_SE050E2)
    set(SSS_HAVE_APPLET_SE050_E 1)
    set(SSS_HAVE_SE05X_VER_07_02 1)
    set(SSSFTR_SE05X_RSA 0)
    set(SSS_HAVE_RSA 0)
else()
    set(SSS_HAVE_APPLET_SE05X_C 1)
    set(SSS_HAVE_SE05X_VER_03_XX 1)
endif()
configure_file(${PNT}/sss/inc/fsl_sss_ftr.h.in ${CMAKE_CURRENT_BINARY_DIR}/ftr/fsl_sss_ftr.h)
target_include_directories(${COMPONENT_LIB} PUBLIC ${CMAKE_CURRENT_BINARY_DIR}/ftr)

target_compile_definitions(${COMPONENT_LIB} PUBLIC
    SSS_USE_FTR_FILE SMCOM_T1oI2C T1oI2C T1oI2C_UM11225 T1OI2C_RETRY_ON_I2C_FAILED)
# Third-party code: keep its warnings out of the EgeKey build log.
target_compile_options(${COMPONENT_LIB} PRIVATE -w)
