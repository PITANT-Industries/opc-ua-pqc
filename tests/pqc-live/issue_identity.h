/* SPDX-License-Identifier: MPL-2.0 */
#ifndef UA_TEST_PQC_IDENTITY_H_
#define UA_TEST_PQC_IDENTITY_H_

#include <open62541/plugin/securitypolicy_pqc.h>
#include <openssl/evp.h>
#include <openssl/x509v3.h>
#include <check.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    UA_PqcApplicationBinding binding;
    UA_ByteString signingPrivateKey;
    UA_ByteString certificatePrivateKey;
} Identity;

static void
addIssuerExtension(X509 *cert, X509 *issuer, int nid, const char *contents) {
    X509V3_CTX context;
    X509V3_set_ctx(&context, issuer, cert, NULL, NULL, 0);
    X509V3_set_ctx_nodb(&context);
    X509_EXTENSION *ext = X509V3_EXT_conf_nid(NULL, &context, nid, contents);
    ck_assert_ptr_nonnull(ext);
    ck_assert_int_eq(X509_add_ext(cert, ext, -1), 1);
    X509_EXTENSION_free(ext);
}

static void
addExtension(X509 *cert, int nid, const char *contents) {
    addIssuerExtension(cert, cert, nid, contents);
}

/* Fresh self-signed end-entity P-256 leaves, each with exactly one role.
 * Keep the certificate private key only for tests exercising a Session proof. */
static UA_ByteString
makeLeafWithKey(UA_Boolean isServer, UA_ByteString *keyDer) {
    static long serial = 0;
    serial++;
    EVP_PKEY *ec = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "prime256v1");
    X509 *cert = X509_new();
    ck_assert_ptr_nonnull(ec);
    ck_assert_ptr_nonnull(cert);
    ck_assert_int_eq(X509_set_version(cert, X509_VERSION_3), 1);
    ck_assert_int_eq(ASN1_INTEGER_set(X509_get_serialNumber(cert), serial), 1);
    ck_assert_ptr_nonnull(X509_gmtime_adj(X509_getm_notBefore(cert), -60));
    ck_assert_ptr_nonnull(X509_gmtime_adj(X509_getm_notAfter(cert), 7200));
    ck_assert_int_eq(X509_set_pubkey(cert, ec), 1);
    X509_NAME *name = X509_get_subject_name(cert);
    char cn[64];
    snprintf(cn, sizeof(cn), "PQC test %s %ld", isServer ? "server" : "client", serial);
    ck_assert_int_eq(X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                                (const unsigned char*)cn, -1, -1, 0), 1);
    ck_assert_int_eq(X509_NAME_add_entry_by_txt(name, "O", MBSTRING_ASC,
        (const unsigned char*)"OPC UA PQC Tests", -1, -1, 0), 1);
    ck_assert_int_eq(X509_set_issuer_name(cert, name), 1);
    addExtension(cert, NID_basic_constraints, "critical,CA:FALSE");
    addExtension(cert, NID_key_usage, "critical,digitalSignature,keyCertSign");
    addExtension(cert, NID_ext_key_usage, isServer ? "serverAuth" : "clientAuth");
    addExtension(cert, NID_subject_key_identifier, "hash");
    addExtension(cert, NID_authority_key_identifier, "keyid:always");
    addExtension(cert, NID_subject_alt_name, isServer ?
                 "URI:urn:pitant:pqc:live:server,DNS:localhost" :
                 "URI:urn:pitant:pqc:live:client");
    ck_assert_int_gt(X509_sign(cert, ec, EVP_sha256()), 0);
    int size = i2d_X509(cert, NULL);
    ck_assert_int_gt(size, 0);
    UA_ByteString der = UA_BYTESTRING_NULL;
    GOOD(UA_ByteString_allocBuffer(&der, (size_t)size));
    unsigned char *out = der.data;
    ck_assert_int_eq(i2d_X509(cert, &out), size);
    if(keyDer) {
        PKCS8_PRIV_KEY_INFO *p8 = EVP_PKEY2PKCS8(ec);
        ck_assert_ptr_nonnull(p8);
        int keySize = i2d_PKCS8_PRIV_KEY_INFO(p8, NULL);
        ck_assert_int_gt(keySize, 0);
        GOOD(UA_ByteString_allocBuffer(keyDer, (size_t)keySize));
        out = keyDer->data;
        ck_assert_int_eq(i2d_PKCS8_PRIV_KEY_INFO(p8, &out), keySize);
        PKCS8_PRIV_KEY_INFO_free(p8);
    }
    X509_free(cert);
    EVP_PKEY_free(ec);
    return der;
}

static inline UA_ByteString
makeLeaf(UA_Boolean isServer) {
    return makeLeafWithKey(isServer, NULL);
}

static Identity
makeIdentityWithKey(UA_ApplicationType role, UA_Boolean retainCertificateKey) {
    Identity id;
    memset(&id, 0, sizeof(id));
    id.binding.role = role;
    UA_Boolean isServer = (role == UA_APPLICATIONTYPE_SERVER);
    id.binding.applicationUri = isServer ? UA_STRING("urn:pitant:pqc:live:server") :
                                          UA_STRING("urn:pitant:pqc:live:client");
    id.binding.hostname = isServer ? UA_STRING("localhost") : UA_STRING_NULL;
    id.binding.validFrom = UA_DateTime_now() - UA_DATETIME_SEC;
    id.binding.validUntil = id.binding.validFrom + 3600 * UA_DATETIME_SEC;
    id.binding.certificate = makeLeafWithKey(isServer,
        retainCertificateKey ? &id.certificatePrivateKey : NULL);
    EVP_PKEY *pair = EVP_PKEY_Q_keygen(NULL, NULL, "ML-DSA-65");
    ck_assert_ptr_nonnull(pair);
    GOOD(UA_ByteString_allocBuffer(&id.binding.signingPublicKey, 1952));
    size_t n = id.binding.signingPublicKey.length;
    ck_assert_int_eq(EVP_PKEY_get_raw_public_key(pair, id.binding.signingPublicKey.data, &n), 1);
    ck_assert_uint_eq(n, 1952);
    PKCS8_PRIV_KEY_INFO *p8 = EVP_PKEY2PKCS8(pair);
    ck_assert_ptr_nonnull(p8);
    int encodedSize = i2d_PKCS8_PRIV_KEY_INFO(p8, NULL);
    ck_assert_int_gt(encodedSize, 0);
    GOOD(UA_ByteString_allocBuffer(&id.signingPrivateKey, (size_t)encodedSize));
    unsigned char *out = id.signingPrivateKey.data;
    ck_assert_int_eq(i2d_PKCS8_PRIV_KEY_INFO(p8, &out), encodedSize);
    PKCS8_PRIV_KEY_INFO_free(p8);
    EVP_PKEY_free(pair);
    return id;
}

static inline Identity
makeIdentity(UA_ApplicationType role) {
    return makeIdentityWithKey(role, false);
}

static void
clearIdentity(Identity *id) {
    if(id->certificatePrivateKey.length > 0)
        OPENSSL_cleanse(id->certificatePrivateKey.data, id->certificatePrivateKey.length);
    UA_ByteString_clear(&id->certificatePrivateKey);
    OPENSSL_cleanse(id->signingPrivateKey.data, id->signingPrivateKey.length);
    UA_ByteString_clear(&id->signingPrivateKey);
    UA_ByteString_clear(&id->binding.signingPublicKey);
    UA_ByteString_clear(&id->binding.certificate);
}

#endif
