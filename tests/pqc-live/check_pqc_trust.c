/* SPDX-License-Identifier: MPL-2.0 */
#include "pqc_policy.h"
#include <open62541/plugin/log_stdout.h>
#include <check.h>
#include <stdlib.h>
#define GOOD(code) ck_assert_uint_eq((code), UA_STATUSCODE_GOOD)
#include "issue_identity.h"

static UA_ByteString
encodeCertificate(X509 *cert) {
    int length = i2d_X509(cert, NULL);
    ck_assert_int_gt(length, 0);
    UA_ByteString der = UA_BYTESTRING_NULL;
    GOOD(UA_ByteString_allocBuffer(&der, (size_t)length));
    unsigned char *pos = der.data;
    ck_assert_int_eq(i2d_X509(cert, &pos), length);
    return der;
}

static X509 *
makeAuthority(EVP_PKEY *key) {
    X509 *cert = X509_new();
    ck_assert_ptr_nonnull(cert);
    ck_assert_int_eq(X509_set_version(cert, 2), 1);
    ck_assert_int_eq(ASN1_INTEGER_set(X509_get_serialNumber(cert), 5678), 1);
    ck_assert_ptr_nonnull(X509_gmtime_adj(X509_getm_notBefore(cert), -3600));
    ck_assert_ptr_nonnull(X509_gmtime_adj(X509_getm_notAfter(cert), 86400));
    ck_assert_int_eq(X509_set_pubkey(cert, key), 1);
    X509_NAME *name = X509_get_subject_name(cert);
    ck_assert_int_eq(X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                               (const unsigned char*)"Test OPC UA CA", -1, -1, 0), 1);
    ck_assert_int_eq(X509_set_issuer_name(cert, name), 1);
    addExtension(cert, NID_basic_constraints, "critical,CA:TRUE");
    addExtension(cert, NID_key_usage, "critical,keyCertSign,cRLSign");
    ck_assert_int_gt(X509_sign(cert, key, EVP_sha256()), 0);
    return cert;
}

static UA_ByteString
makeCrl(X509 *ca, EVP_PKEY *signer, X509 *revokedLeaf, long nextUpdate) {
    X509_CRL *crl = X509_CRL_new();
    ck_assert_ptr_nonnull(crl);
    ck_assert_int_eq(X509_CRL_set_version(crl, 1), 1);
    ck_assert_int_eq(X509_CRL_set_issuer_name(crl, X509_get_subject_name(ca)), 1);
    ASN1_TIME *last = X509_gmtime_adj(NULL, -3600);
    ASN1_TIME *next = X509_gmtime_adj(NULL, nextUpdate);
    ck_assert_ptr_nonnull(last);
    ck_assert_ptr_nonnull(next);
    ck_assert_int_eq(X509_CRL_set1_lastUpdate(crl, last), 1);
    ck_assert_int_eq(X509_CRL_set1_nextUpdate(crl, next), 1);
    if(revokedLeaf) {
        X509_REVOKED *entry = X509_REVOKED_new();
        ck_assert_ptr_nonnull(entry);
        ck_assert_int_eq(X509_REVOKED_set_serialNumber(entry, X509_get_serialNumber(revokedLeaf)), 1);
        ck_assert_int_eq(X509_REVOKED_set_revocationDate(entry, last), 1);
        ck_assert_int_eq(X509_CRL_add0_revoked(crl, entry), 1);
    }
    ASN1_TIME_free(last);
    ASN1_TIME_free(next);
    ck_assert_int_gt(X509_CRL_sign(crl, signer, EVP_sha256()), 0);
    int length = i2d_X509_CRL(crl, NULL);
    ck_assert_int_gt(length, 0);
    UA_ByteString der = UA_BYTESTRING_NULL;
    GOOD(UA_ByteString_allocBuffer(&der, (size_t)length));
    unsigned char *pos = der.data;
    ck_assert_int_eq(i2d_X509_CRL(crl, &pos), length);
    X509_CRL_free(crl);
    return der;
}

static UA_StatusCode
makePolicy(UA_SecurityPolicy *policy, const Identity *client, const Identity *server,
           const UA_TrustListDataType *trust) {
    return UA_SecurityPolicy_PqcIssue(policy, &client->binding, &client->signingPrivateKey,
                                      &server->binding, trust, UA_Log_Stdout);
}

START_TEST(issuedLeafRequiresAuthorizedCrl) {
    Identity client = makeIdentity(UA_APPLICATIONTYPE_CLIENT);
    Identity server = makeIdentity(UA_APPLICATIONTYPE_SERVER);
    EVP_PKEY *issuer = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "prime256v1");
    ck_assert_ptr_nonnull(issuer);
    X509 *ca = makeAuthority(issuer);
    const unsigned char *pos = server.binding.certificate.data;
    X509 *leaf = d2i_X509(NULL, &pos, (long)server.binding.certificate.length);
    ck_assert_ptr_nonnull(leaf);
    ck_assert_int_eq(X509_set_issuer_name(leaf, X509_get_subject_name(ca)), 1);
    ck_assert_int_gt(X509_sign(leaf, issuer, EVP_sha256()), 0);
    UA_ByteString_clear(&server.binding.certificate);
    server.binding.certificate = encodeCertificate(leaf);
    UA_ByteString caDer = encodeCertificate(ca);
    UA_TrustListDataType list;
    UA_TrustListDataType_init(&list);
    list.trustedCertificatesSize = 1;
    list.trustedCertificates = &caDer;
    list.specifiedLists = UA_TRUSTLISTMASKS_TRUSTEDCERTIFICATES | UA_TRUSTLISTMASKS_TRUSTEDCRLS;
    UA_SecurityPolicy policy;
    memset(&policy, 0, sizeof(policy));
    ck_assert_uint_ne(makePolicy(&policy, &client, &server, &list), UA_STATUSCODE_GOOD);
    ck_assert_ptr_null(policy.policyContext);

    UA_ByteString crl = makeCrl(ca, issuer, NULL, 3600);
    list.trustedCrlsSize = 1;
    list.trustedCrls = &crl;
    GOOD(makePolicy(&policy, &client, &server, &list));
    void *channel = NULL;
    GOOD(policy.newChannelContext(&policy, &server.binding.certificate, &channel));
    policy.deleteChannelContext(&policy, channel);
    policy.clear(&policy);
    UA_ByteString_clear(&crl);

    crl = makeCrl(ca, issuer, leaf, 3600);
    ck_assert_uint_ne(makePolicy(&policy, &client, &server, &list), UA_STATUSCODE_GOOD);
    ck_assert_ptr_null(policy.policyContext);
    UA_ByteString_clear(&crl);
    crl = makeCrl(ca, issuer, NULL, -60);
    ck_assert_uint_ne(makePolicy(&policy, &client, &server, &list), UA_STATUSCODE_GOOD);
    UA_ByteString_clear(&crl);
    EVP_PKEY *other = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "prime256v1");
    ck_assert_ptr_nonnull(other);
    crl = makeCrl(ca, other, NULL, 3600);
    ck_assert_uint_ne(makePolicy(&policy, &client, &server, &list), UA_STATUSCODE_GOOD);
    UA_ByteString_clear(&crl);
    EVP_PKEY_free(other);
    X509_free(leaf);
    X509_free(ca);
    EVP_PKEY_free(issuer);
    UA_ByteString_clear(&caDer);
    clearIdentity(&client);
    clearIdentity(&server);
}
END_TEST

START_TEST(bindingAuthorizationAndTime) {
    Identity client = makeIdentity(UA_APPLICATIONTYPE_CLIENT);
    Identity server = makeIdentity(UA_APPLICATIONTYPE_SERVER);
    UA_TrustListDataType list;
    UA_TrustListDataType_init(&list);
    list.trustedCertificatesSize = 1;
    list.trustedCertificates = &server.binding.certificate;
    list.specifiedLists = UA_TRUSTLISTMASKS_TRUSTEDCERTIFICATES;
    UA_SecurityPolicy policy;
    memset(&policy, 0, sizeof(policy));
    server.binding.revoked = true;
    ck_assert_uint_ne(makePolicy(&policy, &client, &server, &list), UA_STATUSCODE_GOOD);
    server.binding.revoked = false;
    UA_ByteString raw = server.binding.signingPublicKey;
    server.binding.signingPublicKey = UA_BYTESTRING_NULL;
    ck_assert_uint_ne(makePolicy(&policy, &client, &server, &list), UA_STATUSCODE_GOOD);
    server.binding.signingPublicKey = raw;
    GOOD(makePolicy(&policy, &client, &server, &list));
    UA_ByteString scratch = UA_BYTESTRING_NULL;
    ck_assert_uint_eq(policy.certSignatureAlgorithm.sign(&policy, NULL, &scratch, &scratch),
                      UA_STATUSCODE_BADNOTSUPPORTED);
    ck_assert_uint_eq(policy.symEncryptionAlgorithm.encrypt(&policy, NULL, &scratch),
                      UA_STATUSCODE_BADNOTSUPPORTED);
    ck_assert_uint_eq(policy.generateKey(&policy, NULL, &scratch, &scratch, &scratch),
                      UA_STATUSCODE_BADNOTSUPPORTED);
    ck_assert_uint_eq(policy.updateCertificate(&policy, scratch, scratch),
                      UA_STATUSCODE_BADNOTSUPPORTED);
    void *channel = NULL;
    GOOD(policy.newChannelContext(&policy, &server.binding.certificate, &channel));
    UA_Byte nonceBytes[UA_PQC_KEM_NONCE_LENGTH];
    UA_ByteString nonce = {sizeof(nonceBytes), nonceBytes};
    GOOD(policy.generateNonce(&policy, channel, &nonce));
    PqcOpenChannel *pending = (PqcOpenChannel *)channel;
    ck_assert_ptr_nonnull(pending->client.ephemeralKey);
    ck_assert_uint_ne(policy.asymSignatureAlgorithm.sign(&policy, channel, &scratch, &scratch),
                      UA_STATUSCODE_GOOD);
    ck_assert_uint_eq(pending->state, PQC_OPEN_FAILED);
    ck_assert_ptr_null(pending->client.ephemeralKey);
    ck_assert_ptr_null(pending->clientNonce.data);
    policy.deleteChannelContext(&policy, channel);
    /* Exercise the time check on an active policy, without depending on wall
     * clock delays. Credentials were valid when the snapshot was built. */
    UA_PqcPolicyContext *pc = (UA_PqcPolicyContext *)policy.policyContext;
    pc->validUntil = UA_DateTime_now();
    channel = NULL;
    ck_assert_uint_ne(policy.newChannelContext(&policy, &server.binding.certificate, &channel),
                      UA_STATUSCODE_GOOD);
    ck_assert_ptr_null(channel);
    policy.clear(&policy);
    clearIdentity(&client);
    clearIdentity(&server);
}
END_TEST

START_TEST(nativeKeySchedule) {
    UA_Byte clientBytes[1184], serverBytes[1184] = {0};
    UA_PqcKemSecret shared;
    for(size_t i = 0; i < sizeof(clientBytes); ++i)
        clientBytes[i] = (UA_Byte)(i & 255);
    for(size_t i = 0; i < 1088; ++i)
        serverBytes[i] = (UA_Byte)(255 - (i & 255));
    for(size_t i = 0; i < sizeof(shared.data); ++i)
        shared.data[i] = (UA_Byte)(0x40 + i);
    UA_ByteString cn = {sizeof(clientBytes), clientBytes};
    UA_ByteString sn = {sizeof(serverBytes), serverBytes};
    UA_PqcTrafficKeys out;
    GOOD(UA_PqcPolicy_deriveTrafficKeys(&cn, &sn, &shared, &out));
    /* Expected key || base IV from tests/pqc-vectors/key-schedule-02.json. */
    static const UA_Byte c2s[] = {
        0x4d,0x68,0x80,0xda,0xf0,0x63,0x7c,0x99,0xe4,0xd2,0x91,0x8b,0x3a,0x55,0xc0,0x27,
        0xe6,0x65,0xee,0x55,0xdc,0x84,0x31,0x35,0x89,0xb8,0xe2,0x35,0x65,0xc9,0xa7,0xde,
        0x9e,0xc0,0x7a,0x70,0x16,0x94,0x83,0x36,0x1b,0x4d,0xed,0x87};
    static const UA_Byte s2c[] = {
        0x05,0xc7,0xf0,0xc1,0xb6,0x48,0x64,0x6c,0xd0,0xc5,0xa8,0x99,0xf2,0xad,0x25,0x65,
        0x51,0x57,0x4c,0x03,0x46,0x40,0xe5,0x5a,0xad,0x43,0x7d,0xa0,0x23,0xa5,0x13,0x6b,
        0xf1,0x27,0x2c,0x93,0x3e,0x99,0x4d,0xba,0x1a,0x65,0x3e,0x86};
    ck_assert_mem_eq(out.clientToServer, c2s, sizeof(c2s));
    ck_assert_mem_eq(out.serverToClient, s2c, sizeof(s2c));
    UA_PqcKemSecret_clear(&shared);
    OPENSSL_cleanse(&out, sizeof(out));
}
END_TEST

int
main(void) {
    Suite *suite = suite_create("OPC UA PQC trust and key schedule");
    TCase *tc = tcase_create("private policy");
    tcase_add_test(tc, issuedLeafRequiresAuthorizedCrl);
    tcase_add_test(tc, bindingAuthorizationAndTime);
    tcase_add_test(tc, nativeKeySchedule);
    suite_add_tcase(suite, tc);
    SRunner *runner = srunner_create(suite);
    srunner_set_fork_status(runner, CK_NOFORK);
    srunner_run_all(runner, CK_NORMAL);
    int failed = srunner_ntests_failed(runner);
    srunner_free(runner);
    return failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
