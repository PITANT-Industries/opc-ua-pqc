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
    ck_assert_int_eq(X509_set_version(cert, X509_VERSION_3), 1);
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
    addExtension(cert, NID_subject_key_identifier, "hash");
    addExtension(cert, NID_authority_key_identifier, "keyid:always");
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
    X509V3_CTX context;
    X509V3_set_ctx(&context, ca, NULL, NULL, crl, 0);
    X509V3_set_ctx_nodb(&context);
    X509_EXTENSION *authorityKeyId = X509V3_EXT_conf_nid(NULL, &context,
        NID_authority_key_identifier, "keyid:always");
    ck_assert_ptr_nonnull(authorityKeyId);
    ck_assert_int_eq(X509_CRL_add_ext(crl, authorityKeyId, -1), 1);
    X509_EXTENSION_free(authorityKeyId);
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

static void
removeExtension(X509 *cert, int nid) {
    int index = X509_get_ext_by_NID(cert, nid, -1);
    ck_assert_int_ge(index, 0);
    X509_EXTENSION_free(X509_delete_ext(cert, index));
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
    removeExtension(leaf, NID_key_usage);
    addExtension(leaf, NID_key_usage, "critical,digitalSignature");
    removeExtension(leaf, NID_authority_key_identifier);
    addIssuerExtension(leaf, ca, NID_authority_key_identifier, "keyid:always");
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

    /* A valid chain and a fresh CRL cannot replace the leaf's authority identifier. */
    X509 *withoutAuthority = X509_dup(leaf);
    ck_assert_ptr_nonnull(withoutAuthority);
    removeExtension(withoutAuthority, NID_authority_key_identifier);
    ck_assert_int_gt(X509_sign(withoutAuthority, issuer, EVP_sha256()), 0);
    UA_ByteString withAuthority = server.binding.certificate;
    server.binding.certificate = encodeCertificate(withoutAuthority);
    ck_assert_uint_eq(makePolicy(&policy, &client, &server, &list),
                      UA_STATUSCODE_BADSECURITYCHECKSFAILED);
    ck_assert_ptr_null(policy.policyContext);
    UA_ByteString_clear(&server.binding.certificate);
    server.binding.certificate = withAuthority;
    X509_free(withoutAuthority);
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

START_TEST(selfSignedLeafRequiresApplicationCertificateProfile) {
    Identity client = makeIdentity(UA_APPLICATIONTYPE_CLIENT);
    Identity server = makeIdentityWithKey(UA_APPLICATIONTYPE_SERVER, true);
    UA_TrustListDataType list;
    UA_TrustListDataType_init(&list);
    list.trustedCertificatesSize = 1;
    list.trustedCertificates = &server.binding.certificate;
    list.specifiedLists = UA_TRUSTLISTMASKS_TRUSTEDCERTIFICATES;
    UA_SecurityPolicy policy;
    memset(&policy, 0, sizeof(policy));
    GOOD(makePolicy(&policy, &client, &server, &list));
    policy.clear(&policy);

    const unsigned char *keyDer = server.certificatePrivateKey.data;
    EVP_PKEY *key = d2i_AutoPrivateKey(NULL, &keyDer, (long)server.certificatePrivateKey.length);
    ck_assert_ptr_nonnull(key);
    UA_ByteString original = server.binding.certificate;
    enum { MissingCommonName, MissingOrganization, MissingConstraints,
           MissingCertSign, OlderVersion, CaFlagSet };
    for(unsigned int defect = MissingCommonName; defect <= CaFlagSet; ++defect) {
        const unsigned char *pos = original.data;
        X509 *leaf = d2i_X509(NULL, &pos, (long)original.length);
        ck_assert_ptr_nonnull(leaf);
        switch(defect) {
        case MissingCommonName:
        case MissingOrganization: {
            X509_NAME *subject = X509_get_subject_name(leaf);
            int nid = defect == MissingCommonName ? NID_commonName : NID_organizationName;
            int index = X509_NAME_get_index_by_NID(subject, nid, -1);
            ck_assert_int_ge(index, 0);
            X509_NAME_ENTRY_free(X509_NAME_delete_entry(subject, index));
            ck_assert_int_eq(X509_set_issuer_name(leaf, subject), 1);
            break;
        }
        case MissingConstraints:
            removeExtension(leaf, NID_basic_constraints);
            break;
        case MissingCertSign:
            removeExtension(leaf, NID_key_usage);
            addExtension(leaf, NID_key_usage, "critical,digitalSignature");
            break;
        case OlderVersion:
            /* OpenSSL signs certificates carrying extensions as v3. */
            while(X509_get_ext_count(leaf) > 0)
                X509_EXTENSION_free(X509_delete_ext(leaf, 0));
            ck_assert_int_eq(X509_set_version(leaf, X509_VERSION_2), 1);
            break;
        case CaFlagSet:
            removeExtension(leaf, NID_basic_constraints);
            addExtension(leaf, NID_basic_constraints, "critical,CA:TRUE");
            break;
        }
        ck_assert_int_gt(X509_sign(leaf, key, EVP_sha256()), 0);
        if(defect == OlderVersion)
            ck_assert_int_eq(X509_get_version(leaf), X509_VERSION_2);
        server.binding.certificate = encodeCertificate(leaf);
        UA_StatusCode status = makePolicy(&policy, &client, &server, &list);
        ck_assert_msg(status == UA_STATUSCODE_BADSECURITYCHECKSFAILED,
                      "certificate defect %u returned %s", defect, UA_StatusCode_name(status));
        ck_assert_ptr_null(policy.policyContext);
        UA_ByteString_clear(&server.binding.certificate);
        X509_free(leaf);
    }
    server.binding.certificate = original;
    EVP_PKEY_free(key);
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
    /* A truncated DER leaf must fail cleanly for either binding. */
    --client.binding.certificate.length;
    ck_assert_uint_eq(makePolicy(&policy, &client, &server, &list),
                      UA_STATUSCODE_BADSECURITYCHECKSFAILED);
    ck_assert_ptr_null(policy.policyContext);
    ++client.binding.certificate.length;
    --server.binding.certificate.length;
    ck_assert_uint_eq(makePolicy(&policy, &client, &server, &list),
                      UA_STATUSCODE_BADSECURITYCHECKSFAILED);
    ck_assert_ptr_null(policy.policyContext);
    ++server.binding.certificate.length;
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

static void
decodeHex(UA_Byte *out, size_t size, const char *hex) {
    size_t decoded = 0;
    ck_assert_int_eq(OPENSSL_hexstr2buf_ex(out, size, &decoded, hex, 0), 1);
    ck_assert_uint_eq(decoded, size);
}

START_TEST(nativeProtectedChunk) {
    /* Frozen MSG and rollover MSG from tests/pqc-vectors/traffic/msg-02.json. */
    static const char *const wireHex[] = {
        "4d5347466d0000004433221188776655c85a510f6ef182b575385a7f81541c93170b799035ce36f0f"
        "5bdcbc05486ebdb9e078cb50d8dd97c8a3857e7deee327a04e9c0d33db1626cf741d48d731bd105"
        "cae5ab5ab4658c57b38c09dbb653a1d8eee39dc17a26e63ad0cf42f25c",
        "4d5347466d0000004433221188776655df393fa28c1610401966f646b0bfe306512505a4f42243a69"
        "132b3ab0b4e7dc6beb5f7c9fb685fd795bb1ad284a2f2e822ce3cba358088154b9f7edb7e83b2cf"
        "75f5d36e6d0e889bb9170f9a3e90a68a936d15a326fb77f3ed81e49c34"
    };
    static const char serviceHex[] =
        "0100ac010000000db3d31d83dd010200000000000000ffffffff88130000000000180000006f70632e"
        "7463703a2f2f6c6f63616c686f73743a343834300000000000000000";

    Identity client = makeIdentity(UA_APPLICATIONTYPE_CLIENT);
    Identity server = makeIdentity(UA_APPLICATIONTYPE_SERVER);
    UA_TrustListDataType list;
    UA_TrustListDataType_init(&list);
    list.trustedCertificatesSize = 1;
    list.trustedCertificates = &server.binding.certificate;
    list.specifiedLists = UA_TRUSTLISTMASKS_TRUSTEDCERTIFICATES;
    UA_SecurityPolicy clientPolicy, serverPolicy;
    GOOD(makePolicy(&clientPolicy, &client, &server, &list));
    list.trustedCertificates = &client.binding.certificate;
    GOOD(makePolicy(&serverPolicy, &server, &client, &list));

    PqcOpenChannel sending, receiving;
    memset(&sending, 0, sizeof(sending));
    memset(&receiving, 0, sizeof(receiving));
    sending.state = PQC_OPEN_KEYS_READY;
    receiving.state = PQC_OPEN_SERVER_SENT;
    sending.keysPending = receiving.keysPending = true;
    decodeHex(sending.traffic.clientToServer, sizeof(sending.traffic.clientToServer),
              "037aff167ade38f789b266e64b3586667d788072f93190c700c361ad941f7245"
              "6018ed5a6de1208b72bfca09");
    receiving.traffic = sending.traffic;
    const UA_UInt32 tokenId = 0x55667788;
    GOOD(clientPolicy.pqcInstallToken(&clientPolicy, &sending, tokenId));
    GOOD(serverPolicy.pqcInstallToken(&serverPolicy, &receiving, tokenId));
    ck_assert(!sending.keysPending);
    const UA_PqcTrafficKeys zeroKeys = {0};
    ck_assert_mem_eq(&sending.traffic, &zeroKeys, sizeof(zeroKeys));

    for(UA_UInt32 epoch = 0; epoch < 2; ++epoch) {
        UA_UInt32 seq = 2 - epoch; /* Sequence 2 after Issue, 1 after rollover. */
        UA_Byte expected[109], plain[109] = {0}, actual[109];
        decodeHex(expected, sizeof(expected), wireHex[epoch]);
        memcpy(plain, expected, 16);
        plain[16] = (UA_Byte)seq;
        plain[20] = 2; /* Request ID. */
        decodeHex(&plain[24], 69, serviceHex);
        memcpy(actual, plain, sizeof(actual));
        UA_ByteString packet = {sizeof(actual), actual};
        GOOD(clientPolicy.pqcProtectChunk(&clientPolicy, &sending, tokenId, seq, epoch, &packet));
        ck_assert_mem_eq(actual, expected, sizeof(expected));

        /* A changed tag or authenticated channel ID must leave ciphertext and
         * receive accounting intact. */
        const size_t alteredOctets[] = {sizeof(actual) - 1, 8};
        for(size_t i = 0; i < sizeof(alteredOctets) / sizeof(alteredOctets[0]); ++i) {
            UA_Byte altered[sizeof(actual)];
            memcpy(altered, expected, sizeof(altered));
            altered[alteredOctets[i]] ^= 1;
            memcpy(actual, altered, sizeof(actual));
            ck_assert_uint_eq(serverPolicy.pqcUnprotectChunk(&serverPolicy, &receiving, tokenId,
                                                             seq, epoch, &packet),
                              UA_STATUSCODE_BADSECURITYCHECKSFAILED);
            ck_assert_uint_eq(packet.length, sizeof(actual));
            ck_assert_mem_eq(actual, altered, sizeof(actual));
            ck_assert_uint_eq(receiving.current.receive.invocations, epoch);
        }
        memcpy(actual, expected, sizeof(actual));
        GOOD(serverPolicy.pqcUnprotectChunk(&serverPolicy, &receiving, tokenId, seq, epoch, &packet));
        ck_assert_uint_eq(packet.length, sizeof(actual) - 16);
        ck_assert_mem_eq(actual, plain, packet.length);
        ck_assert_uint_eq(sending.current.send.invocations, epoch + 1);
        ck_assert_uint_eq(receiving.current.receive.invocations, epoch + 1);
        ck_assert(sending.current.send.blocks == (epoch + 1) * 7);
        ck_assert(receiving.current.receive.blocks == (epoch + 1) * 7);
    }

    /* Exercise either-key renewal threshold and both hard limits without loops
     * or mutable test clocks. Reusing public fixture material is test-only. */
    UA_Byte testData[109];
    decodeHex(testData, sizeof(testData), wireHex[0]);
    UA_ByteString packet = {sizeof(testData), testData};
    receiving.current.receive.blocks = ((UA_UInt64)3 << 30) - 4097;
    ck_assert(!serverPolicy.pqcTokenNeedsRenewal(&serverPolicy, &receiving, tokenId));
    receiving.current.receive.blocks++;
    ck_assert(serverPolicy.pqcTokenNeedsRenewal(&serverPolicy, &receiving, tokenId));
    receiving.current.receive.blocks = ((UA_UInt64)1 << 32) - 6;
    ck_assert_uint_eq(serverPolicy.pqcUnprotectChunk(&serverPolicy, &receiving, tokenId, 2, 0, &packet),
                      UA_STATUSCODE_BADSECURITYCHECKSFAILED);
    ck_assert_uint_eq(receiving.current.receive.invocations, 2);
    sending.current.send.invocations = (3u << 18) - 2;
    ck_assert(!clientPolicy.pqcTokenNeedsRenewal(&clientPolicy, &sending, tokenId));
    sending.current.send.invocations++;
    ck_assert(clientPolicy.pqcTokenNeedsRenewal(&clientPolicy, &sending, tokenId));
    sending.current.send.invocations = 1u << 20;
    memset(&testData[16], 0, sizeof(testData) - 16);
    testData[16] = 2;
    ck_assert_uint_eq(clientPolicy.pqcProtectChunk(&clientPolicy, &sending, tokenId, 2, 0, &packet),
                      UA_STATUSCODE_BADSECURITYCHECKSFAILED);
    ck_assert_uint_eq(sending.current.send.invocations, 1u << 20);

    /* Publishing new keys retains the prior token's usage. A third install
     * requires explicit retirement, which wipes the retired material. */
    sending.keysPending = true;
    sending.traffic = sending.current.keys;
    sending.traffic.clientToServer[32] ^= 1;
    ck_assert_uint_eq(clientPolicy.pqcInstallToken(&clientPolicy, &sending, tokenId + 1),
                      UA_STATUSCODE_BADSECURITYCHECKSFAILED);
    sending.traffic.clientToServer[0] ^= 1;
    sending.traffic.serverToClient[0] ^= 2;
    GOOD(clientPolicy.pqcInstallToken(&clientPolicy, &sending, tokenId + 1));
    ck_assert(clientPolicy.pqcTokenNeedsRenewal(&clientPolicy, &sending, tokenId));
    ck_assert(!clientPolicy.pqcTokenNeedsRenewal(&clientPolicy, &sending, tokenId + 1));
    sending.keysPending = true;
    sending.traffic = sending.current.keys;
    sending.traffic.clientToServer[0] ^= 8;
    sending.traffic.serverToClient[0] ^= 16;
    ck_assert_uint_eq(clientPolicy.pqcInstallToken(&clientPolicy, &sending, tokenId + 2),
                      UA_STATUSCODE_BADINVALIDSTATE);
    clientPolicy.pqcForgetToken(&clientPolicy, &sending, tokenId);
    ck_assert_uint_eq(sending.previous.id, 0);
    ck_assert_mem_eq(&sending.previous.keys, &zeroKeys, sizeof(zeroKeys));
    ck_assert_uint_eq(clientPolicy.pqcProtectChunk(&clientPolicy, &sending, tokenId, 2, 0, &packet),
                      UA_STATUSCODE_BADSECURECHANNELTOKENUNKNOWN);
    GOOD(clientPolicy.pqcInstallToken(&clientPolicy, &sending, tokenId + 2));

    OPENSSL_cleanse(&sending, sizeof(sending));
    OPENSSL_cleanse(&receiving, sizeof(receiving));
    clientPolicy.clear(&clientPolicy);
    serverPolicy.clear(&serverPolicy);
    clearIdentity(&client);
    clearIdentity(&server);
}
END_TEST

int
main(void) {
    Suite *suite = suite_create("OPC UA PQC trust and key material");
    TCase *tc = tcase_create("private policy");
    tcase_add_test(tc, issuedLeafRequiresAuthorizedCrl);
    tcase_add_test(tc, selfSignedLeafRequiresApplicationCertificateProfile);
    tcase_add_test(tc, bindingAuthorizationAndTime);
    tcase_add_test(tc, nativeKeySchedule);
    tcase_add_test(tc, nativeProtectedChunk);
    suite_add_tcase(suite, tc);
    SRunner *runner = srunner_create(suite);
    srunner_set_fork_status(runner, CK_NOFORK);
    srunner_run_all(runner, CK_NORMAL);
    int failed = srunner_ntests_failed(runner);
    srunner_free(runner);
    return failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
