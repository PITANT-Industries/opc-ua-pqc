/* SPDX-License-Identifier: MPL-2.0 */
#include "pqc_policy.h"
#include "securitypolicy_common.h"
#include <openssl/core_names.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/x509v3.h>
#include <limits.h>
#include <string.h>

static X509 *
pqcParseLeaf(const UA_ByteString *der) {
    if(!der->data || der->length == 0 || der->length > LONG_MAX)
        return NULL;
    const unsigned char *pos = der->data;
    X509 *cert = d2i_X509(NULL, &pos, (long)der->length);
    if(pos != der->data + der->length) {
        X509_free(cert);
        return NULL;
    }
    return cert;
}

static UA_Boolean
pqcUriMatches(X509 *cert, const UA_String *uri) {
    if(!uri->length || !uri->data || memchr(uri->data, 0, uri->length))
        return false;
    GENERAL_NAMES *names = (GENERAL_NAMES *)X509_get_ext_d2i(
        cert, NID_subject_alt_name, NULL, NULL);
    size_t uris = 0;
    UA_Boolean match = false;
    for(int i = 0; i < sk_GENERAL_NAME_num(names); ++i) {
        GENERAL_NAME *name = sk_GENERAL_NAME_value(names, i);
        if(name->type != GEN_URI)
            continue;
        uris++;
        ASN1_IA5STRING *s = name->d.uniformResourceIdentifier;
        match = ASN1_STRING_length(s) == (int64_t)uri->length &&
            memcmp(ASN1_STRING_get0_data(s), uri->data, uri->length) == 0;
    }
    GENERAL_NAMES_free(names);
    return uris == 1 && match;
}

static UA_Boolean
pqcHostMatches(X509 *cert, const UA_String *hostname) {
    char name[256];
    if(!hostname->data || hostname->length == 0 || hostname->length >= sizeof(name) ||
       memchr(hostname->data, 0, hostname->length))
        return false;
    memcpy(name, hostname->data, hostname->length);
    name[hostname->length] = 0;
    ASN1_OCTET_STRING *ip = a2i_IPADDRESS(name);
    if(ip) {
        int ok = X509_check_ip(cert, ASN1_STRING_get0_data(ip),
                               (size_t)ASN1_STRING_length(ip), 0);
        ASN1_OCTET_STRING_free(ip);
        return ok == 1;
    }
    return X509_check_host(cert, name, hostname->length,
                           X509_CHECK_FLAG_NEVER_CHECK_SUBJECT |
                           X509_CHECK_FLAG_NO_WILDCARDS, NULL) == 1;
}

static UA_Boolean
pqcHasSubjectAttribute(const X509_NAME *subject, int nid) {
    int index = X509_NAME_get_index_by_NID(subject, nid, -1);
    if(index < 0)
        return false;
    const ASN1_STRING *value = X509_NAME_ENTRY_get_data(X509_NAME_get_entry(subject, index));
    return value && ASN1_STRING_length(value) > 0;
}

static UA_Boolean
pqcCheckBinding(const UA_PqcApplicationBinding *binding, X509 *cert, int selfSigned) {
    if(!cert || binding->revoked ||
       !binding->signingPublicKey.data || binding->signingPublicKey.length != 1952 ||
       X509_get_version(cert) != X509_VERSION_3 || selfSigned < 0)
        return false;
    const X509_NAME *subject = X509_get_subject_name(cert);
    const uint32_t flags = X509_get_extension_flags(cert);
    const uint32_t required = EXFLAG_BCONS | EXFLAG_KUSAGE | EXFLAG_XKUSAGE;
    const uint32_t usage = KU_DIGITAL_SIGNATURE | (selfSigned ? KU_KEY_CERT_SIGN : 0);
    if((flags & required) != required || (flags & (EXFLAG_INVALID | EXFLAG_CA)) ||
       X509_get_pathlen(cert) >= 0 || (X509_get_key_usage(cert) & usage) != usage ||
       !pqcHasSubjectAttribute(subject, NID_commonName) ||
       !pqcHasSubjectAttribute(subject, NID_organizationName) ||
       !pqcUriMatches(cert, &binding->applicationUri))
        return false;
    if(!selfSigned) {
        const ASN1_OCTET_STRING *authorityKeyId = X509_get0_authority_key_id(cert);
        if(!authorityKeyId || ASN1_STRING_length(authorityKeyId) <= 0)
            return false;
    }
    EVP_PKEY *key = X509_get0_pubkey(cert);
    char group[64];
    size_t len = 0;
    if(!key || !EVP_PKEY_is_a(key, "EC") ||
       !EVP_PKEY_get_group_name(key, group, sizeof(group), &len) ||
       OBJ_txt2nid(group) != NID_X9_62_prime256v1)
        return false;
    uint32_t eku = X509_get_extended_key_usage(cert);
    if(binding->role == UA_APPLICATIONTYPE_CLIENT)
        return (eku & XKU_SSL_CLIENT) != 0;
    return binding->role == UA_APPLICATIONTYPE_SERVER && (eku & XKU_SSL_SERVER) &&
        pqcHostMatches(cert, &binding->hostname);
}

static UA_Boolean
pqcLeafValidNow(const X509 *cert) {
    return X509_cmp_current_time(X509_get0_notBefore(cert)) < 0 &&
        X509_cmp_current_time(X509_get0_notAfter(cert)) > 0;
}

UA_Boolean
UA_PqcPolicy_validNow(const UA_PqcPolicyContext *ctx) {
    UA_DateTime now = UA_DateTime_now();
    return ctx->validFrom <= now && now < ctx->validUntil &&
        pqcLeafValidNow(ctx->localLeaf) && pqcLeafValidNow(ctx->peerLeaf);
}

/* Every CRL and issuer is local, authenticated configuration. Require a
 * complete chain and current, signed CRLs for CA-issued application leaves. */
static UA_Boolean
pqcAddCertificates(X509_STORE *store, STACK_OF(X509) *issuers,
                   const UA_ByteString *list, size_t count) {
    if(count && !list)
        return false;
    for(size_t i = 0; i < count; ++i) {
        X509 *cert = pqcParseLeaf(&list[i]);
        if(!cert)
            return false;
        if(issuers && sk_X509_push(issuers, cert))
            continue; /* stack owns cert */
        int ok = store && X509_STORE_add_cert(store, cert) == 1;
        X509_free(cert);
        if(!ok)
            return false;
    }
    return true;
}

static UA_Boolean
pqcAddCrls(X509_STORE *store, const UA_ByteString *list, size_t count) {
    if(count && !list)
        return false;
    for(size_t i = 0; i < count; ++i) {
        const unsigned char *pos = list[i].data;
        if(!pos || !list[i].length || list[i].length > LONG_MAX)
            return false;
        X509_CRL *crl = d2i_X509_CRL(NULL, &pos, (long)list[i].length);
        int ok = crl && pos == list[i].data + list[i].length &&
            X509_STORE_add_crl(store, crl) == 1;
        X509_CRL_free(crl);
        if(!ok)
            return false;
    }
    return true;
}

UA_Boolean
UA_PqcPolicy_verifyTrust(const UA_PqcPolicyContext *ctx) {
    X509_STORE_CTX *verify = X509_STORE_CTX_new();
    int ok = verify && X509_STORE_CTX_init(verify, ctx->trust, ctx->peerLeaf, ctx->issuers) == 1 &&
        X509_verify_cert(verify) == 1;
    X509_STORE_CTX_free(verify);
    return ok != 0;
}

static int
pqcNoPassword(char *buf, int size, int writing, void *data) {
    return 0;
}

static EVP_PKEY *
pqcReadSigner(const UA_ByteString *encoded) {
    if(!encoded->data || !encoded->length || encoded->length > INT_MAX)
        return NULL;
    if(encoded->data[0] == '-') {
        BIO *bio = BIO_new_mem_buf(encoded->data, (int)encoded->length);
        EVP_PKEY *key = bio ? PEM_read_bio_PrivateKey(bio, NULL, pqcNoPassword, NULL) : NULL;
        BIO_free(bio);
        return key;
    }
    const unsigned char *pos = encoded->data;
    EVP_PKEY *key = d2i_AutoPrivateKey(NULL, &pos, (long)encoded->length);
    if(pos != encoded->data + encoded->length) {
        EVP_PKEY_free(key);
        return NULL;
    }
    return key;
}

UA_StatusCode
UA_PqcPolicy_loadIdentities(UA_PqcPolicyContext *ctx, const UA_PqcApplicationBinding *local,
                            const UA_ByteString *key, const UA_PqcApplicationBinding *peer,
                            const UA_TrustListDataType *trust) {
    if(local->role == peer->role || !trust->trustedCertificatesSize)
        return UA_STATUSCODE_BADSECURITYCHECKSFAILED;
    ctx->localRole = local->role;
    ctx->validFrom = local->validFrom > peer->validFrom ? local->validFrom : peer->validFrom;
    ctx->validUntil = local->validUntil < peer->validUntil ? local->validUntil : peer->validUntil;
    ctx->localLeaf = pqcParseLeaf(&local->certificate);
    ctx->peerLeaf = pqcParseLeaf(&peer->certificate);
    if(!ctx->localLeaf || !ctx->peerLeaf)
        return UA_STATUSCODE_BADSECURITYCHECKSFAILED;
    /* A self-signed leaf still has to be authorized by the peer trust store. */
    int localSelfSigned = X509_self_signed(ctx->localLeaf, 1);
    int peerSelfSigned = X509_self_signed(ctx->peerLeaf, 1);
    if(!pqcCheckBinding(local, ctx->localLeaf, localSelfSigned) ||
       !pqcCheckBinding(peer, ctx->peerLeaf, peerSelfSigned) ||
       !UA_PqcPolicy_validNow(ctx))
        return UA_STATUSCODE_BADSECURITYCHECKSFAILED;
    ctx->localSigner = pqcReadSigner(key);
    UA_Byte raw[1952];
    size_t length = sizeof(raw);
    if(!ctx->localSigner || !EVP_PKEY_is_a(ctx->localSigner, "ML-DSA-65") ||
       EVP_PKEY_get_raw_public_key(ctx->localSigner, raw, &length) != 1 ||
       length != sizeof(raw) || memcmp(raw, local->signingPublicKey.data, length))
        return UA_STATUSCODE_BADSECURITYCHECKSFAILED;
    ctx->peerVerifier = EVP_PKEY_new_raw_public_key_ex(NULL, "ML-DSA-65", NULL,
                                                       peer->signingPublicKey.data, 1952);
    ctx->trust = X509_STORE_new();
    ctx->issuers = sk_X509_new_null();
    if(!ctx->peerVerifier || !ctx->trust || !ctx->issuers)
        return UA_STATUSCODE_BADINTERNALERROR;
    if(!pqcAddCertificates(ctx->trust, NULL, trust->trustedCertificates, trust->trustedCertificatesSize) ||
       !pqcAddCertificates(NULL, ctx->issuers, trust->issuerCertificates, trust->issuerCertificatesSize) ||
       !pqcAddCrls(ctx->trust, trust->trustedCrls, trust->trustedCrlsSize) ||
       !pqcAddCrls(ctx->trust, trust->issuerCrls, trust->issuerCrlsSize))
        return UA_STATUSCODE_BADSECURITYCHECKSFAILED;
    if(!peerSelfSigned || trust->trustedCrlsSize || trust->issuerCrlsSize) {
        if(!X509_STORE_set_flags(ctx->trust, X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL))
            return UA_STATUSCODE_BADINTERNALERROR;
    }
    unsigned int thumbLength = 0;
    if(!UA_PqcPolicy_verifyTrust(ctx) ||
       X509_digest(ctx->localLeaf, EVP_sha1(), ctx->localThumb, &thumbLength) != 1 ||
       thumbLength != sizeof(ctx->localThumb))
        return UA_STATUSCODE_BADSECURITYCHECKSFAILED;
    return UA_ByteString_copy(&peer->certificate, &ctx->peerDer);
}

static UA_StatusCode
pqcSessionNonce(const UA_SecurityPolicy *policy, UA_ByteString *nonce) {
    if(!nonce || !nonce->data || nonce->length != 32)
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    return RAND_bytes(nonce->data, 32) == 1 ?
        UA_STATUSCODE_GOOD : UA_STATUSCODE_BADINTERNALERROR;
}

static size_t
pqcSessionSignatureSize(const UA_SecurityPolicy *policy, const void *channelContext) {
    return 64; /* Two fixed-width P-256 values, r then s */
}

static UA_StatusCode
pqcSignSession(const UA_SecurityPolicy *policy, void *channelContext,
               const UA_ByteString *message, UA_ByteString *signature) {
    const UA_PqcPolicyContext *ctx = (const UA_PqcPolicyContext *)policy->policyContext;
    if(!ctx->localSessionKey || !UA_PqcPolicy_validNow(ctx))
        return UA_STATUSCODE_BADSECURITYCHECKSFAILED;
    if(!message || !message->data || !signature || !signature->data ||
       signature->length != 64)
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    return UA_Openssl_ECDSA_SHA256_Sign(message, ctx->localSessionKey, signature);
}

static UA_StatusCode
pqcVerifySession(const UA_SecurityPolicy *policy, void *channelContext,
                 const UA_ByteString *message, const UA_ByteString *signature) {
    const UA_PqcPolicyContext *ctx = (const UA_PqcPolicyContext *)policy->policyContext;
    if(!UA_PqcPolicy_validNow(ctx) || !UA_PqcPolicy_verifyTrust(ctx))
        return UA_STATUSCODE_BADSECURITYCHECKSFAILED;
    if(!message || !message->data || !signature || !signature->data ||
       signature->length != 64)
        return UA_STATUSCODE_BADAPPLICATIONSIGNATUREINVALID;
    return UA_Openssl_ECDSA_SHA256_Verify(message, ctx->peerLeaf, signature);
}

UA_StatusCode
UA_PqcPolicy_enableSessions(UA_SecurityPolicy *policy, const UA_ByteString *localCertificateKey) {
    UA_PqcPolicyContext *ctx = (UA_PqcPolicyContext *)policy->policyContext;
    if(!localCertificateKey || ctx->localSessionKey)
        return UA_STATUSCODE_BADINVALIDARGUMENT;

    EVP_PKEY *key = pqcReadSigner(localCertificateKey);
    EVP_PKEY_CTX *check = key && EVP_PKEY_is_a(key, "EC") ?
        EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL) : NULL;
    int valid = check && EVP_PKEY_private_check(check) == 1 &&
        EVP_PKEY_pairwise_check(check) == 1 &&
        X509_check_private_key(ctx->localLeaf, key) == 1;
    EVP_PKEY_CTX_free(check);
    if(!valid) {
        EVP_PKEY_free(key);
        return UA_STATUSCODE_BADSECURITYCHECKSFAILED;
    }

    ctx->localSessionKey = key;
    policy->certSignatureAlgorithm.uri = UA_STRING(UA_PQC_SESSION_SIGNATURE_URI);
    policy->certSignatureAlgorithm.sign = pqcSignSession;
    policy->certSignatureAlgorithm.verify = pqcVerifySession;
    policy->certSignatureAlgorithm.getLocalSignatureSize = pqcSessionSignatureSize;
    policy->certSignatureAlgorithm.getRemoteSignatureSize = pqcSessionSignatureSize;
    policy->generatePqcSessionNonce = pqcSessionNonce;
    return UA_STATUSCODE_GOOD;
}

void
UA_PqcPolicy_clearIdentities(UA_PqcPolicyContext *ctx) {
    X509_free(ctx->localLeaf);
    X509_free(ctx->peerLeaf);
    EVP_PKEY_free(ctx->localSigner);
    EVP_PKEY_free(ctx->peerVerifier);
    EVP_PKEY_free(ctx->localSessionKey);
    UA_Array_delete(ctx->discoveredEndpoints, ctx->discoveredEndpointsSize,
                    &UA_TYPES[UA_TYPES_ENDPOINTDESCRIPTION]);
    X509_STORE_free(ctx->trust);
    sk_X509_pop_free(ctx->issuers, X509_free);
    UA_ByteString_clear(&ctx->peerDer);
}
