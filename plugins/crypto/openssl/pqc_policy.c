/* SPDX-License-Identifier: MPL-2.0 */
#include "pqc_policy.h"
#include "securitypolicy_common.h"
#include <openssl/core_names.h>
#include <openssl/kdf.h>
#include <string.h>

#define PQC_HEADER_SIZE 16u
#define PQC_SEQUENCE_HEADER_SIZE 8u
#define PQC_TAG_SIZE 16u
#define PQC_KEY_SIZE 32u
#define PQC_IV_SIZE 12u
#define PQC_MAX_CHUNK_SIZE 65536u
#define PQC_LAST_SEQUENCE 4294966271u
#define PQC_INVOCATION_LIMIT (1u << 20)
#define PQC_BLOCK_LIMIT ((UA_UInt64)1 << 32)
#define PQC_MAX_CHUNK_CHARGE ((PQC_MAX_CHUNK_SIZE - PQC_HEADER_SIZE - PQC_TAG_SIZE + 15u) / 16u + 2u)

static UA_StatusCode
pqcCompareLeaf(const UA_SecurityPolicy *policy, const void *channel,
               const UA_ByteString *cert) {
    const UA_PqcPolicyContext *pc = (const UA_PqcPolicyContext *)policy->policyContext;
    if(!cert || !cert->data || cert->length < pc->peerDer.length ||
       memcmp(cert->data, pc->peerDer.data, pc->peerDer.length))
        return UA_STATUSCODE_BADSECURITYCHECKSFAILED;
    /* Accept an appended DER chain. Its certificates never extend the set of
     * locally trusted issuers. The core also runs its configured PKI checks. */
    const unsigned char *pos = cert->data + pc->peerDer.length;
    const unsigned char *end = cert->data + cert->length;
    while(pos < end) {
        if((size_t)(end - pos) > LONG_MAX)
            return UA_STATUSCODE_BADSECURITYCHECKSFAILED;
        X509 *issuer = d2i_X509(NULL, &pos, (long)(end - pos));
        if(!issuer)
            return UA_STATUSCODE_BADSECURITYCHECKSFAILED;
        X509_free(issuer);
    }
    return UA_STATUSCODE_GOOD;
}

static UA_StatusCode
pqcNewChannel(const UA_SecurityPolicy *policy, const UA_ByteString *cert, void **out) {
    const UA_PqcPolicyContext *pc = (const UA_PqcPolicyContext *)policy->policyContext;
    *out = NULL;
    if(pqcCompareLeaf(policy, NULL, cert) != UA_STATUSCODE_GOOD ||
       !UA_PqcPolicy_validNow(pc) || !UA_PqcPolicy_verifyTrust(pc))
        return UA_STATUSCODE_BADSECURITYCHECKSFAILED;
    *out = UA_calloc(1, sizeof(PqcOpenChannel));
    return *out ? UA_STATUSCODE_GOOD : UA_STATUSCODE_BADOUTOFMEMORY;
}

static UA_StatusCode
pqcAbort(PqcOpenChannel *cc, UA_StatusCode reason) {
    if(cc) {
        UA_PqcKemClient_clear(&cc->client);
        UA_ByteString_clear(&cc->clientNonce);
        OPENSSL_cleanse(cc, sizeof(*cc));
        cc->state = PQC_OPEN_FAILED;
    }
    return reason;
}

static void
pqcDeleteChannel(const UA_SecurityPolicy *policy, void *channel) {
    PqcOpenChannel *cc = (PqcOpenChannel *)channel;
    pqcAbort(cc, UA_STATUSCODE_GOOD);
    UA_free(cc);
}

static UA_Boolean
pqcNonceBuffer(const UA_ByteString *bs) {
    return bs && bs->data && bs->length == UA_PQC_KEM_NONCE_LENGTH;
}

static UA_StatusCode
pqcClientNonce(const UA_SecurityPolicy *policy, void *channel, UA_ByteString *out) {
    PqcOpenChannel *cc = (PqcOpenChannel *)channel;
    const UA_PqcPolicyContext *pc = (const UA_PqcPolicyContext *)policy->policyContext;
    if(!cc || pc->localRole != UA_APPLICATIONTYPE_CLIENT || !pqcNonceBuffer(out) ||
       (cc->state != PQC_OPEN_INITIAL &&
        (cc->state != PQC_OPEN_KEYS_READY || !cc->current.id || cc->keysPending)))
        return UA_STATUSCODE_BADINVALIDSTATE;
    UA_StatusCode res = UA_PqcKemClient_begin(&cc->client, &cc->clientNonce);
    if(res == UA_STATUSCODE_GOOD) {
        memcpy(out->data, cc->clientNonce.data, cc->clientNonce.length);
        cc->state = PQC_OPEN_CLIENT_PENDING;
    }
    return res == UA_STATUSCODE_GOOD ? res : pqcAbort(cc, res);
}

static UA_UInt32
pqcReadUInt32(const UA_Byte *p) {
    return (UA_UInt32)p[0] | ((UA_UInt32)p[1] << 8) |
        ((UA_UInt32)p[2] << 16) | ((UA_UInt32)p[3] << 24);
}

/* Only the complete transmitted, legacy OPNF prefix (including final size
 * and zero padding-size byte) can be signed or verified by this backend. */
static UA_Boolean
pqcOpeningPrefix(const UA_ByteString *message) {
    if(!message || !message->data || message->length < 33 ||
       message->length > UA_UINT32_MAX - 3309 ||
       memcmp(message->data, "OPNF", 4) || message->data[message->length - 1])
        return false;
    return pqcReadUInt32(&message->data[4]) == message->length + 3309;
}

static UA_StatusCode
pqcSign(const UA_SecurityPolicy *policy, void *channel, const UA_ByteString *message,
        UA_ByteString *signature) {
    PqcOpenChannel *cc = (PqcOpenChannel *)channel;
    const UA_PqcPolicyContext *pc = (const UA_PqcPolicyContext *)policy->policyContext;
    UA_Boolean client = pc->localRole == UA_APPLICATIONTYPE_CLIENT;
    if(!cc || cc->state != (client ? PQC_OPEN_CLIENT_PENDING : PQC_OPEN_KEYS_READY) ||
       !signature || !signature->data || signature->length != 3309 ||
       !pqcOpeningPrefix(message) || !UA_PqcPolicy_validNow(pc))
        return pqcAbort(cc, UA_STATUSCODE_BADSECURITYCHECKSFAILED);
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    size_t size = signature->length;
    int ok = md &&
        EVP_DigestSignInit_ex(md, NULL, NULL, NULL, NULL, pc->localSigner, NULL) == 1 &&
        EVP_DigestSign(md, signature->data, &size, message->data, message->length) == 1 &&
        size == signature->length;
    EVP_MD_CTX_free(md);
    if(!ok)
        return pqcAbort(cc, UA_STATUSCODE_BADSECURITYCHECKSFAILED);
    cc->state = client ? PQC_OPEN_CLIENT_SENT : PQC_OPEN_SERVER_SENT;
    return UA_STATUSCODE_GOOD;
}

static UA_StatusCode
pqcVerify(const UA_SecurityPolicy *policy, void *channel, const UA_ByteString *message,
          const UA_ByteString *signature) {
    PqcOpenChannel *cc = (PqcOpenChannel *)channel;
    const UA_PqcPolicyContext *pc = (const UA_PqcPolicyContext *)policy->policyContext;
    UA_Boolean client = pc->localRole == UA_APPLICATIONTYPE_CLIENT;
    UA_Boolean serverReady = cc && (cc->state == PQC_OPEN_INITIAL ||
        (cc->state == PQC_OPEN_SERVER_SENT && cc->current.id && !cc->keysPending));
    if(!cc || (client ? cc->state != PQC_OPEN_CLIENT_SENT : !serverReady) ||
       !signature || !signature->data || signature->length != 3309 ||
       !pqcOpeningPrefix(message) || !UA_PqcPolicy_validNow(pc) || !UA_PqcPolicy_verifyTrust(pc))
        return pqcAbort(cc, UA_STATUSCODE_BADSECURITYCHECKSFAILED);
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    int ok = md && EVP_DigestVerifyInit_ex(md, NULL, NULL, NULL, NULL, pc->peerVerifier, NULL) == 1 &&
        EVP_DigestVerify(md, signature->data, signature->length, message->data, message->length) == 1;
    EVP_MD_CTX_free(md);
    if(!ok)
        return pqcAbort(cc, UA_STATUSCODE_BADSECURITYCHECKSFAILED);
    cc->state = client ? PQC_OPEN_RESPONSE_VERIFIED : PQC_OPEN_REQUEST_VERIFIED;
    return UA_STATUSCODE_GOOD;
}

static int
pqcDeriveDirection(EVP_KDF_CTX *kdf, UA_Byte salt[32], UA_PqcKemSecret *secret,
                   char *label, UA_Byte out[44]) {
    char digest[] = "SHA256";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest, 0),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, salt, 32),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, secret->data, sizeof(secret->data)),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, label, strlen(label)),
        OSSL_PARAM_construct_end()
    };
    EVP_KDF_CTX_reset(kdf); /* HKDF info is additive within one context. */
    return EVP_KDF_derive(kdf, out, 44, params);
}

UA_StatusCode
UA_PqcPolicy_deriveTrafficKeys(const UA_ByteString *client, const UA_ByteString *server,
                               UA_PqcKemSecret *secret, UA_PqcTrafficKeys *out) {
    if(!out)
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    if(!pqcNonceBuffer(client) || !pqcNonceBuffer(server) || !secret) {
        OPENSSL_cleanse(out, sizeof(*out));
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    }
    UA_Byte salt[32];
    char c2s[] = "open62541-private-PQC-UASC-v2/c2s";
    char s2c[] = "open62541-private-PQC-UASC-v2/s2c";
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    EVP_KDF *algo = EVP_KDF_fetch(NULL, "HKDF", NULL);
    EVP_KDF_CTX *kdf = algo ? EVP_KDF_CTX_new(algo) : NULL;
    int ok = md && kdf && EVP_DigestInit_ex(md, EVP_sha256(), NULL) == 1 &&
        EVP_DigestUpdate(md, client->data, client->length) == 1 &&
        EVP_DigestUpdate(md, server->data, server->length) == 1 &&
        EVP_DigestFinal_ex(md, salt, NULL) == 1 &&
        pqcDeriveDirection(kdf, salt, secret, c2s, out->clientToServer) == 1 &&
        pqcDeriveDirection(kdf, salt, secret, s2c, out->serverToClient) == 1;
    EVP_KDF_CTX_free(kdf);
    EVP_KDF_free(algo);
    EVP_MD_CTX_free(md);
    if(!ok) {
        OPENSSL_cleanse(out, sizeof(*out));
        return UA_STATUSCODE_BADSECURITYCHECKSFAILED;
    }
    return UA_STATUSCODE_GOOD;
}

static UA_StatusCode
pqcEncapsulate(const UA_SecurityPolicy *policy, void *channel,
               const UA_ByteString *clientNonce, UA_ByteString *out) {
    PqcOpenChannel *cc = (PqcOpenChannel *)channel;
    if(!cc || cc->state != PQC_OPEN_REQUEST_VERIFIED || !pqcNonceBuffer(out))
        return UA_STATUSCODE_BADINVALIDSTATE;
    UA_PqcKemSecret secret;
    UA_ByteString response = UA_BYTESTRING_NULL;
    UA_StatusCode res = UA_PqcKemServer_respond(clientNonce, &response, &secret);
    if(res == UA_STATUSCODE_GOOD)
        res = UA_PqcPolicy_deriveTrafficKeys(clientNonce, &response, &secret, &cc->traffic);
    if(res == UA_STATUSCODE_GOOD) {
        memcpy(out->data, response.data, response.length);
        cc->keysPending = true;
        cc->state = PQC_OPEN_KEYS_READY;
    }
    UA_PqcKemSecret_clear(&secret);
    UA_ByteString_clear(&response);
    return res == UA_STATUSCODE_GOOD ? res : pqcAbort(cc, res);
}

static UA_StatusCode
pqcDecapsulate(const UA_SecurityPolicy *policy, void *channel, const UA_ByteString *serverNonce) {
    PqcOpenChannel *cc = (PqcOpenChannel *)channel;
    if(!cc || cc->state != PQC_OPEN_RESPONSE_VERIFIED)
        return UA_STATUSCODE_BADINVALIDSTATE;
    UA_PqcKemSecret secret;
    UA_StatusCode res = UA_PqcKemClient_finish(&cc->client, serverNonce, &secret);
    if(res == UA_STATUSCODE_GOOD)
        res = UA_PqcPolicy_deriveTrafficKeys(&cc->clientNonce, serverNonce, &secret, &cc->traffic);
    if(res == UA_STATUSCODE_GOOD) {
        cc->keysPending = true;
        cc->state = PQC_OPEN_KEYS_READY;
    }
    UA_ByteString_clear(&cc->clientNonce);
    UA_PqcKemSecret_clear(&secret);
    return res == UA_STATUSCODE_GOOD ? res : pqcAbort(cc, res);
}

static PqcTrafficToken *
pqcFindToken(PqcOpenChannel *cc, UA_UInt32 tokenId) {
    if(!cc || !tokenId)
        return NULL;
    if(cc->current.id == tokenId)
        return &cc->current;
    if(cc->previous.id == tokenId)
        return &cc->previous;
    return NULL;
}

static UA_Boolean
pqcContainsKey(const UA_PqcTrafficKeys *keys, const UA_Byte *candidate) {
    return CRYPTO_memcmp(keys->clientToServer, candidate, PQC_KEY_SIZE) == 0 ||
        CRYPTO_memcmp(keys->serverToClient, candidate, PQC_KEY_SIZE) == 0;
}

static UA_StatusCode
pqcInstallToken(const UA_SecurityPolicy *policy, void *channel, UA_UInt32 tokenId) {
    PqcOpenChannel *cc = (PqcOpenChannel *)channel;
    const UA_PqcPolicyContext *pc = (const UA_PqcPolicyContext *)policy->policyContext;
    PqcOpenState ready = pc->localRole == UA_APPLICATIONTYPE_CLIENT ?
        PQC_OPEN_KEYS_READY : PQC_OPEN_SERVER_SENT;
    if(!cc || cc->state != ready || !cc->keysPending || !tokenId ||
       cc->current.id == tokenId || cc->previous.id)
        return UA_STATUSCODE_BADINVALIDSTATE;
    /* A new TokenId must not reset the budget for an existing AES key, even
     * if its base IV changed. The same key must not serve both directions. */
    if(CRYPTO_memcmp(cc->traffic.clientToServer, cc->traffic.serverToClient, PQC_KEY_SIZE) == 0 ||
       (cc->current.id && (pqcContainsKey(&cc->current.keys, cc->traffic.clientToServer) ||
                           pqcContainsKey(&cc->current.keys, cc->traffic.serverToClient))))
        return UA_STATUSCODE_BADSECURITYCHECKSFAILED;

    cc->previous = cc->current;
    OPENSSL_cleanse(&cc->current, sizeof(cc->current));
    cc->current.id = tokenId;
    cc->current.keys = cc->traffic;
    OPENSSL_cleanse(&cc->traffic, sizeof(cc->traffic));
    cc->keysPending = false;
    return UA_STATUSCODE_GOOD;
}

static void
pqcForgetToken(const UA_SecurityPolicy *policy, void *channel, UA_UInt32 tokenId) {
    PqcTrafficToken *token = pqcFindToken((PqcOpenChannel *)channel, tokenId);
    if(token)
        OPENSSL_cleanse(token, sizeof(*token));
}

static UA_Boolean
pqcUsageNeedsRenewal(const PqcTrafficUsage *usage) {
    /* Before encoding, allow for the next chunk at the maximum profile size. */
    return usage->invocations >= (PQC_INVOCATION_LIMIT / 4) * 3 - 1 ||
        usage->blocks >= (PQC_BLOCK_LIMIT / 4) * 3 - PQC_MAX_CHUNK_CHARGE;
}

static UA_Boolean
pqcTokenNeedsRenewal(const UA_SecurityPolicy *policy, void *channel, UA_UInt32 tokenId) {
    const PqcTrafficToken *token = pqcFindToken((PqcOpenChannel *)channel, tokenId);
    return token && (pqcUsageNeedsRenewal(&token->send) || pqcUsageNeedsRenewal(&token->receive));
}

static UA_Boolean
pqcValidChunk(const UA_ByteString *chunk, UA_UInt32 tokenId, UA_UInt32 sequence) {
    if(!chunk || !chunk->data || !sequence || sequence > PQC_LAST_SEQUENCE ||
       chunk->length < PQC_HEADER_SIZE + PQC_SEQUENCE_HEADER_SIZE + PQC_TAG_SIZE ||
       chunk->length > PQC_MAX_CHUNK_SIZE)
        return false;
    const UA_Byte *p = chunk->data;
    UA_Boolean validType = !memcmp(p, "CLOF", 4) ||
        (!memcmp(p, "MSG", 3) && (p[3] == 'F' || p[3] == 'C' || p[3] == 'A'));
    return validType && pqcReadUInt32(&p[4]) == chunk->length && pqcReadUInt32(&p[12]) == tokenId;
}

static void
pqcTrafficIv(const UA_Byte *base, UA_UInt32 tokenId, UA_UInt32 sequence,
             UA_UInt32 epoch, UA_Byte iv[PQC_IV_SIZE]) {
    const UA_UInt32 mask[] = {tokenId, sequence - 2u, epoch};
    for(size_t w = 0; w < 3; ++w) {
        for(size_t b = 0; b < 4; ++b)
            iv[4 * w + b] = base[4 * w + b] ^ (UA_Byte)(mask[w] >> (8 * b));
    }
}

static UA_Boolean
pqcCheckBudget(const PqcTrafficUsage *usage, UA_UInt64 charge) {
    return usage->invocations < PQC_INVOCATION_LIMIT &&
        usage->blocks <= PQC_BLOCK_LIMIT - charge;
}

static UA_StatusCode
pqcProtectChunk(const UA_SecurityPolicy *policy, void *channel, UA_UInt32 tokenId,
                UA_UInt32 sequence, UA_UInt32 epoch, UA_ByteString *chunk) {
    PqcTrafficToken *token = pqcFindToken((PqcOpenChannel *)channel, tokenId);
    if(!token)
        return UA_STATUSCODE_BADSECURECHANNELTOKENUNKNOWN;
    if(!pqcValidChunk(chunk, tokenId, sequence) ||
       pqcReadUInt32(&chunk->data[PQC_HEADER_SIZE]) != sequence)
        return UA_STATUSCODE_BADSECURITYCHECKSFAILED;
    int length = (int)(chunk->length - PQC_HEADER_SIZE - PQC_TAG_SIZE);
    UA_UInt64 charge = (UA_UInt64)((length + 15) / 16) + 2;
    if(!pqcCheckBudget(&token->send, charge))
        return UA_STATUSCODE_BADSECURITYCHECKSFAILED;

    /* Core serializes senders. Charge before invoking the cipher and keep the
     * charge on any failure, including failure to hand off the chunk. */
    token->send.invocations++;
    token->send.blocks += charge;

    const UA_PqcPolicyContext *pc = (const UA_PqcPolicyContext *)policy->policyContext;
    const UA_Byte *key = pc->localRole == UA_APPLICATIONTYPE_CLIENT ?
        token->keys.clientToServer : token->keys.serverToClient;
    UA_Byte iv[PQC_IV_SIZE], final[PQC_TAG_SIZE];
    pqcTrafficIv(&key[PQC_KEY_SIZE], tokenId, sequence, epoch, iv);
    UA_Byte *data = &chunk->data[PQC_HEADER_SIZE];
    int written = 0, tail = 0;
    EVP_CIPHER_CTX *cipher = EVP_CIPHER_CTX_new();
    int ok = cipher &&
        EVP_EncryptInit_ex2(cipher, EVP_aes_256_gcm(), key, iv, NULL) == 1 &&
        EVP_EncryptUpdate(cipher, NULL, &written, chunk->data, PQC_HEADER_SIZE) == 1 &&
        EVP_EncryptUpdate(cipher, data, &written, data, length) == 1 && written == length &&
        EVP_EncryptFinal_ex(cipher, final, &tail) == 1 && tail == 0 &&
        EVP_CIPHER_CTX_ctrl(cipher, EVP_CTRL_AEAD_GET_TAG, PQC_TAG_SIZE, &data[length]) == 1;
    EVP_CIPHER_CTX_free(cipher);
    OPENSSL_cleanse(iv, sizeof(iv));
    OPENSSL_cleanse(final, sizeof(final));
    return ok ? UA_STATUSCODE_GOOD : UA_STATUSCODE_BADSECURITYCHECKSFAILED;
}

static UA_StatusCode
pqcUnprotectChunk(const UA_SecurityPolicy *policy, void *channel, UA_UInt32 tokenId,
                  UA_UInt32 sequence, UA_UInt32 epoch, UA_ByteString *chunk) {
    PqcTrafficToken *token = pqcFindToken((PqcOpenChannel *)channel, tokenId);
    if(!token)
        return UA_STATUSCODE_BADSECURECHANNELTOKENUNKNOWN;
    if(!pqcValidChunk(chunk, tokenId, sequence))
        return UA_STATUSCODE_BADSECURITYCHECKSFAILED;
    int length = (int)(chunk->length - PQC_HEADER_SIZE - PQC_TAG_SIZE);
    UA_UInt64 charge = (UA_UInt64)((length + 15) / 16) + 2;
    if(!pqcCheckBudget(&token->receive, charge))
        return UA_STATUSCODE_BADSECURITYCHECKSFAILED;

    /* EVP can produce untrusted plaintext before final tag verification. Keep
     * it isolated until both the tag and the predicted sequence match. */
    UA_Byte *plain = (UA_Byte *)UA_malloc((size_t)length);
    if(!plain)
        return UA_STATUSCODE_BADOUTOFMEMORY;
    const UA_PqcPolicyContext *pc = (const UA_PqcPolicyContext *)policy->policyContext;
    const UA_Byte *key = pc->localRole == UA_APPLICATIONTYPE_SERVER ?
        token->keys.clientToServer : token->keys.serverToClient;
    UA_Byte iv[PQC_IV_SIZE], final[PQC_TAG_SIZE];
    pqcTrafficIv(&key[PQC_KEY_SIZE], tokenId, sequence, epoch, iv);
    UA_Byte *data = &chunk->data[PQC_HEADER_SIZE];
    int written = 0, tail = 0;
    EVP_CIPHER_CTX *cipher = EVP_CIPHER_CTX_new();
    int ok = cipher &&
        EVP_DecryptInit_ex2(cipher, EVP_aes_256_gcm(), key, iv, NULL) == 1 &&
        EVP_CIPHER_CTX_ctrl(cipher, EVP_CTRL_AEAD_SET_TAG, PQC_TAG_SIZE, &data[length]) == 1 &&
        EVP_DecryptUpdate(cipher, NULL, &written, chunk->data, PQC_HEADER_SIZE) == 1 &&
        EVP_DecryptUpdate(cipher, plain, &written, data, length) == 1 && written == length &&
        EVP_DecryptFinal_ex(cipher, final, &tail) == 1 && tail == 0 &&
        pqcReadUInt32(plain) == sequence;
    if(ok) {
        token->receive.invocations++;
        token->receive.blocks += charge;
        memcpy(data, plain, (size_t)length);
        chunk->length -= PQC_TAG_SIZE;
    }
    EVP_CIPHER_CTX_free(cipher);
    OPENSSL_cleanse(iv, sizeof(iv));
    OPENSSL_cleanse(final, sizeof(final));
    OPENSSL_cleanse(plain, (size_t)length);
    UA_free(plain);
    return ok ? UA_STATUSCODE_GOOD : UA_STATUSCODE_BADSECURITYCHECKSFAILED;
}

static size_t
pqcSignatureSize(const UA_SecurityPolicy *policy, const void *channel) { return 3309; }

static size_t
pqcTagSize(const UA_SecurityPolicy *policy, const void *channel) { return PQC_TAG_SIZE; }

static size_t
pqcBlockSize(const UA_SecurityPolicy *policy, const void *channel) { return 1; }

static size_t
pqcUnsupportedSize(const UA_SecurityPolicy *policy, const void *channel) { return 0; }

/* Generic users of the plugin API must also fail closed if they reach
 * an unsupported operation without going through the Issue-only core. */
static UA_StatusCode
pqcRejectSign(const UA_SecurityPolicy *policy, void *channel, const UA_ByteString *message,
              UA_ByteString *signature) { return UA_STATUSCODE_BADNOTSUPPORTED; }

static UA_StatusCode
pqcRejectVerify(const UA_SecurityPolicy *policy, void *channel, const UA_ByteString *message,
                const UA_ByteString *signature) { return UA_STATUSCODE_BADNOTSUPPORTED; }

static UA_StatusCode
pqcRejectKey(const UA_SecurityPolicy *policy, void *channel, const UA_ByteString *secret,
             const UA_ByteString *seed, UA_ByteString *out) { return UA_STATUSCODE_BADNOTSUPPORTED; }

static UA_StatusCode
pqcRejectSetKey(const UA_SecurityPolicy *policy, void *channel, const UA_ByteString *key) {
    return UA_STATUSCODE_BADNOTSUPPORTED;
}

static UA_StatusCode
pqcRejectCipher(const UA_SecurityPolicy *policy, void *channel, UA_ByteString *data) {
    return UA_STATUSCODE_BADNOTSUPPORTED;
}

static UA_StatusCode
pqcThumb(const UA_SecurityPolicy *policy, const UA_ByteString *cert, UA_ByteString *out) {
    if(!cert || !cert->data || !out || !out->data || out->length != 20)
        return UA_STATUSCODE_BADSECURITYCHECKSFAILED;
    return UA_Openssl_X509_GetCertificateThumbprint(cert, out, false);
}

static UA_StatusCode
pqcCompareThumb(const UA_SecurityPolicy *policy, const UA_ByteString *thumb) {
    const UA_PqcPolicyContext *pc = (const UA_PqcPolicyContext *)policy->policyContext;
    return thumb && thumb->data && thumb->length == sizeof(pc->localThumb) &&
        !memcmp(thumb->data, pc->localThumb, thumb->length) ?
        UA_STATUSCODE_GOOD : UA_STATUSCODE_BADSECURITYCHECKSFAILED;
}

static UA_StatusCode
pqcRejectUpdate(UA_SecurityPolicy *policy, const UA_ByteString certificate,
                const UA_ByteString privateKey) { return UA_STATUSCODE_BADNOTSUPPORTED; }

static UA_StatusCode
pqcRejectCsr(UA_SecurityPolicy *policy, const UA_String *subject, const UA_ByteString *nonce,
             const UA_KeyValueMap *params, UA_ByteString *csr, UA_ByteString *key) {
    return UA_STATUSCODE_BADNOTSUPPORTED;
}

static void
pqcClearPolicy(UA_SecurityPolicy *policy) {
    UA_PqcPolicyContext *pc = (UA_PqcPolicyContext *)policy->policyContext;
    if(pc) {
        UA_PqcPolicy_clearIdentities(pc);
        UA_free(pc);
    }
    UA_ByteString_clear(&policy->localCertificate);
    memset(policy, 0, sizeof(*policy));
}

UA_StatusCode
UA_SecurityPolicy_PqcIssue(UA_SecurityPolicy *policy, const UA_PqcApplicationBinding *local,
                           const UA_ByteString *key, const UA_PqcApplicationBinding *peer,
                           const UA_TrustListDataType *trust, const UA_Logger *logger) {
    if(!policy || !local || !peer || !key || !trust || !logger)
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    memset(policy, 0, sizeof(*policy));
    UA_PqcPolicyContext *pc = (UA_PqcPolicyContext *)UA_calloc(1, sizeof(*pc));
    if(!pc)
        return UA_STATUSCODE_BADOUTOFMEMORY;
    policy->policyContext = pc;
    UA_StatusCode res = UA_PqcPolicy_loadIdentities(pc, local, key, peer, trust);
    if(res == UA_STATUSCODE_GOOD)
        res = UA_ByteString_copy(&local->certificate, &policy->localCertificate);
    if(res != UA_STATUSCODE_GOOD) {
        pqcClearPolicy(policy);
        return res;
    }
    policy->logger = logger;
    policy->policyUri = UA_STRING(UA_PQC_ISSUE_POLICY_URI);
    policy->policyType = UA_SECURITYPOLICYTYPE_PQC_ISSUE;
    policy->certificateGroupId = UA_NS0ID(SERVERCONFIGURATION_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP);
    policy->certificateTypeId = UA_NS0ID(ECCNISTP256APPLICATIONCERTIFICATETYPE);
    policy->asymSignatureAlgorithm.uri = UA_STRING("urn:open62541-pqc:ML-DSA-65");
    policy->asymSignatureAlgorithm.sign = pqcSign;
    policy->asymSignatureAlgorithm.verify = pqcVerify;
    policy->asymSignatureAlgorithm.getLocalSignatureSize = pqcSignatureSize;
    policy->asymSignatureAlgorithm.getRemoteSignatureSize = pqcSignatureSize;
    policy->asymEncryptionAlgorithm.uri = UA_STRING("urn:open62541-pqc:OPN-SignedOnly");
    policy->asymEncryptionAlgorithm.getLocalKeyLength = pqcBlockSize;
    policy->asymEncryptionAlgorithm.getRemoteKeyLength = pqcBlockSize;
    policy->asymEncryptionAlgorithm.getRemoteBlockSize = pqcBlockSize;
    policy->asymEncryptionAlgorithm.getRemotePlainTextBlockSize = pqcBlockSize;
    policy->asymEncryptionAlgorithm.encrypt = pqcRejectCipher;
    policy->asymEncryptionAlgorithm.decrypt = pqcRejectCipher;
    policy->symEncryptionAlgorithm.encrypt = pqcRejectCipher;
    policy->symEncryptionAlgorithm.decrypt = pqcRejectCipher;
    policy->symEncryptionAlgorithm.getLocalKeyLength = pqcUnsupportedSize;
    policy->symEncryptionAlgorithm.getRemoteKeyLength = pqcUnsupportedSize;
    policy->symEncryptionAlgorithm.getRemoteBlockSize = pqcBlockSize;
    policy->symEncryptionAlgorithm.getRemotePlainTextBlockSize = pqcBlockSize;
    policy->symSignatureAlgorithm.sign = pqcRejectSign;
    policy->symSignatureAlgorithm.verify = pqcRejectVerify;
    policy->symSignatureAlgorithm.getLocalSignatureSize = pqcTagSize;
    policy->symSignatureAlgorithm.getRemoteSignatureSize = pqcTagSize;
    policy->symSignatureAlgorithm.getLocalKeyLength = pqcUnsupportedSize;
    policy->symSignatureAlgorithm.getRemoteKeyLength = pqcUnsupportedSize;
    policy->certSignatureAlgorithm = policy->symSignatureAlgorithm;
    policy->generateKey = pqcRejectKey;
    policy->setLocalSymEncryptingKey = pqcRejectSetKey;
    policy->setRemoteSymEncryptingKey = pqcRejectSetKey;
    policy->setLocalSymSigningKey = pqcRejectSetKey;
    policy->setRemoteSymSigningKey = pqcRejectSetKey;
    policy->setLocalSymIv = pqcRejectSetKey;
    policy->setRemoteSymIv = pqcRejectSetKey;
    policy->newChannelContext = pqcNewChannel;
    policy->deleteChannelContext = pqcDeleteChannel;
    policy->compareCertificate = pqcCompareLeaf;
    policy->nonceLength = UA_PQC_KEM_NONCE_LENGTH;
    policy->generateNonce = pqcClientNonce;
    policy->encapsulateNonce = pqcEncapsulate;
    policy->decapsulateNonce = pqcDecapsulate;
    policy->pqcInstallToken = pqcInstallToken;
    policy->pqcForgetToken = pqcForgetToken;
    policy->pqcTokenNeedsRenewal = pqcTokenNeedsRenewal;
    policy->pqcProtectChunk = pqcProtectChunk;
    policy->pqcUnprotectChunk = pqcUnprotectChunk;
    policy->makeCertThumbprint = pqcThumb;
    policy->compareCertThumbprint = pqcCompareThumb;
    policy->updateCertificate = pqcRejectUpdate;
    policy->createSigningRequest = pqcRejectCsr;
    policy->clear = pqcClearPolicy;
    return UA_STATUSCODE_GOOD;
}
