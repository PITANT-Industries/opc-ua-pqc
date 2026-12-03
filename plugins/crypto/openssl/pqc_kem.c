/* SPDX-License-Identifier: MPL-2.0 */

#include "pqc_kem.h"
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <string.h>

#define ML_KEM_768 "ML-KEM-768"

void
UA_PqcKemClient_clear(UA_PqcKemClient *client) {
    if(client) {
        EVP_PKEY_free(client->ephemeralKey);
        client->ephemeralKey = NULL;
    }
}

void
UA_PqcKemSecret_clear(UA_PqcKemSecret *secret) {
    if(secret)
        OPENSSL_cleanse(secret->data, sizeof(secret->data));
}

static UA_Boolean
isFreshOutput(const UA_ByteString *nonce) {
    return nonce && !nonce->data && nonce->length == 0;
}

static UA_Boolean
isWireNonce(const UA_ByteString *nonce) {
    return nonce && nonce->data && nonce->length == UA_PQC_KEM_NONCE_LENGTH;
}

UA_StatusCode
UA_PqcKemClient_begin(UA_PqcKemClient *client, UA_ByteString *clientNonce) {
    if(!client || !isFreshOutput(clientNonce))
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    if(client->ephemeralKey)
        return UA_STATUSCODE_BADINVALIDSTATE;

    EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, ML_KEM_768);
    if(!key)
        return UA_STATUSCODE_BADSECURITYCHECKSFAILED;
    UA_StatusCode res = UA_ByteString_allocBuffer(clientNonce, UA_PQC_KEM_NONCE_LENGTH);
    if(res == UA_STATUSCODE_GOOD) {
        size_t size = clientNonce->length;
        if(EVP_PKEY_get_raw_public_key(key, clientNonce->data, &size) == 1 &&
           size == clientNonce->length) {
            client->ephemeralKey = key;
            return UA_STATUSCODE_GOOD;
        }
        UA_ByteString_clear(clientNonce);
        res = UA_STATUSCODE_BADSECURITYCHECKSFAILED;
    }
    EVP_PKEY_free(key);
    return res;
}

UA_StatusCode
UA_PqcKemServer_respond(const UA_ByteString *clientNonce,
                        UA_ByteString *serverNonce, UA_PqcKemSecret *secret) {
    UA_PqcKemSecret_clear(secret);
    if(!secret || !isFreshOutput(serverNonce) || clientNonce == serverNonce)
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    if(!isWireNonce(clientNonce))
        return UA_STATUSCODE_BADSECURITYCHECKSFAILED;

    EVP_PKEY *peer = EVP_PKEY_new_raw_public_key_ex(NULL, ML_KEM_768, NULL,
                                                    clientNonce->data, clientNonce->length);
    if(!peer)
        return UA_STATUSCODE_BADSECURITYCHECKSFAILED;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, peer, NULL);
    UA_StatusCode res = UA_STATUSCODE_BADSECURITYCHECKSFAILED;
    size_t ctSize = UA_PQC_KEM_CIPHERTEXT_LENGTH;
    size_t secretSize = sizeof(secret->data);
    if(!ctx || EVP_PKEY_encapsulate_init(ctx, NULL) <= 0)
        goto done;
    res = UA_ByteString_allocBuffer(serverNonce, UA_PQC_KEM_NONCE_LENGTH);
    if(res != UA_STATUSCODE_GOOD)
        goto done;

    if(EVP_PKEY_encapsulate(ctx, serverNonce->data, &ctSize, secret->data, &secretSize) <= 0 ||
       ctSize != UA_PQC_KEM_CIPHERTEXT_LENGTH || secretSize != sizeof(secret->data)) {
        UA_ByteString_clear(serverNonce);
        UA_PqcKemSecret_clear(secret);
        res = UA_STATUSCODE_BADSECURITYCHECKSFAILED;
        goto done;
    }
    memset(serverNonce->data + ctSize, 0, serverNonce->length - ctSize);

 done:
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(peer);
    return res;
}

UA_StatusCode
UA_PqcKemClient_finish(UA_PqcKemClient *client, const UA_ByteString *serverNonce,
                       UA_PqcKemSecret *secret) {
    UA_PqcKemSecret_clear(secret);
    if(!client || !secret) {
        UA_PqcKemClient_clear(client);
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    }
    if(!client->ephemeralKey)
        return UA_STATUSCODE_BADINVALIDSTATE;

    UA_StatusCode res = UA_STATUSCODE_BADSECURITYCHECKSFAILED;
    EVP_PKEY_CTX *ctx = NULL;
    size_t size = sizeof(secret->data);
    if(!isWireNonce(serverNonce))
        goto done;
    ctx = EVP_PKEY_CTX_new_from_pkey(NULL, client->ephemeralKey, NULL);
    /* ML-KEM implicit rejection may return a substitute secret on a full-size
     * ciphertext. The authenticated traffic step confirms key possession. */
    if(ctx && EVP_PKEY_decapsulate_init(ctx, NULL) > 0 &&
       EVP_PKEY_decapsulate(ctx, secret->data, &size, serverNonce->data,
                            UA_PQC_KEM_CIPHERTEXT_LENGTH) > 0 &&
       size == sizeof(secret->data))
        res = UA_STATUSCODE_GOOD;
    else
        UA_PqcKemSecret_clear(secret);

 done:
    EVP_PKEY_CTX_free(ctx);
    UA_PqcKemClient_clear(client);
    return res;
}
