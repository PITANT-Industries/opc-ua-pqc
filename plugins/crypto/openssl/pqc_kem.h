/* SPDX-License-Identifier: MPL-2.0 */

#ifndef UA_OPENSSL_PQC_KEM_H_
#define UA_OPENSSL_PQC_KEM_H_

#include <open62541/types.h>
#include <openssl/types.h>

/* Private ML-KEM-768 adapter for draft-liu-iotops-pqc-uasc-02, section 10. */
#define UA_PQC_KEM_NONCE_LENGTH 1184
#define UA_PQC_KEM_CIPHERTEXT_LENGTH 1088
#define UA_PQC_KEM_SECRET_LENGTH 32

_UA_BEGIN_DECLS

/* Zero-initialize one state per in-flight client Issue or Renew and give it
 * one owner. Do not copy it. Clear an abandoned exchange on channel teardown. */
typedef struct {
    EVP_PKEY *ephemeralKey;
} UA_PqcKemClient;

typedef struct {
    UA_Byte data[UA_PQC_KEM_SECRET_LENGTH];
} UA_PqcKemSecret;

void UA_PqcKemClient_clear(UA_PqcKemClient *client);
void UA_PqcKemSecret_clear(UA_PqcKemSecret *secret);

/* Inputs and outputs must occupy separate storage. Initialize an output nonce
 * to UA_BYTESTRING_NULL. It stays empty on failure. The caller owns a returned
 * nonce and clears it with UA_ByteString_clear. A secret output is overwritten
 * on success and zeroed on failure. Clear it immediately after derivation. */
UA_StatusCode
UA_PqcKemClient_begin(UA_PqcKemClient *client, UA_ByteString *clientNonce);

/* Caller must authenticate the opening before using this client public key. */
UA_StatusCode
UA_PqcKemServer_respond(const UA_ByteString *clientNonce,
                        UA_ByteString *serverNonce, UA_PqcKemSecret *secret);

/* Consumes the pending private key on every attempt. Pass the authenticated
 * server field. The full field remains available to the caller for HKDF.
 * Successful decapsulation alone does not establish peer key possession. */
UA_StatusCode
UA_PqcKemClient_finish(UA_PqcKemClient *client, const UA_ByteString *serverNonce,
                       UA_PqcKemSecret *secret);

_UA_END_DECLS

#endif /* UA_OPENSSL_PQC_KEM_H_ */
