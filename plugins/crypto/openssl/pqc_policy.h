/* SPDX-License-Identifier: MPL-2.0 */
#ifndef UA_OPENSSL_PQC_POLICY_H_
#define UA_OPENSSL_PQC_POLICY_H_
#include <open62541/plugin/securitypolicy_pqc.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include "pqc_kem.h"

/* Each direction contains the 32-byte AES key followed by the 12-byte base IV. */
typedef struct {
    UA_Byte clientToServer[44], serverToClient[44];
} UA_PqcTrafficKeys;

typedef struct {
    UA_UInt32 invocations;
    UA_UInt64 blocks;
} PqcTrafficUsage;

typedef struct {
    UA_UInt32 id; /* Zero means that the slot has no installed keys. */
    UA_PqcTrafficKeys keys;
    PqcTrafficUsage send, receive;
} PqcTrafficToken;

typedef enum {
    PQC_OPEN_INITIAL, PQC_OPEN_CLIENT_PENDING, PQC_OPEN_CLIENT_SENT,
    PQC_OPEN_REQUEST_VERIFIED, PQC_OPEN_RESPONSE_VERIFIED, PQC_OPEN_KEYS_READY,
    PQC_OPEN_SERVER_SENT, PQC_OPEN_FAILED
} PqcOpenState;

typedef struct {
    PqcOpenState state;
    UA_PqcKemClient client;
    UA_ByteString clientNonce;
    UA_Boolean keysPending;
    UA_PqcTrafficKeys traffic; /* Staged by the last OpenSecureChannel exchange. */
    PqcTrafficToken current, previous;
} PqcOpenChannel;

UA_StatusCode
UA_PqcPolicy_deriveTrafficKeys(const UA_ByteString *client, const UA_ByteString *server,
                               UA_PqcKemSecret *shared, UA_PqcTrafficKeys *out);

typedef struct {
    UA_ApplicationType localRole;
    UA_DateTime validFrom, validUntil; /* Intersection of the two bindings */
    X509 *localLeaf, *peerLeaf;
    EVP_PKEY *localSigner, *peerVerifier;
    EVP_PKEY *localSessionKey;
    UA_EndpointDescription *discoveredEndpoints;
    size_t discoveredEndpointsSize;
    X509_STORE *trust;
    STACK_OF(X509) *issuers;
    UA_ByteString peerDer;
    UA_Byte localThumb[20];
} UA_PqcPolicyContext;

UA_StatusCode
UA_PqcPolicy_loadIdentities(UA_PqcPolicyContext *ctx, const UA_PqcApplicationBinding *local,
                            const UA_ByteString *key, const UA_PqcApplicationBinding *peer,
                            const UA_TrustListDataType *trust);
UA_StatusCode
UA_PqcPolicy_enableSessions(UA_SecurityPolicy *policy, const UA_ByteString *localCertificateKey);
void UA_PqcPolicy_clearIdentities(UA_PqcPolicyContext *ctx);
UA_Boolean UA_PqcPolicy_validNow(const UA_PqcPolicyContext *ctx);
UA_Boolean UA_PqcPolicy_verifyTrust(const UA_PqcPolicyContext *ctx);
#endif /* UA_OPENSSL_PQC_POLICY_H_ */
