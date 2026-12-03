/* SPDX-License-Identifier: MPL-2.0 */
#ifndef UA_SECURITYPOLICY_PQC_H_
#define UA_SECURITYPOLICY_PQC_H_

#include <open62541/plugin/securitypolicy.h>

#ifdef UA_ENABLE_EXPERIMENTAL_PQC_KEM
_UA_BEGIN_DECLS

#define UA_PQC_ISSUE_POLICY_URI \
    "urn:open62541-pqc:SecurityPolicy#ML-KEM-768-ML-DSA-65-AES-256-GCM-Rollover-v2"

#define UA_PQC_SESSION_SIGNATURE_URI \
    "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"

/* One provisioned relationship. A binding contains a P-256 DER leaf and
 * the separately provisioned, raw ML-DSA-65 public key. hostname is the
 * expected DNS name or IP literal for a SERVER binding. */
typedef struct {
    UA_ApplicationType role;
    UA_String applicationUri;
    UA_ByteString certificate;
    UA_ByteString signingPublicKey;
    UA_DateTime validFrom;
    UA_DateTime validUntil;
    UA_String hostname;
    UA_Boolean revoked;
} UA_PqcApplicationBinding;

/* Initialize an empty policy for a SecureChannel. The local signing key is an
 * unencrypted ML-DSA-65 private key in DER or PEM format. peerTrustList is
 * a complete, explicitly provisioned trust store. CA-issued leaves require
 * current verifiable CRLs; a directly trusted self-signed leaf can be
 * revoked by withdrawing its binding and closing its channels. The policy
 * owns its credential snapshot. Replace it only after closing its channels.
 * The caller owns the logger for the lifetime of the policy. */
UA_EXPORT UA_StatusCode
UA_SecurityPolicy_PqcIssue(UA_SecurityPolicy *policy,
                           const UA_PqcApplicationBinding *local,
                           const UA_ByteString *localSigningPrivateKey,
                           const UA_PqcApplicationBinding *peer,
                           const UA_TrustListDataType *peerTrustList,
                           const UA_Logger *logger);

_UA_END_DECLS
#endif
#endif /* UA_SECURITYPOLICY_PQC_H_ */
