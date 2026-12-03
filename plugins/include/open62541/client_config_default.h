/* This work is licensed under a Creative Commons CCZero 1.0 Universal License.
 * See http://creativecommons.org/publicdomain/zero/1.0/ for more information.
 *
 *    Copyright 2017 (c) Fraunhofer IOSB (Author: Julius Pfrommer)
 *    Copyright 2017 (c) Stefan Profanter, fortiss GmbH
 *    Copyright 2018 (c) Mark Giraud, Fraunhofer IOSB
 */

#ifndef UA_CLIENT_CONFIG_DEFAULT_H_
#define UA_CLIENT_CONFIG_DEFAULT_H_

#include <open62541/client.h>
#ifdef UA_ENABLE_EXPERIMENTAL_PQC_KEM
#include <open62541/plugin/securitypolicy_pqc.h>
#endif

_UA_BEGIN_DECLS

UA_StatusCode UA_EXPORT
UA_ClientConfig_setDefault(UA_ClientConfig *config);

#ifdef UA_ENABLE_EXPERIMENTAL_PQC_KEM
/* Configure a disconnected client for a SecureChannel without a Session at
 * exactly this provisioned endpoint. Use a separate discovery-only client to
 * obtain GetEndpoints for the approved URL and pass the returned list. The
 * matching advertisement and credential inputs are copied. Set the client's
 * application URI first and use UA_Client_connectSecureChannel. */
UA_StatusCode UA_EXPORT
UA_ClientConfig_setPqcIssueEndpoint(UA_ClientConfig *config, const UA_String *endpointUrl,
                                    size_t advertisedEndpointsSize,
                                    const UA_EndpointDescription *advertisedEndpoints,
                                    const UA_PqcApplicationBinding *local,
                                    const UA_ByteString *localSigningPrivateKey,
                                    const UA_PqcApplicationBinding *peer,
                                    const UA_TrustListDataType *peerTrustList);

/* Opt in to Sessions on a disconnected client. Use a separate discovery-only
 * client to obtain GetEndpoints for the approved URL. Pass the complete
 * returned list, which is copied for the CreateSession comparison. Discovery
 * cannot replace a pin. Supply the unencrypted DER or PEM private key
 * matching local->certificate. Use an anonymous user and UA_Client_connect. */
UA_StatusCode UA_EXPORT
UA_ClientConfig_setPqcSessionEndpoint(UA_ClientConfig *config,
                                      const UA_String *endpointUrl,
                                      size_t advertisedEndpointsSize,
                                      const UA_EndpointDescription *advertisedEndpoints,
                                      const UA_PqcApplicationBinding *local,
                                      const UA_ByteString *localSigningPrivateKey,
                                      const UA_ByteString *localCertificatePrivateKey,
                                      const UA_PqcApplicationBinding *peer,
                                      const UA_TrustListDataType *peerTrustList);
#endif

#ifdef UA_ENABLE_ENCRYPTION
/* Replaces the configured encryption policies. Previous policy arrays are
 * retained until the configuration is cleared, preserving references held by
 * open SecureChannels and Sessions, including across repeated calls. */
UA_StatusCode UA_EXPORT
UA_ClientConfig_setDefaultEncryption(UA_ClientConfig *config,
                                     UA_ByteString localCertificate,
                                     UA_ByteString privateKey,
                                     const UA_ByteString *trustList,
                                     size_t trustListSize,
                                     const UA_ByteString *revocationList,
                                     size_t revocationListSize);
#endif

_UA_END_DECLS

#endif /* UA_CLIENT_CONFIG_DEFAULT_H_ */
