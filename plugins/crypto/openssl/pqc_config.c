/* SPDX-License-Identifier: MPL-2.0 */

#include <open62541/client_config_default.h>
#include <open62541/server_config_default.h>
#include <open62541/util.h>
#include "pqc_policy.h"
#include <string.h>

static const UA_String pqcPolicyUri = UA_STRING_STATIC(UA_PQC_ISSUE_POLICY_URI);
static const UA_String binaryTransport =
    UA_STRING_STATIC("http://opcfoundation.org/UA-Profile/Transport/uatcp-uasc-uabinary");

/* Call before the client or server owns an active channel. Only a fully
 * constructed policy is included in the policy count. */
static UA_StatusCode
appendPqcPolicy(UA_SecurityPolicy **policies, size_t *count,
                const UA_PqcApplicationBinding *local,
                const UA_ByteString *signingKey, const UA_ByteString *certificateKey,
                const UA_PqcApplicationBinding *peer,
                const UA_TrustListDataType *trust, const UA_Logger *logger) {
    for(size_t i = 0; i < *count; i++) {
        if(UA_String_equal(&(*policies)[i].policyUri, &pqcPolicyUri))
            return UA_STATUSCODE_BADALREADYEXISTS;
    }
    if(*count >= SIZE_MAX / sizeof(UA_SecurityPolicy))
        return UA_STATUSCODE_BADOUTOFMEMORY;
    UA_SecurityPolicy *array = (UA_SecurityPolicy *)
        UA_realloc(*policies, (*count + 1) * sizeof(UA_SecurityPolicy));
    if(!array)
        return UA_STATUSCODE_BADOUTOFMEMORY;
    *policies = array;
    UA_SecurityPolicy *policy = &array[*count];
    memset(policy, 0, sizeof(*policy));
    UA_StatusCode res = UA_SecurityPolicy_PqcIssue(policy, local, signingKey, peer, trust, logger);
    if(res != UA_STATUSCODE_GOOD)
        return res;
    if(certificateKey) {
        res = UA_PqcPolicy_enableSessions(policy, certificateKey);
        if(res != UA_STATUSCODE_GOOD) {
            policy->clear(policy);
            return res;
        }
    }
    (*count)++;
    return UA_STATUSCODE_GOOD;
}

static UA_Boolean
matchesPqcApplication(const UA_ApplicationDescription *description,
                      const UA_PqcApplicationBinding *local, UA_ApplicationType role) {
    return local && local->role == role &&
        (description->applicationType == role ||
         description->applicationType == UA_APPLICATIONTYPE_CLIENTANDSERVER) &&
        description->applicationUri.data && local->applicationUri.data &&
        local->applicationUri.length > 0 &&
        UA_String_equal(&description->applicationUri, &local->applicationUri);
}

static UA_StatusCode
addServerEndpoint(UA_ServerConfig *config, const UA_PqcApplicationBinding *local,
                  const UA_ByteString *signingKey, const UA_ByteString *certificateKey,
                  const UA_PqcApplicationBinding *peer, const UA_TrustListDataType *trust) {
    if(!config || !peer || peer->role != UA_APPLICATIONTYPE_CLIENT ||
       !matchesPqcApplication(&config->applicationDescription, local, UA_APPLICATIONTYPE_SERVER))
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    UA_StatusCode res = appendPqcPolicy(&config->securityPolicies,
        &config->securityPoliciesSize, local, signingKey, certificateKey,
        peer, trust, config->logging);
    if(res != UA_STATUSCODE_GOOD)
        return res;
    UA_SecurityPolicy *policy = &config->securityPolicies[config->securityPoliciesSize - 1];
    res = UA_ServerConfig_addEndpoint(config, policy->policyUri,
                                     UA_MESSAGESECURITYMODE_SIGNANDENCRYPT);
    if(res != UA_STATUSCODE_GOOD) {
        policy->clear(policy);
        config->securityPoliciesSize--;
    }
    return res;
}

UA_StatusCode
UA_ServerConfig_addPqcIssueEndpoint(UA_ServerConfig *config,
                                    const UA_PqcApplicationBinding *local,
                                    const UA_ByteString *localSigningPrivateKey,
                                    const UA_PqcApplicationBinding *peer,
                                    const UA_TrustListDataType *peerTrustList) {
    return addServerEndpoint(config, local, localSigningPrivateKey, NULL, peer, peerTrustList);
}

UA_StatusCode
UA_ServerConfig_addPqcSessionEndpoint(UA_ServerConfig *config,
                                      const UA_PqcApplicationBinding *local,
                                      const UA_ByteString *localSigningPrivateKey,
                                      const UA_ByteString *localCertificatePrivateKey,
                                      const UA_PqcApplicationBinding *peer,
                                      const UA_TrustListDataType *peerTrustList) {
    if(!config || !localCertificatePrivateKey)
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    const UA_AccessControl *ac = &config->accessControl;
    if(!ac->activateSession || !ac->userTokenPolicies)
        return UA_STATUSCODE_BADIDENTITYTOKENREJECTED;
    for(size_t i = 0; i < ac->userTokenPoliciesSize; i++) {
        if(ac->userTokenPolicies[i].tokenType == UA_USERTOKENTYPE_ANONYMOUS)
            return addServerEndpoint(config, local, localSigningPrivateKey,
                                     localCertificatePrivateKey, peer, peerTrustList);
    }
    return UA_STATUSCODE_BADIDENTITYTOKENREJECTED;
}

static UA_Boolean
matchesAdvertisement(const UA_EndpointDescription *endpoint, const UA_String *url,
                     const UA_PqcApplicationBinding *peer) {
    if(!matchesPqcApplication(&endpoint->server, peer, UA_APPLICATIONTYPE_SERVER) ||
       !UA_String_equal(&endpoint->endpointUrl, url) ||
       !UA_String_equal(&endpoint->transportProfileUri, &binaryTransport) ||
       !UA_String_equal(&endpoint->securityPolicyUri, &pqcPolicyUri) ||
       endpoint->securityMode != UA_MESSAGESECURITYMODE_SIGNANDENCRYPT ||
       !UA_ByteString_equal(&endpoint->serverCertificate, &peer->certificate) ||
       endpoint->userIdentityTokensSize != 1 || !endpoint->userIdentityTokens)
        return false;
    const UA_UserTokenPolicy *anon = &endpoint->userIdentityTokens[0];
    return anon->tokenType == UA_USERTOKENTYPE_ANONYMOUS &&
        anon->policyId.data && anon->policyId.length &&
        (anon->securityPolicyUri.length == 0 ||
         UA_String_equal(&anon->securityPolicyUri, &pqcPolicyUri));
}

/* Compare only the fields designated in Part 4, CreateSession Table 15.
 * Endpoints can be returned in a different order. */
static UA_Boolean
sameEndpoint(const UA_EndpointDescription *left, const UA_EndpointDescription *right) {
    if(!UA_String_equal(&left->server.applicationUri, &right->server.applicationUri) ||
       !UA_String_equal(&left->endpointUrl, &right->endpointUrl) ||
       !UA_String_equal(&left->transportProfileUri, &right->transportProfileUri) ||
       !UA_String_equal(&left->securityPolicyUri, &right->securityPolicyUri) ||
       left->securityMode != right->securityMode ||
       left->securityLevel != right->securityLevel ||
       left->userIdentityTokensSize != right->userIdentityTokensSize)
        return false;
    for(size_t i = 0; i < left->userIdentityTokensSize; i++) {
        if(!UA_equal(&left->userIdentityTokens[i], &right->userIdentityTokens[i],
                     &UA_TYPES[UA_TYPES_USERTOKENPOLICY]))
            return false;
    }
    return true;
}

static UA_StatusCode
verifyDiscoveredEndpoints(const UA_SecurityPolicy *policy, size_t endpointsSize,
                          const UA_EndpointDescription *endpoints) {
    const UA_PqcPolicyContext *ctx = (const UA_PqcPolicyContext *)policy->policyContext;
    size_t count = ctx->discoveredEndpointsSize;
    if(count == 0 || count > endpointsSize || !endpoints)
        return UA_STATUSCODE_BADSECURITYCHECKSFAILED;
    UA_Boolean *matched = (UA_Boolean *)UA_calloc(count, sizeof(UA_Boolean));
    if(!matched)
        return UA_STATUSCODE_BADOUTOFMEMORY;

    size_t matches = 0;
    for(size_t i = 0; i < endpointsSize; i++) {
        if(!UA_String_equal(&endpoints[i].transportProfileUri, &binaryTransport))
            continue;
        size_t found = 0;
        while(found < count &&
              (matched[found] || !sameEndpoint(&endpoints[i], &ctx->discoveredEndpoints[found])))
            found++;
        if(found == count) {
            UA_free(matched);
            return UA_STATUSCODE_BADSECURITYCHECKSFAILED;
        }
        matched[found] = true;
        matches++;
    }
    UA_free(matched);
    return matches == count ? UA_STATUSCODE_GOOD : UA_STATUSCODE_BADSECURITYCHECKSFAILED;
}

static UA_StatusCode
setClientEndpoint(UA_ClientConfig *config, const UA_String *endpointUrl,
                  size_t advertisedEndpointsSize, const UA_EndpointDescription *advertisedEndpoints,
                  const UA_PqcApplicationBinding *local,
                  const UA_ByteString *signingKey, const UA_ByteString *certificateKey,
                  const UA_PqcApplicationBinding *peer, const UA_TrustListDataType *trust) {
    if(!config || !endpointUrl || !endpointUrl->data || !peer ||
       peer->role != UA_APPLICATIONTYPE_SERVER || !peer->hostname.data ||
       !matchesPqcApplication(&config->clientDescription, local, UA_APPLICATIONTYPE_CLIENT))
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    const char scheme[] = "opc.tcp://";
    if(endpointUrl->length <= sizeof(scheme) - 1 ||
       memcmp(endpointUrl->data, scheme, sizeof(scheme) - 1) != 0 ||
       memchr(endpointUrl->data, 0, endpointUrl->length))
        return UA_STATUSCODE_BADTCPENDPOINTURLINVALID;
    UA_String hostname = UA_STRING_NULL;
    UA_UInt16 port = 4840;
    UA_StatusCode res = UA_parseEndpointUrl(endpointUrl, &hostname, &port, NULL);
    if(res != UA_STATUSCODE_GOOD || hostname.length == 0 || port == 0 ||
       !UA_String_equal(&hostname, &peer->hostname))
        return UA_STATUSCODE_BADTCPENDPOINTURLINVALID;
    if(!peer->applicationUri.data || !peer->certificate.data)
        return UA_STATUSCODE_BADINVALIDARGUMENT;

    UA_EndpointDescription pinned;
    UA_EndpointDescription_init(&pinned);
    pinned.endpointUrl = *endpointUrl;
    pinned.server.applicationType = UA_APPLICATIONTYPE_SERVER;
    pinned.server.applicationUri = peer->applicationUri;
    pinned.securityMode = UA_MESSAGESECURITYMODE_SIGNANDENCRYPT;
    pinned.securityPolicyUri = pqcPolicyUri;
    pinned.transportProfileUri = binaryTransport;
    pinned.serverCertificate = peer->certificate;

    const UA_EndpointDescription *selected = &pinned;
    size_t snapshotSize = 0;
    UA_EndpointDescription *snapshot = NULL;
    if(certificateKey) {
        selected = NULL;
        for(size_t i = 0; i < advertisedEndpointsSize; i++) {
            const UA_EndpointDescription *candidate = &advertisedEndpoints[i];
            if(UA_String_equal(&candidate->transportProfileUri, &binaryTransport))
                snapshotSize++;
            if(matchesAdvertisement(candidate, endpointUrl, peer)) {
                if(selected)
                    return UA_STATUSCODE_BADSECURITYPOLICYREJECTED;
                selected = candidate;
            }
        }
        if(!selected)
            return UA_STATUSCODE_BADSECURITYPOLICYREJECTED;
        snapshot = (UA_EndpointDescription *)
            UA_Array_new(snapshotSize, &UA_TYPES[UA_TYPES_ENDPOINTDESCRIPTION]);
        if(!snapshot)
            return UA_STATUSCODE_BADOUTOFMEMORY;
        for(size_t i = 0, j = 0; i < advertisedEndpointsSize && res == UA_STATUSCODE_GOOD; i++) {
            if(UA_String_equal(&advertisedEndpoints[i].transportProfileUri, &binaryTransport))
                res = UA_EndpointDescription_copy(&advertisedEndpoints[i], &snapshot[j++]);
        }
    }

    UA_EndpointDescription endpoint;
    UA_EndpointDescription_init(&endpoint);
    UA_String selectedUrl = UA_STRING_NULL, selectedUri = UA_STRING_NULL, selectedPolicy = UA_STRING_NULL;
    if(res == UA_STATUSCODE_GOOD)
        res = UA_EndpointDescription_copy(selected, &endpoint);
    res |= UA_String_copy(endpointUrl, &selectedUrl);
    res |= UA_String_copy(&peer->applicationUri, &selectedUri);
    res |= UA_String_copy(&pqcPolicyUri, &selectedPolicy);
    if(res == UA_STATUSCODE_GOOD)
        res = appendPqcPolicy(&config->securityPolicies, &config->securityPoliciesSize,
                             local, signingKey, certificateKey, peer, trust, config->logging);
    if(res != UA_STATUSCODE_GOOD) {
        UA_Array_delete(snapshot, snapshotSize, &UA_TYPES[UA_TYPES_ENDPOINTDESCRIPTION]);
        UA_EndpointDescription_clear(&endpoint);
        UA_String_clear(&selectedUrl);
        UA_String_clear(&selectedUri);
        UA_String_clear(&selectedPolicy);
        return res;
    }
    if(snapshot) {
        UA_SecurityPolicy *policy = &config->securityPolicies[config->securityPoliciesSize - 1];
        UA_PqcPolicyContext *ctx = (UA_PqcPolicyContext *)policy->policyContext;
        ctx->discoveredEndpoints = snapshot;
        ctx->discoveredEndpointsSize = snapshotSize;
        policy->verifyPqcSessionEndpoints = verifyDiscoveredEndpoints;
    }
    UA_EndpointDescription_clear(&config->endpoint);
    config->endpoint = endpoint;
    UA_String_clear(&config->endpointUrl);
    config->endpointUrl = selectedUrl;
    UA_String_clear(&config->applicationUri);
    config->applicationUri = selectedUri;
    UA_String_clear(&config->securityPolicyUri);
    config->securityPolicyUri = selectedPolicy;
    config->securityMode = UA_MESSAGESECURITYMODE_SIGNANDENCRYPT;
    config->noSession = certificateKey == NULL;
    config->noReconnect = true;
    return UA_STATUSCODE_GOOD;
}

UA_StatusCode
UA_ClientConfig_setPqcIssueEndpoint(UA_ClientConfig *config, const UA_String *endpointUrl,
                                    const UA_PqcApplicationBinding *local,
                                    const UA_ByteString *localSigningPrivateKey,
                                    const UA_PqcApplicationBinding *peer,
                                    const UA_TrustListDataType *peerTrustList) {
    return setClientEndpoint(config, endpointUrl, 0, NULL, local,
                             localSigningPrivateKey, NULL, peer, peerTrustList);
}

UA_StatusCode
UA_ClientConfig_setPqcSessionEndpoint(UA_ClientConfig *config, const UA_String *endpointUrl,
                                      size_t advertisedEndpointsSize,
                                      const UA_EndpointDescription *advertisedEndpoints,
                                      const UA_PqcApplicationBinding *local,
                                      const UA_ByteString *localSigningPrivateKey,
                                      const UA_ByteString *localCertificatePrivateKey,
                                      const UA_PqcApplicationBinding *peer,
                                      const UA_TrustListDataType *peerTrustList) {
    if(!config || !advertisedEndpointsSize || !advertisedEndpoints || !localCertificatePrivateKey)
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    const UA_ExtensionObject *user = &config->userIdentityToken;
    if(user->encoding != UA_EXTENSIONOBJECT_ENCODED_NOBODY &&
       (user->encoding < UA_EXTENSIONOBJECT_DECODED ||
        user->content.decoded.type != &UA_TYPES[UA_TYPES_ANONYMOUSIDENTITYTOKEN] ||
        !user->content.decoded.data))
        return UA_STATUSCODE_BADIDENTITYTOKENREJECTED;
    return setClientEndpoint(config, endpointUrl, advertisedEndpointsSize, advertisedEndpoints,
                             local, localSigningPrivateKey, localCertificatePrivateKey,
                             peer, peerTrustList);
}
