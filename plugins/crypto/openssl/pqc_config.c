/* SPDX-License-Identifier: MPL-2.0 */

#include <open62541/client_config_default.h>
#include <open62541/server_config_default.h>
#include <open62541/util.h>
#include <string.h>

/* Call during configuration, before the client or server owns an active
 * channel. Only a fully constructed policy is included in the policy count. */
static UA_StatusCode
appendPqcIssuePolicy(UA_SecurityPolicy **policies, size_t *count,
                     const UA_PqcApplicationBinding *local,
                     const UA_ByteString *privateKey,
                     const UA_PqcApplicationBinding *peer,
                     const UA_TrustListDataType *trust, const UA_Logger *logger) {
    UA_String uri = UA_STRING(UA_PQC_ISSUE_POLICY_URI);
    for(size_t i = 0; i < *count; i++) {
        if(UA_String_equal(&(*policies)[i].policyUri, &uri))
            return UA_STATUSCODE_BADALREADYEXISTS;
    }
    if(*count >= SIZE_MAX / sizeof(UA_SecurityPolicy))
        return UA_STATUSCODE_BADOUTOFMEMORY;
    UA_SecurityPolicy *array = (UA_SecurityPolicy *)
        UA_realloc(*policies, (*count + 1) * sizeof(UA_SecurityPolicy));
    if(!array)
        return UA_STATUSCODE_BADOUTOFMEMORY;
    *policies = array;
    memset(&array[*count], 0, sizeof(UA_SecurityPolicy));
    UA_StatusCode res = UA_SecurityPolicy_PqcIssue(&array[*count], local, privateKey,
                                                   peer, trust, logger);
    if(res == UA_STATUSCODE_GOOD)
        (*count)++;
    return res;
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

UA_StatusCode
UA_ServerConfig_addPqcIssueEndpoint(UA_ServerConfig *config,
                                    const UA_PqcApplicationBinding *local,
                                    const UA_ByteString *localSigningPrivateKey,
                                    const UA_PqcApplicationBinding *peer,
                                    const UA_TrustListDataType *peerTrustList) {
    if(!config || !peer || peer->role != UA_APPLICATIONTYPE_CLIENT ||
       !matchesPqcApplication(&config->applicationDescription, local, UA_APPLICATIONTYPE_SERVER))
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    UA_StatusCode res = appendPqcIssuePolicy(&config->securityPolicies,
        &config->securityPoliciesSize, local, localSigningPrivateKey, peer,
        peerTrustList, config->logging);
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
UA_ClientConfig_setPqcIssueEndpoint(UA_ClientConfig *config, const UA_String *endpointUrl,
                                    const UA_PqcApplicationBinding *local,
                                    const UA_ByteString *localSigningPrivateKey,
                                    const UA_PqcApplicationBinding *peer,
                                    const UA_TrustListDataType *peerTrustList) {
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

    UA_EndpointDescription endpoint;
    UA_EndpointDescription_init(&endpoint);
    endpoint.server.applicationType = UA_APPLICATIONTYPE_SERVER;
    endpoint.securityMode = UA_MESSAGESECURITYMODE_SIGNANDENCRYPT;
    UA_String policyUri = UA_STRING(UA_PQC_ISSUE_POLICY_URI);
    UA_String transport = UA_STRING("http://opcfoundation.org/UA-Profile/Transport/uatcp-uasc-uabinary");
    UA_String selectedUrl = UA_STRING_NULL, selectedUri = UA_STRING_NULL, selectedPolicy = UA_STRING_NULL;
    res = UA_String_copy(endpointUrl, &endpoint.endpointUrl);
    res |= UA_String_copy(&transport, &endpoint.transportProfileUri);
    res |= UA_String_copy(&policyUri, &endpoint.securityPolicyUri);
    res |= UA_String_copy(&peer->applicationUri, &endpoint.server.applicationUri);
    res |= UA_ByteString_copy(&peer->certificate, &endpoint.serverCertificate);
    res |= UA_String_copy(endpointUrl, &selectedUrl);
    res |= UA_String_copy(&peer->applicationUri, &selectedUri);
    res |= UA_String_copy(&policyUri, &selectedPolicy);
    if(res == UA_STATUSCODE_GOOD)
        res = appendPqcIssuePolicy(&config->securityPolicies, &config->securityPoliciesSize,
                                  local, localSigningPrivateKey, peer, peerTrustList, config->logging);
    if(res != UA_STATUSCODE_GOOD) {
        UA_EndpointDescription_clear(&endpoint);
        UA_String_clear(&selectedUrl);
        UA_String_clear(&selectedUri);
        UA_String_clear(&selectedPolicy);
        return res;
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
    config->noSession = true;
    config->noReconnect = true;
    return UA_STATUSCODE_GOOD;
}
