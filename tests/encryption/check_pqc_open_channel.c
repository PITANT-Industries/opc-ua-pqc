/* SPDX-License-Identifier: MPL-2.0 */
#include <open62541/client_config_default.h>
#include <open62541/client_highlevel_async.h>
#include <open62541/server_config_default.h>
#include <open62541/plugin/certificategroup_default.h>
#include <open62541/plugin/securitypolicy_pqc.h>
#include "client/ua_client_internal.h"
#include "server/ua_server_internal.h"
#include "pqc_policy.h"
#include <check.h>
#include <stdlib.h>
#include <string.h>

#include "../pqc-live/verify_wire.h"

#define TEST_URL "opc.tcp://localhost:48679"
#define GOOD(code) ck_assert_uint_eq((code), UA_STATUSCODE_GOOD)

#include "../pqc-live/issue_identity.h"

static UA_Client *client, *secondClient;
static UA_Server *server;
static Identity clientId, serverId;
static UA_Boolean started;
static UA_SecurityPolicy *serverPolicy;
static UA_SecurityPolicySignatureAlgorithm originalSig;
static UA_ByteString receivedRequest, receivedResponse, renewedRequest, renewedResponse;
static const PqcOpenChannel *clientChannel, *serverChannel;
static const UA_String url = UA_STRING_STATIC(TEST_URL);
typedef struct {
    UA_Boolean done;
    UA_StatusCode status;
    size_t matchingEndpoints;
} DiscoveryResult;
static DiscoveryResult discovery, secondDiscovery;

static UA_TrustListDataType
trust(UA_ByteString *certs, size_t count) {
    UA_TrustListDataType list;
    UA_TrustListDataType_init(&list);
    list.specifiedLists = UA_TRUSTLISTMASKS_TRUSTEDCERTIFICATES;
    list.trustedCertificates = certs;
    list.trustedCertificatesSize = count;
    return list;
}

static void
checkOpenedPolicy(UA_Client *c, UA_SecureChannelState state, UA_SessionState session,
                  UA_StatusCode status) {
    (void)session;
    (void)status;
    if(state == UA_SECURECHANNELSTATE_OPEN) {
        UA_String required = UA_STRING(UA_PQC_ISSUE_POLICY_URI);
        ck_assert_ptr_nonnull(c->channel.securityPolicy);
        ck_assert(UA_String_equal(&required, &c->channel.securityPolicy->policyUri));
    }
}

static UA_Client *
newClient(void) {
    UA_Client *c = UA_Client_new();
    ck_assert_ptr_nonnull(c);
    UA_ClientConfig *cc = UA_Client_getConfig(c);
    cc->timeout = 2000;
    cc->noReconnect = true;
    cc->stateCallback = checkOpenedPolicy;
    cc->secureChannelLifeTime = 600000;
    UA_String_clear(&cc->clientDescription.applicationUri);
    GOOD(UA_String_copy(&clientId.binding.applicationUri, &cc->clientDescription.applicationUri));
    UA_NodeId group = UA_NS0ID(SERVERCONFIGURATION_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP);
    UA_TrustListDataType list = trust(&serverId.binding.certificate, 1);
    GOOD(UA_CertificateGroup_Memorystore(&cc->certificateVerification, &group, &list, cc->logging, NULL));
    return c;
}

static void
setup(void) {
    started = false;
    clientChannel = NULL;
    serverChannel = NULL;
    clientId = makeIdentity(UA_APPLICATIONTYPE_CLIENT);
    serverId = makeIdentity(UA_APPLICATIONTYPE_SERVER);
    UA_ServerConfig sc;
    memset(&sc, 0, sizeof(sc));
    GOOD(UA_ServerConfig_setMinimal(&sc, 48679, NULL));
    UA_Array_delete(sc.serverUrls, sc.serverUrlsSize, &UA_TYPES[UA_TYPES_STRING]);
    sc.serverUrls = UA_String_new();
    ck_assert_ptr_nonnull(sc.serverUrls);
    sc.serverUrlsSize = 1;
    GOOD(UA_String_copy(&url, sc.serverUrls));
    sc.maxSecurityTokenLifetime = 600000;
    UA_String_clear(&sc.applicationDescription.applicationUri);
    GOOD(UA_String_copy(&serverId.binding.applicationUri, &sc.applicationDescription.applicationUri));
    UA_NodeId group = UA_NS0ID(SERVERCONFIGURATION_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP);
    UA_TrustListDataType list = trust(&clientId.binding.certificate, 1);
    GOOD(UA_CertificateGroup_Memorystore(&sc.secureChannelPKI, &group, &list, sc.logging, NULL));
    server = UA_Server_newWithConfig(&sc);
    ck_assert_ptr_nonnull(server);

    client = newClient();
    secondClient = NULL;
}

static void
teardown(void) {
    UA_Client_delete(client);
    if(secondClient)
        UA_Client_delete(secondClient);
    if(started)
        UA_Server_run_shutdown(server);
    UA_Server_delete(server);
    UA_ByteString_clear(&receivedRequest);
    UA_ByteString_clear(&receivedResponse);
    UA_ByteString_clear(&renewedRequest);
    UA_ByteString_clear(&renewedResponse);
    clearIdentity(&clientId);
    clearIdentity(&serverId);
}

static UA_EndpointDescription
fixtureAdvertisement(const UA_PqcApplicationBinding *peer) {
    UA_EndpointDescription endpoint;
    UA_EndpointDescription_init(&endpoint);
    endpoint.endpointUrl = url;
    endpoint.server.applicationType = UA_APPLICATIONTYPE_SERVER;
    endpoint.server.applicationUri = peer->applicationUri;
    endpoint.serverCertificate = peer->certificate;
    endpoint.securityMode = UA_MESSAGESECURITYMODE_SIGNANDENCRYPT;
    endpoint.securityPolicyUri = UA_STRING(UA_PQC_ISSUE_POLICY_URI);
    endpoint.transportProfileUri =
        UA_STRING("http://opcfoundation.org/UA-Profile/Transport/uatcp-uasc-uabinary");
    return endpoint;
}

static UA_StatusCode
configureClientWithFixture(UA_Client *c, const UA_PqcApplicationBinding *peer,
                           UA_TrustListDataType *list) {
    UA_EndpointDescription endpoint = fixtureAdvertisement(peer ? peer : &serverId.binding);
    return UA_ClientConfig_setPqcIssueEndpoint(UA_Client_getConfig(c), &url, 1, &endpoint,
                                              &clientId.binding, &clientId.signingPrivateKey,
                                              peer, list);
}

static UA_StatusCode
configureClient(const UA_PqcApplicationBinding *peer, UA_TrustListDataType *list) {
    return configureClientWithFixture(client, peer, list);
}

static UA_StatusCode
configureServer(const UA_PqcApplicationBinding *peer) {
    UA_TrustListDataType list = trust(&clientId.binding.certificate, 1);
    return UA_ServerConfig_addPqcIssueEndpoint(UA_Server_getConfig(server), &serverId.binding,
                                               &serverId.signingPrivateKey, peer, &list);
}

static UA_StatusCode
observeVerifiedOpening(const UA_SecurityPolicy *sp, void *ctx, const UA_ByteString *message,
                       const UA_ByteString *sig) {
    UA_StatusCode rc = originalSig.verify(sp, ctx, message, sig);
    if(rc != UA_STATUSCODE_GOOD)
        return rc;
    UA_Boolean atServer = (sp == serverPolicy);
    if(atServer)
        serverChannel = (const PqcOpenChannel *)ctx;
    else
        clientChannel = (const PqcOpenChannel *)ctx;
    UA_ByteString *wire = atServer ? &receivedRequest : &receivedResponse;
    if(wire->data)
        wire = atServer ? &renewedRequest : &renewedResponse;
    ck_assert_ptr_null(wire->data);
    GOOD(UA_ByteString_allocBuffer(wire, message->length + sig->length));
    memcpy(wire->data, message->data, message->length);
    memcpy(wire->data + message->length, sig->data, sig->length);
    return rc;
}

static UA_SecurityPolicy *
observePqc(UA_SecurityPolicy *policies, size_t count) {
    UA_String uri = UA_STRING(UA_PQC_ISSUE_POLICY_URI);
    for(size_t i = 0; i < count; i++) {
        if(UA_String_equal(&policies[i].policyUri, &uri)) {
            originalSig = policies[i].asymSignatureAlgorithm;
            policies[i].asymSignatureAlgorithm.verify = observeVerifiedOpening;
            return &policies[i];
        }
    }
    ck_abort_msg("opt-in policy missing");
    return NULL;
}

static UA_StatusCode
connectClientChannel(UA_Client *c) {
    UA_StatusCode rc = UA_Client_connectSecureChannelAsync(c, TEST_URL);
    UA_SecureChannelState state = UA_SECURECHANNELSTATE_CLOSED;
    UA_DateTime deadline = UA_DateTime_nowMonotonic() + 4 * UA_DATETIME_SEC;
    while(rc == UA_STATUSCODE_GOOD && state != UA_SECURECHANNELSTATE_OPEN) {
        ck_assert_msg(UA_DateTime_nowMonotonic() < deadline, "no terminal OPN result");
        UA_Server_run_iterate(server, false);
        UA_Client_run_iterate(c, 5);
        UA_Client_getState(c, &state, NULL, &rc);
    }
    return rc;
}

static UA_StatusCode
connectChannel(void) {
    if(!started) {
        GOOD(UA_Server_run_startup(server));
        started = true;
    }
    return connectClientChannel(client);
}

static void
copyAdvertisement(UA_Client *c, void *context, UA_UInt32 requestId, void *message) {
    (void)c;
    (void)requestId;
    const UA_GetEndpointsResponse *response = (const UA_GetEndpointsResponse *)message;
    GOOD(response->responseHeader.serviceResult);
    GOOD(UA_GetEndpointsResponse_copy(response, (UA_GetEndpointsResponse *)context));
}

static void
configureClientFromDiscovery(UA_TrustListDataType *list) {
    GOOD(UA_Server_run_startup(server));
    started = true;

    UA_Client *discoveryClient = UA_Client_new();
    ck_assert_ptr_nonnull(discoveryClient);
    UA_Client_getConfig(discoveryClient)->securityMode = UA_MESSAGESECURITYMODE_NONE;
    GOOD(connectClientChannel(discoveryClient));

    UA_GetEndpointsRequest request;
    UA_GetEndpointsRequest_init(&request);
    request.endpointUrl = url;
    UA_GetEndpointsResponse response;
    UA_GetEndpointsResponse_init(&response);
    GOOD(__UA_Client_AsyncService(discoveryClient, &request,
                                 &UA_TYPES[UA_TYPES_GETENDPOINTSREQUEST],
                                 copyAdvertisement, &UA_TYPES[UA_TYPES_GETENDPOINTSRESPONSE],
                                 &response, NULL));
    UA_DateTime deadline = UA_DateTime_nowMonotonic() + 4 * UA_DATETIME_SEC;
    while(!response.endpointsSize) {
        ck_assert_msg(UA_DateTime_nowMonotonic() < deadline, "no endpoint advertisement");
        UA_Server_run_iterate(server, false);
        GOOD(UA_Client_run_iterate(discoveryClient, 5));
    }

    GOOD(UA_ClientConfig_setPqcIssueEndpoint(UA_Client_getConfig(client), &url,
                                            response.endpointsSize, response.endpoints,
                                            &clientId.binding, &clientId.signingPrivateKey,
                                            &serverId.binding, list));
    UA_GetEndpointsResponse_clear(&response);
    UA_Client_delete(discoveryClient);
}

static UA_SecureChannel *
findServerChannel(UA_UInt32 channelId) {
    UA_SecureChannel *channel;
    TAILQ_FOREACH(channel, &server->channels, serverEntry) {
        if(channel->securityToken.channelId == channelId)
            return channel;
    }
    ck_abort_msg("server channel context not found");
    return NULL;
}

static void
receiveEndpoints(UA_Client *c, void *context, UA_UInt32 responseId, void *message) {
    (void)c;
    (void)responseId;
    DiscoveryResult *result = (DiscoveryResult *)context;
    UA_GetEndpointsResponse *response = (UA_GetEndpointsResponse *)message;
    UA_String uri = UA_STRING(UA_PQC_ISSUE_POLICY_URI);
    for(size_t i = 0; i < response->endpointsSize; ++i) {
        const UA_EndpointDescription *endpoint = &response->endpoints[i];
        if(UA_String_equal(&uri, &endpoint->securityPolicyUri) &&
           UA_String_equal(&serverId.binding.applicationUri, &endpoint->server.applicationUri) &&
           UA_ByteString_equal(&serverId.binding.certificate, &endpoint->serverCertificate) &&
           endpoint->securityMode == UA_MESSAGESECURITYMODE_SIGNANDENCRYPT)
            result->matchingEndpoints++;
    }
    result->status = response->responseHeader.serviceResult;
    result->done = true;
}

static void
iterateOpenChannel(UA_Client *c) {
    GOOD(UA_Client_run_iterate(c, 5));
    UA_SecureChannelState state;
    UA_SessionState session;
    UA_StatusCode status;
    UA_Client_getState(c, &state, &session, &status);
    GOOD(status);
    ck_assert_uint_eq(state, UA_SECURECHANNELSTATE_OPEN);
    ck_assert_uint_eq(session, UA_SESSIONSTATE_CLOSED);
}

static void
requestEndpoints(UA_Client *c, DiscoveryResult *result) {
    memset(result, 0, sizeof(*result));
    UA_GetEndpointsRequest request;
    UA_GetEndpointsRequest_init(&request);
    request.endpointUrl = url;
    GOOD(__UA_Client_AsyncService(c, &request, &UA_TYPES[UA_TYPES_GETENDPOINTSREQUEST],
                                 receiveEndpoints, &UA_TYPES[UA_TYPES_GETENDPOINTSRESPONSE],
                                 result, NULL));
}

static void
getEndpoints(void) {
    requestEndpoints(client, &discovery);
    UA_DateTime deadline = UA_DateTime_nowMonotonic() + 4 * UA_DATETIME_SEC;
    while(!discovery.done) {
        ck_assert_msg(UA_DateTime_nowMonotonic() < deadline, "no protected GetEndpoints result");
        UA_Server_run_iterate(server, false);
        iterateOpenChannel(client);
    }
    GOOD(discovery.status);
    ck_assert_uint_eq(discovery.matchingEndpoints, 1);
}

static void
assertMatchingKeys(const UA_PqcTrafficKeys *cl, const UA_PqcTrafficKeys *sv) {
    ck_assert(CRYPTO_memcmp(cl->clientToServer, sv->clientToServer, sizeof(cl->clientToServer)) == 0);
    ck_assert(CRYPTO_memcmp(cl->serverToClient, sv->serverToClient, sizeof(cl->serverToClient)) == 0);
    ck_assert(CRYPTO_memcmp(cl->clientToServer, cl->serverToClient, sizeof(cl->clientToServer)) != 0);
}

START_TEST(open_mutually_authenticated_channel) {
    UA_TrustListDataType list = trust(&serverId.binding.certificate, 1);
    GOOD(configureServer(&clientId.binding));
    configureClientFromDiscovery(&list);
    UA_ServerConfig *sc = UA_Server_getConfig(server);
    UA_ClientConfig *cc = UA_Client_getConfig(client);
    serverPolicy = observePqc(sc->securityPolicies, sc->securityPoliciesSize);
    UA_SecurityPolicy *clientPolicy = observePqc(cc->securityPolicies, cc->securityPoliciesSize);
    GOOD(connectChannel());
    UA_SessionState session;
    UA_Client_getState(client, NULL, &session, NULL);
    ck_assert_uint_eq(session, UA_SESSIONSTATE_CLOSED);
    ck_assert_ptr_eq(client->channel.securityPolicy, clientPolicy);
    ck_assert_uint_eq(client->channel.securityMode, UA_MESSAGESECURITYMODE_SIGNANDENCRYPT);
    ck_assert_uint_ne(client->channel.securityToken.channelId, 0);
    ck_assert_uint_ne(client->channel.securityToken.tokenId, 0);
    ck_assert_uint_eq(client->channel.securityToken.revisedLifetime, 600000);
    ck_assert_ptr_nonnull(receivedRequest.data);
    ck_assert_ptr_nonnull(receivedResponse.data);
    UA_UInt32 requestId = assertPqcIssueWire(&receivedRequest, false, &clientId.binding, &serverId.binding);
    UA_UInt32 responseId = assertPqcIssueWire(&receivedResponse, true, &serverId.binding, &clientId.binding);
    ck_assert_uint_ne(requestId, 0);
    ck_assert_uint_eq(responseId, requestId);
    ck_assert_ptr_nonnull(clientChannel);
    ck_assert_ptr_nonnull(serverChannel);
    ck_assert_ptr_eq(client->channel.channelContext, clientChannel);
    ck_assert_uint_eq(clientChannel->state, PQC_OPEN_KEYS_READY);
    ck_assert_uint_eq(serverChannel->state, PQC_OPEN_SERVER_SENT);
    assertMatchingKeys(&clientChannel->current.keys, &serverChannel->current.keys);

    UA_UInt32 channelId = client->channel.securityToken.channelId;
    UA_SecureChannel *scChannel = findServerChannel(channelId);
    ck_assert_ptr_eq(scChannel->channelContext, serverChannel);
    UA_UInt32 tokenId = client->channel.securityToken.tokenId;
    getEndpoints();
    ck_assert_uint_eq(scChannel->securityToken.tokenId, tokenId);
    ck_assert_uint_eq(clientChannel->current.send.invocations, 1);
    ck_assert_uint_eq(serverChannel->current.receive.invocations, 1);
    ck_assert_uint_eq(clientChannel->current.receive.invocations, 1);
    ck_assert_uint_eq(serverChannel->current.send.invocations, 1);

    /* Seed one sender at the legacy sequence limit to exercise a signed OPN
     * at rollover. Its peer has accepted the same last sequence number. */
    client->channel.sendSequenceNumber = 4294966271u;
    scChannel->receiveSequenceNumber = 4294966271u;
    UA_UInt32 expectedServerSequence = scChannel->sendSequenceNumber + 1;
    PqcOpenChannel *clientPolicyChannel = (PqcOpenChannel *)client->channel.channelContext;
    clientPolicyChannel->current.send.invocations = (3u << 18) - 1;
    GOOD(UA_Client_renewSecureChannel(client));
    UA_DateTime deadline = UA_DateTime_nowMonotonic() + 4 * UA_DATETIME_SEC;
    while(client->channel.securityToken.tokenId == tokenId) {
        ck_assert_msg(UA_DateTime_nowMonotonic() < deadline, "no authenticated renewed token");
        UA_Server_run_iterate(server, false);
        iterateOpenChannel(client);
    }

    UA_UInt32 renewedId = client->channel.securityToken.tokenId;
    ck_assert_uint_eq(client->channel.securityToken.channelId, channelId);
    ck_assert_uint_eq(client->channel.pqcSendEpoch, 1);
    ck_assert_uint_eq(scChannel->pqcReceiveEpoch, 1);
    ck_assert_uint_eq(scChannel->securityToken.tokenId, tokenId);
    ck_assert_uint_eq(scChannel->altSecurityToken.tokenId, renewedId);
    ck_assert_uint_eq(clientChannel->previous.id, tokenId);
    ck_assert_uint_eq(serverChannel->previous.id, tokenId);
    ck_assert_uint_eq(clientChannel->previous.send.invocations, (3u << 18) - 1);
    ck_assert_uint_eq(serverChannel->previous.receive.invocations, 1);
    ck_assert_uint_eq(clientChannel->current.send.invocations, 0);
    ck_assert_uint_eq(serverChannel->current.receive.invocations, 0);
    assertMatchingKeys(&clientChannel->current.keys, &serverChannel->current.keys);
    ck_assert(CRYPTO_memcmp(clientChannel->previous.keys.clientToServer,
                            clientChannel->current.keys.clientToServer, 44) != 0);
    ck_assert(CRYPTO_memcmp(clientChannel->previous.keys.serverToClient,
                            clientChannel->current.keys.serverToClient, 44) != 0);
    UA_UInt32 renewalRequestId = assertPqcRenewWire(&renewedRequest, &receivedRequest, false,
                                                   channelId, 1, &clientId.binding);
    UA_UInt32 renewalResponseId = assertPqcRenewWire(&renewedResponse, &receivedResponse, true,
                                                    channelId, expectedServerSequence, &serverId.binding);
    ck_assert_uint_eq(renewalRequestId, renewalResponseId);
    ck_assert_uint_ne(renewalRequestId, requestId);

    getEndpoints();
    ck_assert_uint_eq(scChannel->securityToken.tokenId, renewedId);
    ck_assert_uint_eq(client->channel.pqcSendEpoch, 1);
    ck_assert_uint_eq(scChannel->pqcReceiveEpoch, 1);
    ck_assert_uint_eq(client->channel.sendSequenceNumber, 2);
    ck_assert_uint_eq(scChannel->receiveSequenceNumber, 2);
    ck_assert_uint_eq(clientChannel->current.send.invocations, 1);
    ck_assert_uint_eq(serverChannel->current.receive.invocations, 1);
    ck_assert_uint_eq(clientChannel->current.receive.invocations, 1);
    ck_assert_uint_eq(serverChannel->current.send.invocations, 1);
    ck_assert_uint_eq(clientChannel->previous.id, 0);
    ck_assert_uint_eq(serverChannel->previous.id, 0);
}
END_TEST

START_TEST(simultaneous_protected_channels_reassemble_responses) {
    UA_TrustListDataType list = trust(&serverId.binding.certificate, 1);
    GOOD(configureClient(&serverId.binding, &list));
    GOOD(configureServer(&clientId.binding));
    secondClient = newClient();
    GOOD(configureClientWithFixture(secondClient, &serverId.binding, &list));
    UA_ServerConfig *sc = UA_Server_getConfig(server);
    sc->tcpBufSize = 8192;
    /* An application name larger than one negotiated chunk forces responses
     * to be split and reassembled, regardless of endpoint count. */
    UA_String *name = &sc->applicationDescription.applicationName.text;
    UA_String_clear(name);
    GOOD(UA_ByteString_allocBuffer(name, 9000));
    memset(name->data, 'X', name->length);
    GOOD(connectChannel());
    GOOD(connectClientChannel(secondClient));
    const UA_UInt32 firstId = client->channel.securityToken.channelId;
    const UA_UInt32 secondId = secondClient->channel.securityToken.channelId;
    ck_assert_uint_ne(firstId, secondId);
    UA_SecureChannel *firstServer = findServerChannel(firstId);
    UA_SecureChannel *secondServer = findServerChannel(secondId);
    ck_assert_uint_eq(firstServer->config.sendBufferSize, 8192);
    ck_assert_uint_eq(secondServer->config.sendBufferSize, 8192);

    /* Place the split response across sequence rollover on the first channel
     * only. The second channel must retain its own keys and epoch. */
    firstServer->sendSequenceNumber = 4294966270u;
    client->channel.receiveSequenceNumber = 4294966270u;
    requestEndpoints(client, &discovery);
    requestEndpoints(secondClient, &secondDiscovery);
    UA_DateTime deadline = UA_DateTime_nowMonotonic() + 4 * UA_DATETIME_SEC;
    while(!discovery.done || !secondDiscovery.done) {
        ck_assert_msg(UA_DateTime_nowMonotonic() < deadline, "no reassembled protected response");
        UA_Server_run_iterate(server, false);
        iterateOpenChannel(client);
        iterateOpenChannel(secondClient);
    }
    GOOD(discovery.status);
    GOOD(secondDiscovery.status);
    ck_assert_uint_eq(discovery.matchingEndpoints, 1);
    ck_assert_uint_eq(secondDiscovery.matchingEndpoints, 1);
    ck_assert_uint_eq(firstServer->pqcSendEpoch, 1);
    ck_assert_uint_eq(client->channel.pqcReceiveEpoch, 1);
    ck_assert_uint_eq(secondServer->pqcSendEpoch, 0);
    ck_assert_uint_eq(secondClient->channel.pqcReceiveEpoch, 0);

    const PqcOpenChannel *first = (const PqcOpenChannel *)client->channel.channelContext;
    const PqcOpenChannel *second = (const PqcOpenChannel *)secondClient->channel.channelContext;
    const PqcOpenChannel *firstPeer = (const PqcOpenChannel *)firstServer->channelContext;
    const PqcOpenChannel *secondPeer = (const PqcOpenChannel *)secondServer->channelContext;
    assertMatchingKeys(&first->current.keys, &firstPeer->current.keys);
    assertMatchingKeys(&second->current.keys, &secondPeer->current.keys);
    ck_assert(CRYPTO_memcmp(first->current.keys.clientToServer, second->current.keys.clientToServer,
                            sizeof(first->current.keys.clientToServer)) != 0);
    ck_assert(CRYPTO_memcmp(first->current.keys.serverToClient, second->current.keys.serverToClient,
                            sizeof(first->current.keys.serverToClient)) != 0);
    ck_assert_uint_gt(first->current.receive.invocations, 1);
    ck_assert_uint_gt(second->current.receive.invocations, 1);
    ck_assert_uint_eq(first->current.receive.invocations, firstPeer->current.send.invocations);
    ck_assert_uint_eq(second->current.receive.invocations, secondPeer->current.send.invocations);
}
END_TEST

START_TEST(lost_renewal_closes_expired_channel_and_allows_fresh_issue) {
    UA_TrustListDataType list = trust(&serverId.binding.certificate, 1);
    GOOD(configureClient(&serverId.binding, &list));
    GOOD(configureServer(&clientId.binding));
    GOOD(connectChannel());
    const UA_UInt32 oldChannelId = client->channel.securityToken.channelId;
    const UA_UInt32 oldTokenId = client->channel.securityToken.tokenId;
    const PqcOpenChannel *original = (const PqcOpenChannel *)client->channel.channelContext;
    UA_PqcTrafficKeys oldKeys = original->current.keys;

    /* Initiate Renew and pause the server loop so no OPN response can complete.
     * Seed the monotonic expiration instead of waiting for the real lifetime. */
    UA_EventLoop *el = UA_Client_getConfig(client)->eventLoop;
    client->nextChannelRenewal = el->dateTime_nowMonotonic(el);
    GOOD(UA_Client_renewSecureChannel(client));
    ck_assert_uint_eq(client->channel.renewState, UA_SECURECHANNELRENEWSTATE_SENT);
    ck_assert_ptr_nonnull(original->client.ephemeralKey);
    client->channel.securityToken.createdAt = el->dateTime_nowMonotonic(el) -
        client->channel.securityToken.revisedLifetime * UA_DATETIME_MSEC;
    ck_assert_uint_eq(UA_Client_renewSecureChannel(client), UA_STATUSCODE_BADSECURECHANNELCLOSED);
    UA_SecureChannelState state = UA_SECURECHANNELSTATE_OPEN;
    UA_StatusCode status;
    UA_DateTime deadline = UA_DateTime_nowMonotonic() + 4 * UA_DATETIME_SEC;
    do {
        ck_assert_msg(UA_DateTime_nowMonotonic() < deadline, "expired channel did not close");
        UA_Client_run_iterate(client, 5);
        UA_Client_getState(client, &state, NULL, &status);
    } while(state != UA_SECURECHANNELSTATE_CLOSED);
    ck_assert_uint_eq(status, UA_STATUSCODE_BADSECURECHANNELCLOSED);
    ck_assert_ptr_null(client->channel.channelContext);

    secondClient = newClient();
    GOOD(configureClientWithFixture(secondClient, &serverId.binding, &list));
    GOOD(connectClientChannel(secondClient));
    ck_assert_uint_ne(secondClient->channel.securityToken.channelId, oldChannelId);
    ck_assert_uint_ne(secondClient->channel.securityToken.tokenId, oldTokenId);
    ck_assert_uint_eq(secondClient->channel.sendSequenceNumber, 1);
    ck_assert_uint_eq(secondClient->channel.receiveSequenceNumber, 1);
    ck_assert_uint_eq(secondClient->channel.pqcSendEpoch, 0);
    ck_assert_uint_eq(secondClient->channel.pqcReceiveEpoch, 0);
    const PqcOpenChannel *fresh = (const PqcOpenChannel *)secondClient->channel.channelContext;
    ck_assert(CRYPTO_memcmp(oldKeys.clientToServer, fresh->current.keys.clientToServer,
                            sizeof(oldKeys.clientToServer)) != 0);
    ck_assert(CRYPTO_memcmp(oldKeys.serverToClient, fresh->current.keys.serverToClient,
                            sizeof(oldKeys.serverToClient)) != 0);
    OPENSSL_cleanse(&oldKeys, sizeof(oldKeys));
}
END_TEST

START_TEST(reject_incorrect_peer_signing_key) {
    /* Both keys are valid. Replace only one peer's provisioned pin. */
    UA_PqcApplicationBinding expectClient = clientId.binding;
    UA_PqcApplicationBinding expectServer = serverId.binding;
    if(_i == 0)
        expectClient.signingPublicKey = serverId.binding.signingPublicKey;
    else
        expectServer.signingPublicKey = clientId.binding.signingPublicKey;
    UA_TrustListDataType list = trust(&serverId.binding.certificate, 1);
    GOOD(configureClient(&expectServer, &list));
    GOOD(configureServer(&expectClient));
    ck_assert_uint_ne(connectChannel(), UA_STATUSCODE_GOOD);
}
END_TEST

START_TEST(reject_different_peer_certificate) {
    /* Both leaves have the same URI and hostname. The client expects a
     * different explicitly trusted certificate from the one the server presents. */
    UA_ByteString alternate = makeLeaf(true);
    UA_PqcApplicationBinding expected = serverId.binding;
    expected.certificate = alternate;
    UA_ByteString leaves[] = {serverId.binding.certificate, alternate};
    UA_TrustListDataType list = trust(leaves, 2);
    GOOD(configureClient(&expected, &list));
    UA_ByteString_clear(&alternate);
    GOOD(configureServer(&clientId.binding));
    ck_assert_uint_ne(connectChannel(), UA_STATUSCODE_GOOD);
}
END_TEST

START_TEST(reject_server_without_policy) {
    UA_TrustListDataType list = trust(&serverId.binding.certificate, 1);
    GOOD(configureClient(&serverId.binding, &list));
    /* The server still offers its standard None endpoint. */
    ck_assert_uint_ne(connectChannel(), UA_STATUSCODE_GOOD);
}
END_TEST

START_TEST(register_only_supported_security_mode) {
    GOOD(configureServer(&clientId.binding));
    UA_ServerConfig *sc = UA_Server_getConfig(server);
    UA_String uri = UA_STRING(UA_PQC_ISSUE_POLICY_URI);
    ck_assert_uint_eq(UA_ServerConfig_addEndpoint(sc, uri, UA_MESSAGESECURITYMODE_SIGN),
                      UA_STATUSCODE_BADSECURITYMODEREJECTED);
    /* The bulk helper rebuilds the advertised list from installed policies. */
    GOOD(UA_ServerConfig_addAllSecureEndpoints(sc));
    size_t count = 0;
    for(size_t i = 0; i < sc->endpointsSize; ++i) {
        const UA_EndpointDescription *ep = &sc->endpoints[i];
        if(UA_String_equal(&uri, &ep->securityPolicyUri)) {
            ck_assert_uint_eq(ep->securityMode, UA_MESSAGESECURITYMODE_SIGNANDENCRYPT);
            ck_assert_uint_eq(ep->securityLevel, 0);
            count++;
        }
    }
    ck_assert_uint_eq(count, 1);
}
END_TEST

START_TEST(reject_conflicting_endpoint_configuration) {
    UA_TrustListDataType list = trust(&serverId.binding.certificate, 1);
    GOOD(configureClient(&serverId.binding, &list));
    GOOD(configureServer(&clientId.binding));
    UA_ClientConfig *cc = UA_Client_getConfig(client);
    switch(_i) {
    case 0: cc->securityMode = UA_MESSAGESECURITYMODE_NONE; break;
    case 1: cc->securityMode = UA_MESSAGESECURITYMODE_SIGN; break;
    case 2: cc->endpoint.securityMode = UA_MESSAGESECURITYMODE_NONE; break;
    default:
        UA_String_clear(&cc->endpoint.securityPolicyUri);
        cc->endpoint.securityPolicyUri = UA_STRING_ALLOC("http://opcfoundation.org/UA/SecurityPolicy#None");
    }
    ck_assert_uint_ne(connectChannel(), UA_STATUSCODE_GOOD);
}
END_TEST

START_TEST(reject_pqc_requirement_without_plugin) {
    /* An application can set the required URI in an ordinary open62541 client
     * without ever installing the PQC policy and its peer binding. */
    UA_ClientConfig *cc = UA_Client_getConfig(client);
    UA_String_clear(&cc->securityPolicyUri);
    cc->securityPolicyUri = UA_STRING_ALLOC(UA_PQC_ISSUE_POLICY_URI);
    cc->securityMode = UA_MESSAGESECURITYMODE_SIGNANDENCRYPT;
    if(_i == 1) {
        GOOD(UA_String_copy(&url, &cc->endpoint.endpointUrl));
        cc->endpoint.securityPolicyUri = UA_STRING_ALLOC("http://opcfoundation.org/UA/SecurityPolicy#None");
        cc->endpoint.securityMode = UA_MESSAGESECURITYMODE_NONE;
    }
    ck_assert_uint_ne(connectChannel(), UA_STATUSCODE_GOOD);
}
END_TEST

START_TEST(reject_invalid_configuration) {
    UA_PqcApplicationBinding peer = serverId.binding;
    UA_TrustListDataType list = trust(&serverId.binding.certificate, 1);
    const UA_PqcApplicationBinding *expected = &peer;
    switch(_i) {
    case 0: peer.role = UA_APPLICATIONTYPE_CLIENT; break;
    case 1: peer.applicationUri = UA_STRING("urn:pitant:pqc:wrong"); break;
    case 2: peer.hostname = UA_STRING("mismatch.invalid"); break;
    case 3: peer.validUntil = UA_DateTime_now() - UA_DATETIME_SEC; break;
    case 4: list = trust(&clientId.binding.certificate, 1); break;
    case 5: peer.signingPublicKey = UA_BYTESTRING_NULL; break;
    default: expected = NULL;
    }
    ck_assert_uint_ne(configureClient(expected, &list), UA_STATUSCODE_GOOD);
    /* A failed setup leaves the config available for a corrected retry. */
    list = trust(&serverId.binding.certificate, 1);
    GOOD(configureClient(&serverId.binding, &list));
}
END_TEST

START_TEST(issue_requires_matching_advertisement) {
    UA_TrustListDataType list = trust(&serverId.binding.certificate, 1);
    const UA_EndpointDescription valid = fixtureAdvertisement(&serverId.binding);
    UA_EndpointDescription endpoints[2] = {valid, valid};
    const UA_EndpointDescription *advertisements = endpoints;
    size_t count = 1;
    switch(_i) {
    case 0: count = 0; break;
    case 1: endpoints[0].securityPolicyUri = UA_SECURITY_POLICY_NONE_URI; break;
    case 2: endpoints[0].securityMode = UA_MESSAGESECURITYMODE_SIGN; break;
    case 3: endpoints[0].transportProfileUri = UA_STRING("urn:other-transport"); break;
    case 4: endpoints[0].endpointUrl = UA_STRING("opc.tcp://localhost:48680"); break;
    case 5: endpoints[0].server.applicationUri = UA_STRING("urn:other-application"); break;
    case 6: endpoints[0].serverCertificate = clientId.binding.certificate; break;
    case 7: endpoints[0].server.applicationType = UA_APPLICATIONTYPE_CLIENT; break;
    case 8: advertisements = NULL; break;
    default: count = 2;
    }
    ck_assert_uint_ne(UA_ClientConfig_setPqcIssueEndpoint(UA_Client_getConfig(client), &url,
                                                         count, advertisements, &clientId.binding,
                                                         &clientId.signingPrivateKey,
                                                         &serverId.binding, &list),
                      UA_STATUSCODE_GOOD);
    /* No configuration is committed until an advertisement matches. */
    GOOD(configureClient(&serverId.binding, &list));
}
END_TEST

int main(void) {
    Suite *suite = suite_create("Post-quantum OpenSecureChannel Issue");
    TCase *tc = tcase_create("native opc.tcp");
    tcase_add_checked_fixture(tc, setup, teardown);
    tcase_add_test(tc, open_mutually_authenticated_channel);
    tcase_add_test(tc, simultaneous_protected_channels_reassemble_responses);
    tcase_add_test(tc, lost_renewal_closes_expired_channel_and_allows_fresh_issue);
    tcase_add_loop_test(tc, reject_incorrect_peer_signing_key, 0, 2);
    tcase_add_test(tc, reject_different_peer_certificate);
    tcase_add_test(tc, reject_server_without_policy);
    tcase_add_test(tc, register_only_supported_security_mode);
    tcase_add_loop_test(tc, reject_conflicting_endpoint_configuration, 0, 4);
    tcase_add_loop_test(tc, reject_pqc_requirement_without_plugin, 0, 2);
    tcase_add_loop_test(tc, reject_invalid_configuration, 0, 7);
    tcase_add_loop_test(tc, issue_requires_matching_advertisement, 0, 10);
    suite_add_tcase(suite, tc);
    SRunner *runner = srunner_create(suite);
    srunner_set_fork_status(runner, CK_NOFORK);
    srunner_run_all(runner, CK_NORMAL);
    int failed = srunner_ntests_failed(runner);
    srunner_free(runner);
    return failed ? EXIT_FAILURE : EXIT_SUCCESS;
}
