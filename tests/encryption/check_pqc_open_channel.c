/* SPDX-License-Identifier: MPL-2.0 */
#include <open62541/client_config_default.h>
#include <open62541/client_highlevel_async.h>
#include <open62541/server_config_default.h>
#include <open62541/plugin/certificategroup_default.h>
#include <open62541/plugin/securitypolicy_pqc.h>
#include "client/ua_client_internal.h"
#include "pqc_policy.h"
#include <check.h>
#include <stdlib.h>
#include <string.h>

#include "../pqc-live/verify_wire.h"

#define TEST_URL "opc.tcp://localhost:48679"
#define GOOD(code) ck_assert_uint_eq((code), UA_STATUSCODE_GOOD)

#include "../pqc-live/issue_identity.h"

static UA_Client *client;
static UA_Server *server;
static Identity clientId, serverId;
static UA_Boolean started;
static UA_SecurityPolicy *serverPolicy;
static UA_SecurityPolicySignatureAlgorithm originalSig;
static UA_ByteString receivedRequest, receivedResponse;
static const PqcOpenChannel *clientChannel, *serverChannel;
static const UA_String url = UA_STRING_STATIC(TEST_URL);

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

    client = UA_Client_new();
    ck_assert_ptr_nonnull(client);
    UA_ClientConfig *cc = UA_Client_getConfig(client);
    cc->timeout = 2000;
    cc->noReconnect = true;
    cc->stateCallback = checkOpenedPolicy;
    cc->secureChannelLifeTime = 600000;
    UA_String_clear(&cc->clientDescription.applicationUri);
    GOOD(UA_String_copy(&clientId.binding.applicationUri, &cc->clientDescription.applicationUri));
    list = trust(&serverId.binding.certificate, 1);
    GOOD(UA_CertificateGroup_Memorystore(&cc->certificateVerification, &group, &list, cc->logging, NULL));
}

static void
teardown(void) {
    UA_Client_delete(client);
    if(started)
        UA_Server_run_shutdown(server);
    UA_Server_delete(server);
    UA_ByteString_clear(&receivedRequest);
    UA_ByteString_clear(&receivedResponse);
    clearIdentity(&clientId);
    clearIdentity(&serverId);
}

static UA_StatusCode
configureClient(const UA_PqcApplicationBinding *peer, UA_TrustListDataType *list) {
    return UA_ClientConfig_setPqcIssueEndpoint(UA_Client_getConfig(client), &url,
                                               &clientId.binding, &clientId.signingPrivateKey,
                                               peer, list);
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
connectChannel(void) {
    GOOD(UA_Server_run_startup(server));
    started = true;
    UA_StatusCode rc = UA_Client_connectSecureChannelAsync(client, TEST_URL);
    UA_SecureChannelState state = UA_SECURECHANNELSTATE_CLOSED;
    UA_DateTime deadline = UA_DateTime_nowMonotonic() + 4 * UA_DATETIME_SEC;
    while(rc == UA_STATUSCODE_GOOD && state != UA_SECURECHANNELSTATE_OPEN) {
        ck_assert_msg(UA_DateTime_nowMonotonic() < deadline, "no terminal OPN result");
        UA_Server_run_iterate(server, false);
        UA_Client_run_iterate(client, 5);
        UA_Client_getState(client, &state, NULL, &rc);
    }
    return rc;
}

START_TEST(open_mutually_authenticated_channel) {
    UA_TrustListDataType list = trust(&serverId.binding.certificate, 1);
    GOOD(configureClient(&serverId.binding, &list));
    GOOD(configureServer(&clientId.binding));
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
    const UA_PqcTrafficKeys *cl = &clientChannel->traffic, *sv = &serverChannel->traffic;
    ck_assert(CRYPTO_memcmp(cl->clientToServer, sv->clientToServer, sizeof(cl->clientToServer)) == 0);
    ck_assert(CRYPTO_memcmp(cl->serverToClient, sv->serverToClient, sizeof(cl->serverToClient)) == 0);
    ck_assert(CRYPTO_memcmp(cl->clientToServer, cl->serverToClient, sizeof(cl->clientToServer)) != 0);
    ck_assert_uint_eq(UA_Client_renewSecureChannel(client), UA_STATUSCODE_BADNOTSUPPORTED);
    UA_ReadRequest read;
    UA_ReadRequest_init(&read);
    ck_assert_uint_eq(UA_Client_sendAsyncReadRequest(client, &read, NULL, NULL, NULL),
                      UA_STATUSCODE_BADNOTSUPPORTED);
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

int main(void) {
    Suite *suite = suite_create("Post-quantum OpenSecureChannel Issue");
    TCase *tc = tcase_create("native opc.tcp");
    tcase_add_checked_fixture(tc, setup, teardown);
    tcase_add_test(tc, open_mutually_authenticated_channel);
    tcase_add_loop_test(tc, reject_incorrect_peer_signing_key, 0, 2);
    tcase_add_test(tc, reject_different_peer_certificate);
    tcase_add_test(tc, reject_server_without_policy);
    tcase_add_test(tc, register_only_supported_security_mode);
    tcase_add_loop_test(tc, reject_conflicting_endpoint_configuration, 0, 4);
    tcase_add_loop_test(tc, reject_pqc_requirement_without_plugin, 0, 2);
    tcase_add_loop_test(tc, reject_invalid_configuration, 0, 7);
    suite_add_tcase(suite, tc);
    SRunner *runner = srunner_create(suite);
    srunner_set_fork_status(runner, CK_NOFORK);
    srunner_run_all(runner, CK_NORMAL);
    int failed = srunner_ntests_failed(runner);
    srunner_free(runner);
    return failed ? EXIT_FAILURE : EXIT_SUCCESS;
}
