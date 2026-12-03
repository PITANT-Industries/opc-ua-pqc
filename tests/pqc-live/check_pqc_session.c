/* SPDX-License-Identifier: MPL-2.0 */
#include <open62541/client_config_default.h>
#include <open62541/plugin/accesscontrol_default.h>
#include <open62541/plugin/certificategroup_default.h>
#include <open62541/server_config_default.h>
#include "server/ua_server_internal.h"
#include "server/ua_services.h"
#include "ua_securechannel.h"
#include <stdlib.h>

#define GOOD(code) ck_assert_uint_eq((code), UA_STATUSCODE_GOOD)
#include "issue_identity.h"

static const UA_String url = UA_STRING_STATIC("opc.tcp://localhost:48678");
static const UA_String signatureUri = UA_STRING_STATIC(UA_PQC_SESSION_SIGNATURE_URI);
static const UA_String transport =
    UA_STRING_STATIC("http://opcfoundation.org/UA-Profile/Transport/uatcp-uasc-uabinary");

static Identity client, server;
static UA_ClientConfig cc;
static UA_ServerConfig sc;
static UA_UserTokenPolicy anonymousPolicy;
static UA_EndpointDescription advertisements[3];
static UA_TrustListDataType clientTrust, serverTrust;

static void
setup(void) {
    client = makeIdentityWithKey(UA_APPLICATIONTYPE_CLIENT, true);
    server = makeIdentityWithKey(UA_APPLICATIONTYPE_SERVER, true);
    memset(&cc, 0, sizeof(cc));
    memset(&sc, 0, sizeof(sc));
    GOOD(UA_ClientConfig_setDefault(&cc));
    GOOD(UA_ServerConfig_setMinimal(&sc, 48678, NULL));
    UA_String_clear(&cc.clientDescription.applicationUri);
    GOOD(UA_String_copy(&client.binding.applicationUri, &cc.clientDescription.applicationUri));
    UA_String_clear(&sc.applicationDescription.applicationUri);
    GOOD(UA_String_copy(&server.binding.applicationUri, &sc.applicationDescription.applicationUri));

    UA_UserTokenPolicy_init(&anonymousPolicy);
    anonymousPolicy.policyId = UA_STRING("pqc-session-anonymous");
    anonymousPolicy.tokenType = UA_USERTOKENTYPE_ANONYMOUS;
    UA_EndpointDescription_init(&advertisements[0]);
    advertisements[0].endpointUrl = url;
    advertisements[0].server.applicationType = UA_APPLICATIONTYPE_SERVER;
    advertisements[0].server.applicationUri = server.binding.applicationUri;
    advertisements[0].serverCertificate = server.binding.certificate;
    advertisements[0].securityMode = UA_MESSAGESECURITYMODE_SIGNANDENCRYPT;
    advertisements[0].securityPolicyUri = UA_STRING(UA_PQC_ISSUE_POLICY_URI);
    advertisements[0].transportProfileUri = transport;
    advertisements[0].userIdentityTokensSize = 1;
    advertisements[0].userIdentityTokens = &anonymousPolicy;
    advertisements[1] = advertisements[0];
    advertisements[1].securityMode = UA_MESSAGESECURITYMODE_NONE;
    advertisements[1].securityPolicyUri = UA_STRING("http://opcfoundation.org/UA/SecurityPolicy#None");
    advertisements[2] = advertisements[1];
    advertisements[2].transportProfileUri = UA_STRING("urn:other-transport");

    UA_TrustListDataType_init(&clientTrust);
    clientTrust.specifiedLists = UA_TRUSTLISTMASKS_TRUSTEDCERTIFICATES;
    clientTrust.trustedCertificates = &server.binding.certificate;
    clientTrust.trustedCertificatesSize = 1;
    UA_TrustListDataType_init(&serverTrust);
    serverTrust.specifiedLists = UA_TRUSTLISTMASKS_TRUSTEDCERTIFICATES;
    serverTrust.trustedCertificates = &client.binding.certificate;
    serverTrust.trustedCertificatesSize = 1;
}

static void
teardown(void) {
    UA_ClientConfig_clear(&cc);
    UA_ServerConfig_clear(&sc);
    clearIdentity(&client);
    clearIdentity(&server);
}

static UA_StatusCode
configureClient(size_t count, const UA_EndpointDescription *endpoints,
                const UA_ByteString *key) {
    return UA_ClientConfig_setPqcSessionEndpoint(&cc, &url, count, endpoints, &client.binding,
        &client.signingPrivateKey, key, &server.binding, &clientTrust);
}

static UA_StatusCode
configureServer(const UA_ByteString *key) {
    return UA_ServerConfig_addPqcSessionEndpoint(&sc, &server.binding, &server.signingPrivateKey,
                                                key, &client.binding, &serverTrust);
}

static void
checkProof(UA_SecureChannel *signer, UA_SecureChannel *receiver) {
    UA_Byte bytes[32], other[32];
    UA_ByteString nonce = {sizeof(bytes), bytes};
    UA_ByteString wrongNonce = {sizeof(other), other};
    GOOD(receiver->securityPolicy->generatePqcSessionNonce(receiver->securityPolicy, &nonce));
    GOOD(receiver->securityPolicy->generatePqcSessionNonce(receiver->securityPolicy, &wrongNonce));
    ck_assert(!UA_ByteString_equal(&nonce, &wrongNonce));

    UA_SignatureData proof;
    UA_SignatureData_init(&proof);
    GOOD(UA_SecureChannel_signPqcSession(signer, &nonce, &proof));
    ck_assert_uint_eq(proof.signature.length, 64);
    ck_assert(UA_String_equal(&proof.algorithm, &signatureUri));
    GOOD(UA_SecureChannel_verifyPqcSession(receiver, &nonce, &proof));
    ck_assert_uint_eq(UA_SecureChannel_verifyPqcSession(receiver, &wrongNonce, &proof),
                      UA_STATUSCODE_BADAPPLICATIONSIGNATUREINVALID);
    ck_assert_uint_eq(UA_SecureChannel_verifyPqcSession(signer, &nonce, &proof),
                      UA_STATUSCODE_BADAPPLICATIONSIGNATUREINVALID);

    UA_String saved = proof.algorithm;
    proof.algorithm = UA_STRING("urn:open62541-pqc:ML-DSA-65");
    ck_assert_uint_eq(UA_SecureChannel_verifyPqcSession(receiver, &nonce, &proof),
                      UA_STATUSCODE_BADAPPLICATIONSIGNATUREINVALID);
    proof.algorithm = saved;
    UA_SignatureData_clear(&proof);
}

START_TEST(proves_both_certificate_keys) {
    GOOD(configureServer(&server.certificatePrivateKey));
    GOOD(configureClient(3, advertisements, &client.certificatePrivateKey));
    UA_SecureChannel clientChannel, serverChannel;
    UA_SecureChannel_init(&clientChannel);
    UA_SecureChannel_init(&serverChannel);
    GOOD(UA_SecureChannel_setSecurityPolicy(&clientChannel,
        &cc.securityPolicies[cc.securityPoliciesSize - 1], &server.binding.certificate));
    GOOD(UA_SecureChannel_setSecurityPolicy(&serverChannel,
        &sc.securityPolicies[sc.securityPoliciesSize - 1], &client.binding.certificate));
    checkProof(&serverChannel, &clientChannel);
    checkProof(&clientChannel, &serverChannel);
    UA_SecureChannel_clear(&serverChannel);
    UA_SecureChannel_clear(&clientChannel);
}
END_TEST

START_TEST(rejects_missing_or_mismatched_certificate_key) {
    ck_assert_uint_ne(configureClient(3, advertisements, NULL), UA_STATUSCODE_GOOD);
    ck_assert_uint_ne(configureServer(NULL), UA_STATUSCODE_GOOD);
    ck_assert_uint_ne(configureClient(3, advertisements, &server.certificatePrivateKey), UA_STATUSCODE_GOOD);
    ck_assert_uint_ne(configureServer(&client.certificatePrivateKey), UA_STATUSCODE_GOOD);
    ck_assert_uint_ne(configureClient(3, advertisements, &client.signingPrivateKey), UA_STATUSCODE_GOOD);
    GOOD(configureClient(3, advertisements, &client.certificatePrivateKey));
    GOOD(configureServer(&server.certificatePrivateKey));
}
END_TEST

START_TEST(requires_matching_advertisement) {
    ck_assert_uint_ne(configureClient(2, advertisements + 1, &client.certificatePrivateKey),
                      UA_STATUSCODE_GOOD);
    advertisements[0].serverCertificate = client.binding.certificate;
    ck_assert_uint_ne(configureClient(3, advertisements, &client.certificatePrivateKey), UA_STATUSCODE_GOOD);
    advertisements[0].serverCertificate = server.binding.certificate;
    anonymousPolicy.tokenType = UA_USERTOKENTYPE_USERNAME;
    ck_assert_uint_ne(configureClient(3, advertisements, &client.certificatePrivateKey), UA_STATUSCODE_GOOD);
    anonymousPolicy.tokenType = UA_USERTOKENTYPE_ANONYMOUS;
    GOOD(configureClient(3, advertisements, &client.certificatePrivateKey));
}
END_TEST

START_TEST(rechecks_binary_endpoint_list) {
    GOOD(configureClient(3, advertisements, &client.certificatePrivateKey));
    UA_SecurityPolicy *policy = &cc.securityPolicies[cc.securityPoliciesSize - 1];
    UA_EndpointDescription returned[3] = {advertisements[1], advertisements[0], advertisements[2]};
    GOOD(policy->verifyPqcSessionEndpoints(policy, 3, returned));
    GOOD(policy->verifyPqcSessionEndpoints(policy, 2, returned));
    ck_assert_uint_ne(policy->verifyPqcSessionEndpoints(policy, 1, returned), UA_STATUSCODE_GOOD);
    returned[1].securityLevel++;
    ck_assert_uint_ne(policy->verifyPqcSessionEndpoints(policy, 2, returned), UA_STATUSCODE_GOOD);
    returned[1].securityLevel--;
    returned[1].endpointUrl = UA_STRING("opc.tcp://alias.example:48678");
    ck_assert_uint_ne(policy->verifyPqcSessionEndpoints(policy, 2, returned), UA_STATUSCODE_GOOD);
    returned[1].endpointUrl = url;
    returned[2].endpointUrl = UA_STRING("opc.https://different.example");
    GOOD(policy->verifyPqcSessionEndpoints(policy, 3, returned));
    anonymousPolicy.tokenType = UA_USERTOKENTYPE_USERNAME;
    ck_assert_uint_ne(policy->verifyPqcSessionEndpoints(policy, 2, returned), UA_STATUSCODE_GOOD);
    anonymousPolicy.tokenType = UA_USERTOKENTYPE_ANONYMOUS;
    anonymousPolicy.policyId = UA_STRING("changed-after-discovery");
    ck_assert_uint_ne(policy->verifyPqcSessionEndpoints(policy, 2, returned), UA_STATUSCODE_GOOD);
}
END_TEST

START_TEST(rejects_unbound_session_application_uri) {
    GOOD(configureServer(&server.certificatePrivateKey));
    sc.allowAllCertificateUris = UA_RULEHANDLING_ACCEPT;
    UA_NodeId groupId = UA_NS0ID(SERVERCONFIGURATION_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP);
    GOOD(UA_CertificateGroup_Memorystore(&sc.secureChannelPKI, &groupId, &serverTrust,
                                         sc.logging, NULL));
    UA_Server *instance = UA_Server_newWithConfig(&sc);
    ck_assert_ptr_nonnull(instance);

    UA_SecureChannel channel;
    UA_SecureChannel_init(&channel);
    UA_ServerConfig *config = UA_Server_getConfig(instance);
    GOOD(UA_SecureChannel_setSecurityPolicy(&channel,
        &config->securityPolicies[config->securityPoliciesSize - 1],
        &client.binding.certificate));
    channel.state = UA_SECURECHANNELSTATE_OPEN;

    UA_CreateSessionRequest request;
    UA_CreateSessionRequest_init(&request);
    request.clientDescription.applicationType = UA_APPLICATIONTYPE_CLIENT;
    request.clientDescription.applicationUri = UA_STRING("urn:pitant:unbound-client");
    request.clientCertificate = client.binding.certificate;
    request.endpointUrl = url;
    request.requestedSessionTimeout = 1000;
    UA_Byte nonce[32];
    request.clientNonce = (UA_ByteString){sizeof(nonce), nonce};
    GOOD(channel.securityPolicy->generatePqcSessionNonce(channel.securityPolicy,
                                                         &request.clientNonce));

    UA_CreateSessionResponse response;
    UA_CreateSessionResponse_init(&response);
    lockServer(instance);
    Service_CreateSession(instance, &channel, &request, &response);
    unlockServer(instance);
    ck_assert_uint_eq(response.responseHeader.serviceResult,
                      UA_STATUSCODE_BADCERTIFICATEURIINVALID);
    ck_assert_uint_eq(instance->sessionCount, 0);

    UA_CreateSessionResponse_clear(&response);
    UA_SecureChannel_clear(&channel);
    GOOD(UA_Server_delete(instance));
}
END_TEST

static void
checkPqcAdvertisement(UA_Server *instance, const UA_UserTokenPolicy *expected) {
    UA_EndpointDescription *endpoints = NULL;
    size_t endpointsSize = 0;
    lockServer(instance);
    GOOD(setCurrentEndpointsArray(instance, url, NULL, 0,
                                  &endpoints, &endpointsSize));
    unlockServer(instance);

    size_t pqcEndpoints = 0;
    for(size_t i = 0; i < endpointsSize; i++) {
        UA_EndpointDescription *ep = &endpoints[i];
        if(!UA_String_equal(&ep->securityPolicyUri, &advertisements[0].securityPolicyUri))
            continue;
        ck_assert_ptr_nonnull(expected);
        ck_assert_uint_eq(ep->userIdentityTokensSize, 1);
        ck_assert(UA_UserTokenPolicy_equal(ep->userIdentityTokens, expected));
        pqcEndpoints++;
    }
    ck_assert_uint_eq(pqcEndpoints, expected ? 1 : 0);
    UA_Array_delete(endpoints, endpointsSize, &UA_TYPES[UA_TYPES_ENDPOINTDESCRIPTION]);
}

START_TEST(respects_server_anonymous_policy_configuration) {
    GOOD(configureServer(&server.certificatePrivateKey));
    UA_Server *instance = UA_Server_newWithConfig(&sc);
    ck_assert_ptr_nonnull(instance);
    UA_ServerConfig *config = UA_Server_getConfig(instance);
    UA_EndpointDescription *ep = &config->endpoints[config->endpointsSize - 1];
    checkPqcAdvertisement(instance, &anonymousPolicy);

    UA_UserTokenPolicy custom = anonymousPolicy;
    custom.policyId = UA_STRING("site-anonymous");
    GOOD(UA_Array_appendCopy((void**)&ep->userIdentityTokens, &ep->userIdentityTokensSize,
                             &custom, &UA_TYPES[UA_TYPES_USERTOKENPOLICY]));
    checkPqcAdvertisement(instance, &custom);
    custom.securityPolicyUri = ep->securityPolicyUri;
    UA_UserTokenPolicy *policy = ep->userIdentityTokens;
    GOOD(UA_String_copy(&custom.securityPolicyUri, &policy->securityPolicyUri));
    checkPqcAdvertisement(instance, &custom);

    UA_String_clear(&policy->securityPolicyUri);
    UA_String unsupportedUri = UA_STRING("urn:unsupported-policy");
    GOOD(UA_String_copy(&unsupportedUri, &policy->securityPolicyUri));
    checkPqcAdvertisement(instance, NULL);
    UA_String_clear(&policy->securityPolicyUri);

    policy->tokenType = UA_USERTOKENTYPE_USERNAME;
    checkPqcAdvertisement(instance, NULL);
    policy->tokenType = UA_USERTOKENTYPE_ANONYMOUS;
    UA_String_clear(&policy->policyId);
    checkPqcAdvertisement(instance, NULL);
    GOOD(UA_String_copy(&custom.policyId, &policy->policyId));
    GOOD(UA_Array_appendCopy((void**)&ep->userIdentityTokens, &ep->userIdentityTokensSize,
                             &custom, &UA_TYPES[UA_TYPES_USERTOKENPOLICY]));
    checkPqcAdvertisement(instance, NULL);

    GOOD(UA_Array_resize((void**)&ep->userIdentityTokens, &ep->userIdentityTokensSize,
                         1, &UA_TYPES[UA_TYPES_USERTOKENPOLICY]));
    custom.securityPolicyUri = UA_STRING_NULL;
    checkPqcAdvertisement(instance, &custom);
    GOOD(UA_AccessControl_default(config, false, &UA_SECURITY_POLICY_NONE_URI, 0, NULL));
    checkPqcAdvertisement(instance, NULL);
    GOOD(UA_Server_delete(instance));
}
END_TEST

START_TEST(activates_session_with_configured_anonymous_policy) {
    GOOD(configureServer(&server.certificatePrivateKey));
    UA_NodeId groupId = UA_NS0ID(SERVERCONFIGURATION_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP);
    GOOD(UA_CertificateGroup_Memorystore(&sc.secureChannelPKI, &groupId, &serverTrust,
                                         sc.logging, NULL));

    UA_UserTokenPolicy custom = anonymousPolicy;
    custom.policyId = UA_STRING("site-anonymous");
    custom.securityPolicyUri = advertisements[0].securityPolicyUri;
    UA_EndpointDescription *ep = &sc.endpoints[sc.endpointsSize - 1];
    GOOD(UA_Array_appendCopy((void**)&ep->userIdentityTokens, &ep->userIdentityTokensSize,
                             &custom, &UA_TYPES[UA_TYPES_USERTOKENPOLICY]));
    UA_Server *instance = UA_Server_newWithConfig(&sc);
    ck_assert_ptr_nonnull(instance);

    advertisements[0].userIdentityTokens = &custom;
    GOOD(configureClient(3, advertisements, &client.certificatePrivateKey));
    UA_SecureChannel clientChannel, serverChannel;
    UA_SecureChannel_init(&clientChannel);
    UA_SecureChannel_init(&serverChannel);
    UA_ServerConfig *config = UA_Server_getConfig(instance);
    GOOD(UA_SecureChannel_setSecurityPolicy(&serverChannel,
        &config->securityPolicies[config->securityPoliciesSize - 1],
        &client.binding.certificate));
    GOOD(UA_SecureChannel_setSecurityPolicy(&clientChannel,
        &cc.securityPolicies[cc.securityPoliciesSize - 1], &server.binding.certificate));
    serverChannel.state = UA_SECURECHANNELSTATE_OPEN;
    serverChannel.securityMode = UA_MESSAGESECURITYMODE_SIGNANDENCRYPT;

    UA_CreateSessionRequest create;
    UA_CreateSessionRequest_init(&create);
    create.clientDescription = cc.clientDescription;
    create.clientCertificate = client.binding.certificate;
    create.endpointUrl = url;
    UA_Byte nonce[32];
    create.clientNonce = (UA_ByteString){sizeof(nonce), nonce};
    GOOD(clientChannel.securityPolicy->generatePqcSessionNonce(clientChannel.securityPolicy,
                                                               &create.clientNonce));
    UA_CreateSessionResponse created;
    UA_CreateSessionResponse_init(&created);
    lockServer(instance);
    Service_CreateSession(instance, &serverChannel, &create, &created);
    unlockServer(instance);
    GOOD(created.responseHeader.serviceResult);
    GOOD(UA_SecureChannel_verifyPqcSession(&clientChannel, &create.clientNonce,
                                          &created.serverSignature));

    UA_ActivateSessionRequest activate;
    UA_ActivateSessionRequest_init(&activate);
    activate.requestHeader.authenticationToken = created.authenticationToken;
    UA_AnonymousIdentityToken token = {custom.policyId};
    UA_ExtensionObject_setValueNoDelete(&activate.userIdentityToken, &token,
                                        &UA_TYPES[UA_TYPES_ANONYMOUSIDENTITYTOKEN]);
    GOOD(UA_SecureChannel_signPqcSession(&clientChannel, &created.serverNonce,
                                        &activate.clientSignature));
    UA_ActivateSessionResponse activated;
    UA_ActivateSessionResponse_init(&activated);
    lockServer(instance);
    Service_ActivateSession(instance, &serverChannel, &activate, &activated);
    unlockServer(instance);
    GOOD(activated.responseHeader.serviceResult);

    UA_CloseSessionRequest close;
    UA_CloseSessionRequest_init(&close);
    close.requestHeader.authenticationToken = created.authenticationToken;
    close.deleteSubscriptions = true;
    UA_CloseSessionResponse closed;
    UA_CloseSessionResponse_init(&closed);
    lockServer(instance);
    Service_CloseSession(instance, &serverChannel, &close, &closed);
    unlockServer(instance);
    GOOD(closed.responseHeader.serviceResult);

    UA_CloseSessionResponse_clear(&closed);
    UA_ActivateSessionResponse_clear(&activated);
    UA_ActivateSessionRequest_clear(&activate);
    UA_CreateSessionResponse_clear(&created);
    UA_SecureChannel_clear(&serverChannel);
    UA_SecureChannel_clear(&clientChannel);
    GOOD(UA_Server_delete(instance));
}
END_TEST

START_TEST(none_endpoint_requires_static_rsa_for_password_encryption) {
    GOOD(configureServer(&server.certificatePrivateKey));
    sc.allowNonePolicyPassword = false;
    const UA_UsernamePasswordLogin login = {
        UA_STRING_STATIC("test-user"), UA_STRING_STATIC("test-password")
    };
    GOOD(UA_AccessControl_default(&sc, true, &UA_SECURITY_POLICY_NONE_URI, 1, &login));
    UA_Server *instance = UA_Server_newWithConfig(&sc);
    ck_assert_ptr_nonnull(instance);
    UA_EndpointDescription *endpoints = NULL;
    size_t endpointsSize = 0;
    lockServer(instance);
    ck_assert_ptr_null(getDefaultEncryptedSecurityPolicy(instance, UA_SECURITYPOLICYTYPE_NONE));
    GOOD(setCurrentEndpointsArray(instance, url, NULL, 0, &endpoints, &endpointsSize));
    unlockServer(instance);
    ck_assert_uint_eq(endpointsSize, 2);
    for(size_t i = 0; i < endpointsSize; i++) {
        ck_assert_uint_eq(endpoints[i].userIdentityTokensSize, 1);
        ck_assert_uint_eq(endpoints[i].userIdentityTokens[0].tokenType,
                          UA_USERTOKENTYPE_ANONYMOUS);
    }
    UA_Array_delete(endpoints, endpointsSize, &UA_TYPES[UA_TYPES_ENDPOINTDESCRIPTION]);
    GOOD(UA_Server_delete(instance));
}
END_TEST

int
main(void) {
    Suite *suite = suite_create("PQC application certificate Session proofs");
    TCase *tests = tcase_create("Session credentials");
    tcase_add_checked_fixture(tests, setup, teardown);
    tcase_add_test(tests, proves_both_certificate_keys);
    tcase_add_test(tests, rejects_missing_or_mismatched_certificate_key);
    tcase_add_test(tests, requires_matching_advertisement);
    tcase_add_test(tests, rechecks_binary_endpoint_list);
    tcase_add_test(tests, rejects_unbound_session_application_uri);
    tcase_add_test(tests, respects_server_anonymous_policy_configuration);
    tcase_add_test(tests, activates_session_with_configured_anonymous_policy);
    tcase_add_test(tests, none_endpoint_requires_static_rsa_for_password_encryption);
    suite_add_tcase(suite, tests);
    SRunner *runner = srunner_create(suite);
    srunner_run_all(runner, CK_NORMAL);
    int failed = srunner_ntests_failed(runner);
    srunner_free(runner);
    return failed ? EXIT_FAILURE : EXIT_SUCCESS;
}
