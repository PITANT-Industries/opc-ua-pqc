/* SPDX-License-Identifier: MPL-2.0 */
#include <open62541/client_config_default.h>
#include <open62541/client_highlevel.h>
#include <open62541/client_highlevel_async.h>
#include "client/ua_client_internal.h"
#include "demo.h"

typedef struct {
    UA_DateTime time;
    size_t sent;
    size_t received;
} Measurement;

static size_t bytesSent, bytesReceived;
static Measurement renewalStart;
static UA_Boolean measureRenewal;
static UA_ConnectionManager_connectionCallback realCallback;
static UA_StatusCode (*realOpen)(UA_ConnectionManager *, const UA_KeyValueMap *, void *,
                                 void *, UA_ConnectionManager_connectionCallback);
static UA_StatusCode (*realSend)(UA_ConnectionManager *, uintptr_t, const UA_KeyValueMap *,
                                 UA_ByteString *);

static void
require(UA_Boolean condition, const char *description) {
    if(!condition) {
        fprintf(stderr, "%s\n", description);
        exit(EXIT_FAILURE);
    }
}

static Measurement
measure(void) {
    Measurement result = {UA_DateTime_nowMonotonic(), bytesSent, bytesReceived};
    return result;
}

static Measurement
since(Measurement start) {
    Measurement result = {UA_DateTime_nowMonotonic() - start.time,
                          bytesSent - start.sent, bytesReceived - start.received};
    return result;
}

/* Each probe runs one client at a time. Count TCP payload bytes at the client
 * transport, without capturing or printing the underlying data. */
static void
meterReceive(UA_ConnectionManager *cm, uintptr_t connectionId, void *application,
             void **connectionContext, UA_ConnectionState state, const UA_KeyValueMap *params,
             UA_ByteString data) {
    bytesReceived += data.length;
    realCallback(cm, connectionId, application, connectionContext, state, params, data);
}

static UA_StatusCode
meterOpen(UA_ConnectionManager *cm, const UA_KeyValueMap *params, void *application, void *context,
          UA_ConnectionManager_connectionCallback callback) {
    realCallback = callback;
    return realOpen(cm, params, application, context, meterReceive);
}

static UA_StatusCode
meterSend(UA_ConnectionManager *cm, uintptr_t connectionId,
          const UA_KeyValueMap *params, UA_ByteString *data) {
    if(measureRenewal && !renewalStart.time && data->length >= 4 &&
       memcmp(data->data, "OPNF", 4) == 0)
        renewalStart = measure();

    size_t size = data->length;
    UA_StatusCode result = realSend(cm, connectionId, params, data);
    if(result == UA_STATUSCODE_GOOD)
        bytesSent += size;
    return result;
}

static void
meter(UA_Client *client) {
    const UA_String tcp = UA_STRING("tcp");
    UA_EventLoop *loop = UA_Client_getConfig(client)->eventLoop;
    for(UA_EventSource *source = loop->eventSources; source; source = source->next) {
        if(source->eventSourceType != UA_EVENTSOURCETYPE_CONNECTIONMANAGER)
            continue;
        UA_ConnectionManager *cm = (UA_ConnectionManager *)source;
        if(!UA_String_equal(&cm->protocol, &tcp))
            continue;
        realOpen = cm->openConnection;
        realSend = cm->sendWithConnection;
        cm->openConnection = meterOpen;
        cm->sendWithConnection = meterSend;
        return;
    }
    require(false, "Demo requires a TCP connection manager");
}

static const UA_EndpointDescription *
classicalEndpoint(const UA_String *url, size_t count, const UA_EndpointDescription *items,
                  const UA_ByteString *serverCert) {
    const UA_String policy = UA_STRING(CLASSICAL_POLICY);
    const UA_String serverUri = UA_STRING(SERVER_URI);
    for(size_t i = 0; i < count; ++i) {
        const UA_EndpointDescription *endpoint = &items[i];
        if(UA_String_equal(&policy, &endpoint->securityPolicyUri) &&
           endpoint->securityMode == UA_MESSAGESECURITYMODE_SIGNANDENCRYPT &&
           UA_String_equal(url, &endpoint->endpointUrl) &&
           UA_String_equal(&serverUri, &endpoint->server.applicationUri) &&
           UA_ByteString_equal(serverCert, &endpoint->serverCertificate))
            return endpoint;
    }
    return NULL;
}

static void
activateConfiguration(UA_Client *client, UA_Boolean pqc, const UA_String *url,
                      size_t count, const UA_EndpointDescription *items, UA_UInt32 lifetime) {
    UA_ByteString own = readFixture("client.der");
    UA_ByteString ec = readFixture("client.ec");
    UA_ByteString peer = readFixture("server.der");
    UA_ClientConfig *config = UA_Client_getConfig(client);
    check(UA_ClientConfig_setDefaultEncryption(config, own, ec, &peer, 1, NULL, 0), "configure client");
    UA_String_clear(&config->clientDescription.applicationUri);
    config->clientDescription.applicationUri = UA_STRING_ALLOC(CLIENT_URI);
    config->secureChannelLifeTime = lifetime;
    config->noReconnect = true;

    const UA_EndpointDescription *classical = classicalEndpoint(url, count, items, &peer);
    require(classical != NULL, "GetEndpoints omitted the trusted classical SignAndEncrypt endpoint");
#ifdef UA_ENABLE_EXPERIMENTAL_PQC_KEM
    if(pqc) {
        UA_PqcApplicationBinding local = binding(false, own);
        UA_PqcApplicationBinding remote = binding(true, peer);
        UA_ByteString signer = readFixture("client.dsa");
        UA_TrustListDataType trust = trustPeer(&peer);
        check(UA_ClientConfig_setPqcSessionEndpoint(config, url, count, items, &local, &signer,
                                                    &ec, &remote, &trust), "pin PQ Session endpoint");
        UA_ByteString_clear(&local.signingPublicKey);
        UA_ByteString_clear(&remote.signingPublicKey);
        UA_ByteString_clear(&signer);
    } else
#endif
    {
        require(!pqc, "This client was built for the classical demo only");
        config->securityMode = UA_MESSAGESECURITYMODE_SIGNANDENCRYPT;
        config->securityPolicyUri = UA_STRING_ALLOC(CLASSICAL_POLICY);
        check(UA_EndpointDescription_copy(classical, &config->endpoint), "pin classical endpoint");
    }

    UA_ByteString_clear(&own);
    UA_ByteString_clear(&ec);
    UA_ByteString_clear(&peer);
}

static void
checkActiveSession(UA_Client *client, const UA_String *expectedPolicy) {
    UA_SecureChannelState channel;
    UA_SessionState session;
    UA_StatusCode result;
    UA_Client_getState(client, &channel, &session, &result);
    check(result, "check connection status");
    require(channel == UA_SECURECHANNELSTATE_OPEN && session == UA_SESSIONSTATE_ACTIVATED,
            "Expected an open channel and active Session");
    UA_String activePolicy = UA_STRING_NULL;
    UA_MessageSecurityMode mode = UA_MESSAGESECURITYMODE_INVALID;
    check(UA_Client_getConnectionAttribute_scalar(client, UA_QUALIFIEDNAME(0, "securityPolicyUri"),
          &UA_TYPES[UA_TYPES_STRING], &activePolicy), "verify runtime policy");
    check(UA_Client_getConnectionAttribute_scalar(client, UA_QUALIFIEDNAME(0, "securityMode"),
          &UA_TYPES[UA_TYPES_MESSAGESECURITYMODE], &mode), "verify runtime mode");
    require(UA_String_equal(expectedPolicy, &activePolicy) &&
            mode == UA_MESSAGESECURITYMODE_SIGNANDENCRYPT, "Selected policy or mode changed");
}

static Measurement
readState(UA_Client *client) {
    UA_Variant value;
    UA_Variant_init(&value);
    Measurement start = measure();
    check(UA_Client_readValueAttribute(client, UA_NODEID_NUMERIC(0, UA_NS0ID_SERVER_SERVERSTATUS_STATE),
                                       &value), "Read ServerStatus.State");
    Measurement result = since(start);
    require(UA_Variant_hasScalarType(&value, &UA_TYPES[UA_TYPES_INT32]) &&
            *(UA_Int32 *)value.data == UA_SERVERSTATE_RUNNING, "ServerStatus.State was not Running");
    UA_Variant_clear(&value);
    return result;
}

static Measurement
renewChannel(UA_Client *client, UA_UInt32 oldToken) {
    require(client->channel.securityToken.tokenId == oldToken &&
            client->channel.renewState != UA_SECURECHANNELRENEWSTATE_SENT,
            "Channel renewed before the first Read completed");
    measureRenewal = true;
    UA_DateTime deadline = UA_DateTime_nowMonotonic() + 17 * UA_DATETIME_SEC;
    while(client->channel.securityToken.tokenId == oldToken) {
        require(UA_DateTime_nowMonotonic() < deadline, "Timed out waiting for a renewed channel token");
        /* This API respects the negotiated 75-percent schedule. It returns
         * GOODCALLAGAIN before that point or while a renewal is outstanding. */
        UA_StatusCode result = UA_Client_renewSecureChannel(client);
        if(result != UA_STATUSCODE_GOODCALLAGAIN)
            check(result, "start scheduled channel renewal");
        check(UA_Client_run_iterate(client, 10), "receive scheduled channel renewal");
    }
    measureRenewal = false;
    require(renewalStart.time && client->channel.securityToken.tokenId != 0,
            "Expected a transmitted Renew and a nonzero replacement token");
    return since(renewalStart);
}

static void
printMetric(const char *label, Measurement value) {
    printf(",\"%s\":{\"ms\":%.3f,\"client_to_server\":%zu,\"server_to_client\":%zu}",
           label, (double)value.time / UA_DATETIME_MSEC, value.sent, value.received);
}

int
main(int argc, char **argv) {
    if(argc != 4 && argc != 5) {
        fputs("Usage: demo_client PORT TOKEN_LIFETIME_MS pqc|classical [reject-untrusted]\n", stderr);
        return EXIT_FAILURE;
    }
    UA_Boolean pqc = strcmp(argv[3], "pqc") == 0;
    require(pqc || strcmp(argv[3], "classical") == 0, "Unknown demo protocol");
    UA_Boolean untrusted = argc == 5;
    require(!untrusted || (pqc && strcmp(argv[4], "reject-untrusted") == 0), "Unknown demo scenario");
    char endpoint[32];
    endpointUrl(endpoint, parseUnsigned(argv[1], 1024, 65535));
    const UA_String url = UA_STRING(endpoint);
    UA_UInt32 lifetime = parseUnsigned(argv[2], 500, 15000);

    UA_Client *discovery = UA_Client_new();
    require(discovery != NULL, "Create discovery client");
    meter(discovery);
    size_t count = 0;
    UA_EndpointDescription *items = NULL;
    Measurement start = measure();
    check(UA_Client_getEndpoints(discovery, endpoint, &count, &items), "GetEndpoints");
    Measurement discoveryMetrics = since(start);
    UA_Client_delete(discovery);

    UA_Client *client = UA_Client_new();
    require(client != NULL, "Create Session client");
    activateConfiguration(client, pqc, &url, count, items, lifetime);
    UA_Array_delete(items, count, &UA_TYPES[UA_TYPES_ENDPOINTDESCRIPTION]);
    meter(client);
    start = measure();
    UA_StatusCode status = UA_Client_connect(client, endpoint);
    if(untrusted) {
        UA_SecureChannelState channel;
        UA_SessionState session;
        UA_Client_getState(client, &channel, &session, NULL);
        require(status == UA_STATUSCODE_BADSECURITYCHECKSFAILED &&
                channel != UA_SECURECHANNELSTATE_OPEN && session == UA_SESSIONSTATE_CLOSED,
                "A substituted client application certificate was not rejected by channel security");
        UA_Client_delete(client);
        puts("DEMO_RESULT {\"policy\":\"pqc\",\"untrusted_application_rejected\":true,"
             "\"status\":\"BadSecurityChecksFailed\"}");
        return EXIT_SUCCESS;
    }
    check(status, "open channel and activate Session");
    Measurement connectMetrics = since(start);
    UA_String selectedPolicy = UA_STRING(CLASSICAL_POLICY);
#ifdef UA_ENABLE_EXPERIMENTAL_PQC_KEM
    if(pqc)
        selectedPolicy = UA_STRING(UA_PQC_ISSUE_POLICY_URI);
#endif
    checkActiveSession(client, &selectedPolicy);
    UA_UInt32 channelId = client->channel.securityToken.channelId;
    UA_UInt32 originalToken = client->channel.securityToken.tokenId;
    UA_UInt32 revisedLifetime = client->channel.securityToken.revisedLifetime;
    UA_UInt32 sendBuffer = client->channel.config.sendBufferSize;
    UA_UInt32 receiveBuffer = client->channel.config.recvBufferSize;
    require(channelId != 0 && originalToken != 0 && revisedLifetime == lifetime,
            "Unexpected initial channel/token or negotiated lifetime");

    UA_NodeId session = UA_NODEID_NULL;
    check(UA_NodeId_copy(&client->authenticationToken, &session), "snapshot Session");
    require(!UA_NodeId_isNull(&session), "Activated Session had no authentication token");
    Measurement firstRead = readState(client);
    Measurement renew = renewChannel(client, originalToken);
    UA_UInt32 renewedToken = client->channel.securityToken.tokenId;
    Measurement secondRead = readState(client);
    checkActiveSession(client, &selectedPolicy);
    require(client->channel.securityToken.channelId == channelId &&
            client->channel.securityToken.tokenId == renewedToken &&
            UA_NodeId_equal(&session, &client->authenticationToken),
            "Read after renewal did not use the same channel and Session with the new token");
    UA_NodeId_clear(&session);
    check(UA_Client_disconnect(client), "close Session and channel");
    UA_Client_delete(client);

    printf("DEMO_RESULT {\"policy\":\"%s\",\"state\":\"Running\","
           "\"same_session\":true,\"token_before\":%u,\"token_after\":%u,\"lifetime_ms\":%u,"
           "\"client_send_buffer_bytes\":%u,\"client_receive_buffer_bytes\":%u,"
           "\"client_peak_rss_bytes\":%llu", argv[3], (unsigned)originalToken,
           (unsigned)renewedToken, (unsigned)revisedLifetime, (unsigned)sendBuffer,
           (unsigned)receiveBuffer, (unsigned long long)peakRssBytes());
    printMetric("discovery", discoveryMetrics);
    printMetric("connect", connectMetrics);
    printMetric("read_before", firstRead);
    printMetric("renew", renew);
    printMetric("read_after", secondRead);
    puts("}");
    return EXIT_SUCCESS;
}
