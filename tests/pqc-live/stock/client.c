/* SPDX-License-Identifier: MPL-2.0 */
#include <open62541/client_config_default.h>
#include <open62541/client_highlevel.h>
#include "probe.h"

/* This translation unit must be compilable with the unmodified upstream SDK. */
#ifdef UA_ENABLE_EXPERIMENTAL_PQC_KEM
#error "The stock compatibility probe requires the upstream headers"
#endif

int main(int argc, char **argv) {
    if(argc != 2)
        return EXIT_FAILURE;
    UA_String classical = UA_STRING(CLASSICAL_POLICY);
    UA_String pq = UA_STRING("urn:open62541-pqc:SecurityPolicy#ML-KEM-768-ML-DSA-65-AES-256-GCM-Rollover-v2");
    UA_Client *discovery = UA_Client_new();
    size_t count = 0;
    UA_EndpointDescription *items = NULL;
    check(UA_Client_getEndpoints(discovery, argv[1], &count, &items), "GetEndpoints");
    UA_Boolean sawPq = false, sawClassical = false;
    for(size_t i = 0; i < count; ++i) {
        if(items[i].securityMode == UA_MESSAGESECURITYMODE_SIGNANDENCRYPT) {
            sawPq |= UA_String_equal(&items[i].securityPolicyUri, &pq);
            sawClassical |= UA_String_equal(&items[i].securityPolicyUri, &classical);
        } else if(UA_String_equal(&items[i].securityPolicyUri, &pq)) {
            fprintf(stderr, "Experimental policy advertised with an unexpected mode\n");
            return EXIT_FAILURE;
        }
    }
    UA_Array_delete(items, count, &UA_TYPES[UA_TYPES_ENDPOINTDESCRIPTION]);
    UA_Client_delete(discovery);
    if(!sawPq || !sawClassical) {
        fprintf(stderr, "Missing SignAndEncrypt endpoint (classical=%d PQ=%d)\n", sawClassical, sawPq);
        return EXIT_FAILURE;
    }

    UA_Client *client = UA_Client_new();
    UA_ClientConfig *cfg = UA_Client_getConfig(client);
    UA_ByteString own = readFixture("client.der"), key = readFixture("client.ec");
    UA_ByteString peer = readFixture("server.der");
    check(UA_ClientConfig_setDefaultEncryption(cfg, own, key, &peer, 1, NULL, 0), "client crypto");
    UA_ByteString_clear(&own);
    UA_ByteString_clear(&key);
    UA_ByteString_clear(&peer);
    UA_String_clear(&cfg->clientDescription.applicationUri);
    cfg->clientDescription.applicationUri = UA_STRING_ALLOC(CLIENT_URI);
    cfg->securityMode = UA_MESSAGESECURITYMODE_SIGNANDENCRYPT;
    cfg->securityPolicyUri = UA_STRING_ALLOC(CLASSICAL_POLICY);
    check(UA_Client_connect(client, argv[1]), "connect stock client");
    UA_String active = UA_STRING_NULL;
    UA_MessageSecurityMode mode = UA_MESSAGESECURITYMODE_INVALID;
    check(UA_Client_getConnectionAttribute_scalar(client, UA_QUALIFIEDNAME(0, "securityPolicyUri"),
              &UA_TYPES[UA_TYPES_STRING], &active), "negotiated policy");
    check(UA_Client_getConnectionAttribute_scalar(client, UA_QUALIFIEDNAME(0, "securityMode"),
              &UA_TYPES[UA_TYPES_MESSAGESECURITYMODE], &mode), "negotiated mode");
    if(!UA_String_equal(&active, &classical) || mode != UA_MESSAGESECURITYMODE_SIGNANDENCRYPT)
        return EXIT_FAILURE;
    UA_Variant value;
    UA_Variant_init(&value);
    check(UA_Client_readValueAttribute(client, UA_NODEID_NUMERIC(0, UA_NS0ID_SERVER_SERVERSTATUS_STATE),
                                       &value), "Read ServerStatus.State");
    if(!UA_Variant_hasScalarType(&value, &UA_TYPES[UA_TYPES_INT32]) ||
       *(UA_Int32 *)value.data != UA_SERVERSTATE_RUNNING)
        return EXIT_FAILURE;
    UA_Variant_clear(&value);
    UA_Client_disconnect(client);
    UA_Client_delete(client);
    puts("PASS: stock client discovered both policies, used ECC_nistP256_AesGcm SignAndEncrypt and read Running");
    return EXIT_SUCCESS;
}
