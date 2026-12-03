/* SPDX-License-Identifier: MPL-2.0 */
#include <open62541/server_config_default.h>
#include "probe.h"
#include <signal.h>
#include <string.h>

static volatile sig_atomic_t stopping;
static void stop(int sig) { (void)sig; stopping = 1; }

int main(int argc, char **argv) {
    if(argc != 3)
        return EXIT_FAILURE;
    UA_ByteString serverCert = readFixture("server.der"), ec = readFixture("server.ec");
    UA_ByteString clientCert = readFixture("client.der"), dsa = readFixture("server.dsa");
    UA_ServerConfig sc;
    memset(&sc, 0, sizeof(sc));
    check(UA_ServerConfig_setDefaultWithSecurityPolicies(&sc, (UA_UInt16)atoi(argv[2]),
              &serverCert, &ec, &clientCert, 1, NULL, 0, NULL, 0), "server crypto");
    UA_ByteString_clear(&ec);
    UA_Array_delete(sc.serverUrls, sc.serverUrlsSize, &UA_TYPES[UA_TYPES_STRING]);
    sc.serverUrls = UA_String_new();
    if(!sc.serverUrls)
        return EXIT_FAILURE;
    sc.serverUrlsSize = 1;
    sc.serverUrls[0] = UA_STRING_ALLOC(argv[1]);
    UA_String_clear(&sc.applicationDescription.applicationUri);
    sc.applicationDescription.applicationUri = UA_STRING_ALLOC(SERVER_URI);

    UA_PqcApplicationBinding local, peer;
    memset(&local, 0, sizeof(local));
    memset(&peer, 0, sizeof(peer));
    local.role = UA_APPLICATIONTYPE_SERVER;
    local.applicationUri = UA_STRING(SERVER_URI);
    local.hostname = UA_STRING("127.0.0.1");
    local.certificate = serverCert;
    local.signingPublicKey = readFixture("server.raw");
    peer.role = UA_APPLICATIONTYPE_CLIENT;
    peer.applicationUri = UA_STRING(CLIENT_URI);
    peer.certificate = clientCert;
    peer.signingPublicKey = readFixture("client.raw");
    UA_DateTime now = UA_DateTime_now();
    local.validFrom = peer.validFrom = now - UA_DATETIME_SEC;
    local.validUntil = peer.validUntil = now + 3600 * UA_DATETIME_SEC;
    UA_TrustListDataType trust;
    UA_TrustListDataType_init(&trust);
    trust.specifiedLists = UA_TRUSTLISTMASKS_ALL;
    trust.trustedCertificates = &clientCert;
    trust.trustedCertificatesSize = 1;
    check(UA_ServerConfig_addPqcIssueEndpoint(&sc, &local, &dsa, &peer, &trust), "add native PQ policy");
    UA_ByteString_clear(&local.signingPublicKey);
    UA_ByteString_clear(&peer.signingPublicKey);
    UA_ByteString_clear(&dsa);
    UA_ByteString_clear(&serverCert);
    UA_ByteString_clear(&clientCert);

    UA_Server *server = UA_Server_newWithConfig(&sc);
    if(!server)
        return EXIT_FAILURE;
    signal(SIGTERM, stop);
    check(UA_Server_run_startup(server), "server startup");
    FILE *ready = fopen("ready", "w");
    if(!ready)
        return EXIT_FAILURE;
    fclose(ready);
    while(!stopping)
        UA_Server_run_iterate(server, true);
    check(UA_Server_run_shutdown(server), "server shutdown");
    UA_Server_delete(server);
    return EXIT_SUCCESS;
}
