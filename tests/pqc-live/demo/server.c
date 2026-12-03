/* SPDX-License-Identifier: MPL-2.0 */
#include <open62541/server_config_default.h>
#include "demo.h"
#include <signal.h>

static volatile sig_atomic_t stopping;

static void
stop(int signalNumber) {
    (void)signalNumber;
    stopping = 1;
}

int
main(int argc, char **argv) {
    if(argc != 3) {
        fputs("Usage: demo_server PORT TOKEN_LIFETIME_MS\n", stderr);
        return EXIT_FAILURE;
    }
    UA_UInt16 port = (UA_UInt16)parseUnsigned(argv[1], 1024, 65535);
    char url[32];
    endpointUrl(url, port);

    UA_ByteString own = readFixture("server.der");
    UA_ByteString ec = readFixture("server.ec");
    UA_ByteString peer = readFixture("client.der");
    UA_ServerConfig config;
    memset(&config, 0, sizeof(config));
    check(UA_ServerConfig_setDefaultWithSecurityPolicies(&config, port, &own, &ec,
             &peer, 1, NULL, 0, NULL, 0), "configure server");
    config.maxSecurityTokenLifetime = parseUnsigned(argv[2], 500, 15000);
    UA_String_clear(&config.applicationDescription.applicationUri);
    config.applicationDescription.applicationUri = UA_STRING_ALLOC(SERVER_URI);
    UA_Array_delete(config.serverUrls, config.serverUrlsSize, &UA_TYPES[UA_TYPES_STRING]);
    config.serverUrls = UA_String_new();
    if(!config.serverUrls)
        return EXIT_FAILURE;
    config.serverUrlsSize = 1;
    UA_String loopback = UA_STRING(url);
    check(UA_String_copy(&loopback, config.serverUrls), "set loopback listener");

#ifdef UA_ENABLE_EXPERIMENTAL_PQC_KEM
    UA_PqcApplicationBinding local = binding(true, own);
    UA_PqcApplicationBinding remote = binding(false, peer);
    UA_ByteString signer = readFixture("server.dsa");
    UA_TrustListDataType trust = trustPeer(&peer);
    check(UA_ServerConfig_addPqcSessionEndpoint(&config, &local, &signer, &ec, &remote, &trust),
          "register PQ Session endpoint");
    UA_ByteString_clear(&local.signingPublicKey);
    UA_ByteString_clear(&remote.signingPublicKey);
    UA_ByteString_clear(&signer);
#endif
    UA_ByteString_clear(&own);
    UA_ByteString_clear(&ec);
    UA_ByteString_clear(&peer);

    UA_Server *server = UA_Server_newWithConfig(&config);
    if(!server)
        return EXIT_FAILURE;
    signal(SIGTERM, stop);
    signal(SIGINT, stop);
    check(UA_Server_run_startup(server), "start server");
    puts("DEMO_READY");
    fflush(stdout);
    while(!stopping)
        UA_Server_run_iterate(server, true);
    check(UA_Server_run_shutdown(server), "stop server");
    UA_Server_delete(server);
    printf("DEMO_SERVER_RESULT {\"server_peak_rss_bytes\":%llu}\n",
           (unsigned long long)peakRssBytes());
    return EXIT_SUCCESS;
}
