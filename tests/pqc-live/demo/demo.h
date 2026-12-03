/* SPDX-License-Identifier: MPL-2.0 */
#ifndef OPC_UA_PQC_SESSION_DEMO_H_
#define OPC_UA_PQC_SESSION_DEMO_H_

#include "../stock/probe.h"
#include <errno.h>
#include <string.h>
#if defined(__unix__) || defined(__APPLE__)
#include <sys/resource.h>
#endif

static UA_UInt32
parseUnsigned(const char *value, UA_UInt32 min, UA_UInt32 max) {
    char *end = NULL;
    errno = 0;
    unsigned long n = strtoul(value, &end, 10);
    if(errno || !*value || *end || n < min || n > max) {
        fputs("Invalid numeric demo argument\n", stderr);
        exit(EXIT_FAILURE);
    }
    return (UA_UInt32)n;
}

static void
endpointUrl(char url[32], UA_UInt32 port) {
    snprintf(url, 32, "opc.tcp://127.0.0.1:%u", (unsigned)port);
}

static UA_UInt64
peakRssBytes(void) {
#if defined(__unix__) || defined(__APPLE__)
    struct rusage usage;
    if(getrusage(RUSAGE_SELF, &usage) == 0) {
#ifdef __APPLE__
        return (UA_UInt64)usage.ru_maxrss;
#else
        return (UA_UInt64)usage.ru_maxrss * 1024;
#endif
    }
#endif
    return 0;
}

#ifdef UA_ENABLE_EXPERIMENTAL_PQC_KEM
#include <open62541/plugin/securitypolicy_pqc.h>

static UA_PqcApplicationBinding
binding(UA_Boolean server, UA_ByteString cert) {
    UA_PqcApplicationBinding result;
    memset(&result, 0, sizeof(result));
    result.role = server ? UA_APPLICATIONTYPE_SERVER : UA_APPLICATIONTYPE_CLIENT;
    result.certificate = cert;
    result.applicationUri = server ? UA_STRING(SERVER_URI) : UA_STRING(CLIENT_URI);
    result.signingPublicKey = readFixture(server ? "server.raw" : "client.raw");
    if(server)
        result.hostname = UA_STRING("127.0.0.1");
    UA_DateTime now = UA_DateTime_now();
    result.validFrom = now - 60 * UA_DATETIME_SEC;
    result.validUntil = now + 3600 * UA_DATETIME_SEC;
    return result;
}

static UA_TrustListDataType
trustPeer(UA_ByteString *cert) {
    UA_TrustListDataType trust;
    UA_TrustListDataType_init(&trust);
    trust.specifiedLists = UA_TRUSTLISTMASKS_ALL;
    trust.trustedCertificates = cert;
    trust.trustedCertificatesSize = 1;
    return trust;
}
#endif
#endif /* OPC_UA_PQC_SESSION_DEMO_H_ */
