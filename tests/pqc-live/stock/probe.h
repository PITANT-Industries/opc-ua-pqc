/* SPDX-License-Identifier: MPL-2.0 */
#include <open62541/types.h>
#include <stdio.h>
#include <stdlib.h>

#define SERVER_URI "urn:pitant:stock-test:server"
#define CLIENT_URI "urn:pitant:stock-test:client"
#define CLASSICAL_POLICY "http://opcfoundation.org/UA/SecurityPolicy#ECC_nistP256_AesGcm"

static void
check(UA_StatusCode code, const char *stage) {
    if(code != UA_STATUSCODE_GOOD) {
        fprintf(stderr, "%s: %s\n", stage, UA_StatusCode_name(code));
        exit(EXIT_FAILURE);
    }
}

static UA_ByteString
readFixture(const char *path) {
    FILE *f = fopen(path, "rb");
    if(!f || fseek(f, 0, SEEK_END) != 0)
        exit(EXIT_FAILURE);
    long len = ftell(f);
    if(len <= 0 || fseek(f, 0, SEEK_SET) != 0)
        exit(EXIT_FAILURE);
    UA_ByteString out = UA_BYTESTRING_NULL;
    check(UA_ByteString_allocBuffer(&out, (size_t)len), path);
    if(fread(out.data, 1, out.length, f) != out.length)
        exit(EXIT_FAILURE);
    fclose(f);
    return out;
}
