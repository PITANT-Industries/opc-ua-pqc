/* SPDX-License-Identifier: MPL-2.0 */

#include <open62541/transport_generated.h>
#include <open62541/types_generated.h>
#include "ua_types_encoding_binary.h"
#include "../../examples/common.h"
#include <check.h>
#include <stdlib.h>

/* Use the same binary types used by the stack to dispatch a service. Each
 * decoded service must encode back to the exact bytes in the public fixture. */
static void
decodeService(const UA_ByteString *wire, size_t *offset,
              const UA_DataType *type, void *service) {
    UA_NodeId typeId;
    ck_assert_uint_eq(UA_decodeBinaryInternal(wire, offset, &typeId,
                                             &UA_TYPES[UA_TYPES_NODEID], NULL),
                      UA_STATUSCODE_GOOD);
    ck_assert(UA_NodeId_equal(&typeId, &type->binaryEncodingId));
    UA_NodeId_clear(&typeId);
    size_t start = *offset;
    ck_assert_uint_eq(UA_decodeBinaryInternal(wire, offset, service, type, NULL),
                      UA_STATUSCODE_GOOD);
    UA_ByteString encoded = UA_BYTESTRING_NULL;
    ck_assert_uint_eq(UA_encodeBinary(service, type, &encoded, NULL), UA_STATUSCODE_GOOD);
    UA_ByteString original = {*offset - start, wire->data + start};
    ck_assert(UA_ByteString_equal(&encoded, &original));
    UA_ByteString_clear(&encoded);
}

static void
decodeOpening(const char *path, UA_UInt32 channelId,
              const UA_DataType *type, void *service) {
    UA_ByteString wire = loadFile(path);
    ck_assert_msg(wire.length > 3309 + 1, "Missing or incomplete OPN fixture: %s", path);
    size_t offset = 0;
    UA_TcpMessageHeader tcp;
    ck_assert_uint_eq(UA_decodeBinaryInternal(&wire, &offset, &tcp,
                         &UA_TRANSPORT[UA_TRANSPORT_TCPMESSAGEHEADER], NULL), UA_STATUSCODE_GOOD);
    ck_assert_uint_eq(tcp.messageTypeAndChunkType, UA_MESSAGETYPE_OPN | UA_CHUNKTYPE_FINAL);
    ck_assert_uint_eq(tcp.messageSize, wire.length);
    UA_UInt32 channel;
    ck_assert_uint_eq(UA_decodeBinaryInternal(&wire, &offset, &channel,
                         &UA_TYPES[UA_TYPES_UINT32], NULL), UA_STATUSCODE_GOOD);
    ck_assert_uint_eq(channel, channelId);
    UA_AsymmetricAlgorithmSecurityHeader header;
    ck_assert_uint_eq(UA_decodeBinaryInternal(&wire, &offset, &header,
                         &UA_TRANSPORT[UA_TRANSPORT_ASYMMETRICALGORITHMSECURITYHEADER],
                         NULL), UA_STATUSCODE_GOOD);
    UA_String policy = UA_STRING("urn:open62541-pqc:SecurityPolicy#"
                                 "ML-KEM-768-ML-DSA-65-AES-256-GCM-Rollover-v2");
    ck_assert(UA_String_equal(&header.securityPolicyUri, &policy));
    ck_assert(header.senderCertificate.length > 0);
    ck_assert_uint_eq(header.receiverCertificateThumbprint.length, 20);
    UA_AsymmetricAlgorithmSecurityHeader_clear(&header);
    UA_SequenceHeader sequence;
    ck_assert_uint_eq(UA_decodeBinaryInternal(&wire, &offset, &sequence,
                         &UA_TRANSPORT[UA_TRANSPORT_SEQUENCEHEADER], NULL), UA_STATUSCODE_GOOD);
    ck_assert_uint_eq(sequence.sequenceNumber, 1);
    ck_assert_uint_eq(sequence.requestId, 1);
    decodeService(&wire, &offset, type, service);
    /* One signed zero padding-size octet followed by the ML-DSA-65 signature. */
    ck_assert_uint_eq(wire.length - offset, 1 + 3309);
    ck_assert_uint_eq(wire.data[offset], 0);
    UA_ByteString_clear(&wire);
}

START_TEST(issueRequest) {
    UA_OpenSecureChannelRequest request;
    decodeOpening(PQC_FIXTURES_DIR "opening/issue-request.bin", 0,
                  &UA_TYPES[UA_TYPES_OPENSECURECHANNELREQUEST], &request);
    ck_assert_uint_eq(request.requestHeader.requestHandle, 1);
    ck_assert_uint_eq(request.clientProtocolVersion, 0);
    ck_assert_uint_eq(request.requestType, UA_SECURITYTOKENREQUESTTYPE_ISSUE);
    ck_assert_uint_eq(request.securityMode, UA_MESSAGESECURITYMODE_SIGNANDENCRYPT);
    ck_assert_uint_eq(request.clientNonce.length, 1184);
    ck_assert_uint_eq(request.requestedLifetime, 600000);
    UA_OpenSecureChannelRequest_clear(&request);
} END_TEST

START_TEST(issueResponse) {
    UA_OpenSecureChannelResponse response;
    decodeOpening(PQC_FIXTURES_DIR "opening/issue-response.bin", 0x11223344,
                  &UA_TYPES[UA_TYPES_OPENSECURECHANNELRESPONSE], &response);
    ck_assert_uint_eq(response.responseHeader.requestHandle, 1);
    ck_assert_uint_eq(response.responseHeader.serviceResult, UA_STATUSCODE_GOOD);
    ck_assert_uint_eq(response.serverProtocolVersion, 0);
    ck_assert_uint_eq(response.securityToken.channelId, 0x11223344);
    ck_assert_uint_eq(response.securityToken.tokenId, 0x55667788);
    ck_assert_uint_eq(response.securityToken.revisedLifetime, 600000);
    ck_assert_uint_eq(response.serverNonce.length, 1184);
    UA_OpenSecureChannelResponse_clear(&response);
} END_TEST

START_TEST(firstGetEndpoints) {
    UA_ByteString body = loadFile(PQC_FIXTURES_DIR "traffic/first-get-endpoints-body.bin");
    ck_assert(body.length > 0);
    size_t offset = 0;
    UA_GetEndpointsRequest request;
    decodeService(&body, &offset, &UA_TYPES[UA_TYPES_GETENDPOINTSREQUEST], &request);
    ck_assert_uint_eq(offset, body.length);
    ck_assert_uint_eq(request.requestHeader.requestHandle, 2);
    ck_assert(UA_NodeId_isNull(&request.requestHeader.authenticationToken));
    ck_assert_uint_eq(request.requestHeader.timeoutHint, 5000);
    UA_String url = UA_STRING("opc.tcp://localhost:4840");
    ck_assert(UA_String_equal(&request.endpointUrl, &url));
    ck_assert_uint_eq(request.localeIdsSize, 0);
    ck_assert_uint_eq(request.profileUrisSize, 0);
    UA_GetEndpointsRequest_clear(&request);
    UA_ByteString_clear(&body);
} END_TEST

int main(void) {
    Suite *suite = suite_create("Draft -02 binary service fixtures");
    TCase *cases = tcase_create("Native service codec");
    tcase_add_test(cases, issueRequest);
    tcase_add_test(cases, issueResponse);
    tcase_add_test(cases, firstGetEndpoints);
    suite_add_tcase(suite, cases);
    SRunner *runner = srunner_create(suite);
    srunner_run_all(runner, CK_NORMAL);
    int failed = srunner_ntests_failed(runner);
    srunner_free(runner);
    return failed ? EXIT_FAILURE : EXIT_SUCCESS;
}
