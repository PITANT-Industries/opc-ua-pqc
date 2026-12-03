/* SPDX-License-Identifier: MPL-2.0 */

#include "verify_wire.h"
#include <open62541/transport_generated.h>
#include "ua_types_encoding_binary.h"
#include "../../examples/common.h"
#include <openssl/evp.h>
#include <check.h>

typedef struct {
    UA_AsymmetricAlgorithmSecurityHeader identity;
    UA_SequenceHeader sequence;
    UA_NodeId serviceType;
    UA_OpenSecureChannelRequest request;
    UA_OpenSecureChannelResponse response;
} IssueFrame;

/* Both the recorded reference and the live receive buffer must have the
 * same frame boundaries, even though certificates, keys and IDs vary. */
static void
readIssueFrame(const UA_ByteString *wire, UA_Boolean isResponse, IssueFrame *frame) {
    const size_t signatureSize = 3309;
    ck_assert(wire->length > 1 + signatureSize);
    UA_ByteString signedBytes = {wire->length - signatureSize, wire->data};
    size_t offset = 0;
    UA_TcpMessageHeader tcp;
    ck_assert_uint_eq(UA_decodeBinaryInternal(&signedBytes, &offset, &tcp,
        &UA_TRANSPORT[UA_TRANSPORT_TCPMESSAGEHEADER], NULL), UA_STATUSCODE_GOOD);
    ck_assert_uint_eq(tcp.messageTypeAndChunkType, UA_MESSAGETYPE_OPN | UA_CHUNKTYPE_FINAL);
    ck_assert_uint_eq(tcp.messageSize, wire->length);
    UA_UInt32 channelId = 0;
    ck_assert_uint_eq(UA_decodeBinaryInternal(&signedBytes, &offset, &channelId,
        &UA_TYPES[UA_TYPES_UINT32], NULL), UA_STATUSCODE_GOOD);
    ck_assert_uint_eq(UA_decodeBinaryInternal(&signedBytes, &offset, &frame->identity,
        &UA_TRANSPORT[UA_TRANSPORT_ASYMMETRICALGORITHMSECURITYHEADER], NULL), UA_STATUSCODE_GOOD);
    ck_assert_uint_eq(UA_decodeBinaryInternal(&signedBytes, &offset, &frame->sequence,
        &UA_TRANSPORT[UA_TRANSPORT_SEQUENCEHEADER], NULL), UA_STATUSCODE_GOOD);
    ck_assert_uint_eq(UA_decodeBinaryInternal(&signedBytes, &offset, &frame->serviceType,
        &UA_TYPES[UA_TYPES_NODEID], NULL), UA_STATUSCODE_GOOD);
    if(isResponse) {
        ck_assert_uint_eq(UA_decodeBinaryInternal(&signedBytes, &offset, &frame->response,
            &UA_TYPES[UA_TYPES_OPENSECURECHANNELRESPONSE], NULL), UA_STATUSCODE_GOOD);
        ck_assert_uint_eq(frame->response.securityToken.channelId, channelId);
        ck_assert(channelId != 0 && frame->response.securityToken.tokenId != 0);
    } else {
        ck_assert_uint_eq(channelId, 0);
        ck_assert_uint_eq(UA_decodeBinaryInternal(&signedBytes, &offset, &frame->request,
            &UA_TYPES[UA_TYPES_OPENSECURECHANNELREQUEST], NULL), UA_STATUSCODE_GOOD);
    }
    ck_assert_uint_eq(signedBytes.length, offset + 1);
    ck_assert_uint_eq(signedBytes.data[offset], 0);
}

static void
clearIssueFrame(IssueFrame *frame) {
    UA_AsymmetricAlgorithmSecurityHeader_clear(&frame->identity);
    UA_NodeId_clear(&frame->serviceType);
    UA_OpenSecureChannelRequest_clear(&frame->request);
    UA_OpenSecureChannelResponse_clear(&frame->response);
}

UA_UInt32
assertPqcIssueWire(const UA_ByteString *wire, UA_Boolean response,
                   const UA_PqcApplicationBinding *sender,
                   const UA_PqcApplicationBinding *recipient) {
    UA_ByteString fixture = loadFile(response ?
        PQC_FIXTURES_DIR "opening/issue-response.bin" : PQC_FIXTURES_DIR "opening/issue-request.bin");
    IssueFrame live, reference;
    memset(&live, 0, sizeof(live));
    memset(&reference, 0, sizeof(reference));
    readIssueFrame(&fixture, response, &reference);
    readIssueFrame(wire, response, &live);
    ck_assert(UA_String_equal(&reference.identity.securityPolicyUri, &live.identity.securityPolicyUri));
    ck_assert(UA_NodeId_equal(&reference.serviceType, &live.serviceType));
    ck_assert_uint_eq(live.sequence.sequenceNumber, reference.sequence.sequenceNumber);
    ck_assert(UA_ByteString_equal(&live.identity.senderCertificate, &sender->certificate));

    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int digestSize = 0;
    ck_assert_int_eq(EVP_Digest(recipient->certificate.data, recipient->certificate.length,
                                digest, &digestSize, EVP_sha1(), NULL), 1);
    ck_assert_uint_eq(live.identity.receiverCertificateThumbprint.length, digestSize);
    ck_assert_mem_eq(live.identity.receiverCertificateThumbprint.data, digest, digestSize);
    if(response) {
        ck_assert_uint_eq(live.response.responseHeader.serviceResult,
                          reference.response.responseHeader.serviceResult);
        ck_assert_uint_eq(live.response.serverProtocolVersion, reference.response.serverProtocolVersion);
        ck_assert_uint_eq(live.response.serverNonce.length, reference.response.serverNonce.length);
        ck_assert_mem_eq(live.response.serverNonce.data + 1088, reference.response.serverNonce.data + 1088, 96);
    } else {
        ck_assert_uint_eq(live.request.requestType, reference.request.requestType);
        ck_assert_uint_eq(live.request.securityMode, reference.request.securityMode);
        ck_assert_uint_eq(live.request.clientProtocolVersion, reference.request.clientProtocolVersion);
        ck_assert_uint_eq(live.request.clientNonce.length, reference.request.clientNonce.length);
    }
    /* Verify the exact wire prefix independently of the policy callback. */
    EVP_PKEY *key = EVP_PKEY_new_raw_public_key_ex(NULL, "ML-DSA-65", NULL,
        sender->signingPublicKey.data, sender->signingPublicKey.length);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    ck_assert(key && ctx);
    size_t prefix = wire->length - 3309;
    ck_assert_int_eq(EVP_DigestVerifyInit_ex(ctx, NULL, NULL, NULL, NULL, key, NULL), 1);
    ck_assert_int_eq(EVP_DigestVerify(ctx, wire->data + prefix, 3309, wire->data, prefix), 1);
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(key);
    UA_UInt32 requestId = live.sequence.requestId;
    clearIssueFrame(&live);
    clearIssueFrame(&reference);
    UA_ByteString_clear(&fixture);
    return requestId;
}
