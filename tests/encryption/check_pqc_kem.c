/* SPDX-License-Identifier: MPL-2.0 */

#include "pqc_kem.h"
#include <check.h>
#include <stdlib.h>
#include <string.h>

static void
assertZeroSecret(const UA_PqcKemSecret *secret) {
    const UA_PqcKemSecret zero = {{0}};
    ck_assert_mem_eq(secret->data, zero.data, sizeof(zero.data));
}

START_TEST(exchangeFreshKeys) {
    UA_PqcKemClient clients[2] = {{NULL}, {NULL}};
    UA_ByteString requests[2] = {UA_BYTESTRING_NULL, UA_BYTESTRING_NULL};
    UA_ByteString responses[2] = {UA_BYTESTRING_NULL, UA_BYTESTRING_NULL};
    UA_PqcKemSecret serverSecrets[2];
    for(size_t i = 0; i < 2; i++) {
        ck_assert_uint_eq(UA_PqcKemClient_begin(&clients[i], &requests[i]), UA_STATUSCODE_GOOD);
        ck_assert_uint_eq(requests[i].length, UA_PQC_KEM_NONCE_LENGTH);
        ck_assert_uint_eq(UA_PqcKemServer_respond(&requests[i], &responses[i],
                                                  &serverSecrets[i]), UA_STATUSCODE_GOOD);
        ck_assert_uint_eq(responses[i].length, UA_PQC_KEM_NONCE_LENGTH);
        const UA_Byte tail[UA_PQC_KEM_NONCE_LENGTH - UA_PQC_KEM_CIPHERTEXT_LENGTH] = {0};
        ck_assert_mem_eq(responses[i].data + UA_PQC_KEM_CIPHERTEXT_LENGTH, tail, sizeof(tail));
    }
    ck_assert_mem_ne(requests[0].data, requests[1].data, UA_PQC_KEM_NONCE_LENGTH);
    ck_assert_mem_ne(responses[0].data, responses[1].data, UA_PQC_KEM_CIPHERTEXT_LENGTH);
    ck_assert_mem_ne(serverSecrets[0].data, serverSecrets[1].data, UA_PQC_KEM_SECRET_LENGTH);
    /* Fresh server encapsulation also varies with a fixed client public key. */
    UA_ByteString second = UA_BYTESTRING_NULL;
    UA_PqcKemSecret secondSecret;
    ck_assert_uint_eq(UA_PqcKemServer_respond(&requests[0], &second, &secondSecret),
                      UA_STATUSCODE_GOOD);
    ck_assert_mem_ne(second.data, responses[0].data, UA_PQC_KEM_CIPHERTEXT_LENGTH);
    ck_assert_mem_ne(secondSecret.data, serverSecrets[0].data, sizeof(secondSecret.data));
    UA_ByteString_clear(&second);
    UA_PqcKemSecret_clear(&secondSecret);
    for(size_t i = 0; i < 2; i++) {
        UA_PqcKemSecret received;
        ck_assert_uint_eq(UA_PqcKemClient_finish(&clients[i], &responses[i], &received),
                          UA_STATUSCODE_GOOD);
        ck_assert_ptr_null(clients[i].ephemeralKey);
        ck_assert_mem_eq(received.data, serverSecrets[i].data, sizeof(received.data));
        ck_assert_uint_eq(UA_PqcKemClient_finish(&clients[i], &responses[i], &received),
                          UA_STATUSCODE_BADINVALIDSTATE);
        assertZeroSecret(&received);
        UA_PqcKemSecret_clear(&serverSecrets[i]);
        UA_ByteString_clear(&requests[i]);
        UA_ByteString_clear(&responses[i]);
    }
}
END_TEST

START_TEST(rejectWrongLengthsAndAbort) {
    UA_PqcKemClient client = {NULL};
    UA_ByteString request = UA_BYTESTRING_NULL, out = UA_BYTESTRING_NULL;
    UA_PqcKemSecret secret;
    ck_assert_uint_eq(UA_PqcKemClient_begin(&client, &request), UA_STATUSCODE_GOOD);
    ck_assert_uint_eq(UA_PqcKemClient_begin(&client, &out), UA_STATUSCODE_BADINVALIDSTATE);
    ck_assert_ptr_null(out.data);

    /* The descriptor changes length. The underlying client public key stays owned. */
    UA_ByteString wrong = request;
    wrong.length--;
    memset(secret.data, 0xaa, sizeof(secret.data));
    ck_assert_uint_eq(UA_PqcKemServer_respond(&wrong, &out, &secret),
                      UA_STATUSCODE_BADSECURITYCHECKSFAILED);
    ck_assert_ptr_null(out.data);
    ck_assert_uint_eq(out.length, 0);
    assertZeroSecret(&secret);

    memset(secret.data, 0xaa, sizeof(secret.data));
    ck_assert_uint_eq(UA_PqcKemClient_finish(&client, &wrong, &secret),
                      UA_STATUSCODE_BADSECURITYCHECKSFAILED);
    assertZeroSecret(&secret);
    ck_assert_ptr_null(client.ephemeralKey);
    UA_ByteString_clear(&request);

    ck_assert_uint_eq(UA_PqcKemClient_begin(&client, &request), UA_STATUSCODE_GOOD);
    UA_PqcKemClient_clear(&client);
    UA_PqcKemClient_clear(&client);
    ck_assert_ptr_null(client.ephemeralKey);
    ck_assert_uint_eq(UA_PqcKemClient_finish(&client, &request, &secret),
                      UA_STATUSCODE_BADINVALIDSTATE);
    UA_ByteString_clear(&request);
}
END_TEST

START_TEST(rejectNoncanonicalEncapsulationKey) {
    /* All-ones 12-bit coefficients exceed the ML-KEM modulus. The encoded
     * public key has the correct length but fails FIPS 203's modulus check. */
    UA_Byte bytes[UA_PQC_KEM_NONCE_LENGTH];
    memset(bytes, 0xff, sizeof(bytes));
    UA_ByteString request = {sizeof(bytes), bytes}, response = UA_BYTESTRING_NULL;
    UA_PqcKemSecret secret;
    memset(secret.data, 0xaa, sizeof(secret.data));
    ck_assert_uint_eq(UA_PqcKemServer_respond(&request, &response, &secret),
                      UA_STATUSCODE_BADSECURITYCHECKSFAILED);
    ck_assert_ptr_null(response.data);
    ck_assert_uint_eq(response.length, 0);
    assertZeroSecret(&secret);
}
END_TEST

START_TEST(preserveReceivedTail) {
    UA_PqcKemClient client = {NULL};
    UA_ByteString request = UA_BYTESTRING_NULL, response = UA_BYTESTRING_NULL;
    UA_PqcKemSecret sent, received;
    ck_assert_uint_eq(UA_PqcKemClient_begin(&client, &request), UA_STATUSCODE_GOOD);
    ck_assert_uint_eq(UA_PqcKemServer_respond(&request, &response, &sent), UA_STATUSCODE_GOOD);
    /* Section 10 uses only the ciphertext prefix for decapsulation. The caller
     * authenticates and feeds the entire, unmodified field to the key schedule. */
    response.data[UA_PQC_KEM_CIPHERTEXT_LENGTH] = 0x42;
    ck_assert_uint_eq(UA_PqcKemClient_finish(&client, &response, &received), UA_STATUSCODE_GOOD);
    ck_assert_uint_eq(response.data[UA_PQC_KEM_CIPHERTEXT_LENGTH], 0x42);
    ck_assert_mem_eq(sent.data, received.data, sizeof(sent.data));
    UA_PqcKemSecret_clear(&received);
    UA_PqcKemSecret_clear(&sent);
    UA_ByteString_clear(&response);
    UA_ByteString_clear(&request);
}
END_TEST

START_TEST(implicitRejectionYieldsDifferentSecret) {
    UA_PqcKemClient client = {NULL};
    UA_ByteString request = UA_BYTESTRING_NULL, response = UA_BYTESTRING_NULL;
    UA_PqcKemSecret sent, received;
    ck_assert_uint_eq(UA_PqcKemClient_begin(&client, &request), UA_STATUSCODE_GOOD);
    ck_assert_uint_eq(UA_PqcKemServer_respond(&request, &response, &sent), UA_STATUSCODE_GOOD);
    response.data[0] ^= 1;
    ck_assert_uint_eq(UA_PqcKemClient_finish(&client, &response, &received), UA_STATUSCODE_GOOD);
    ck_assert_mem_ne(received.data, sent.data, sizeof(sent.data));
    UA_PqcKemSecret_clear(&received);
    UA_PqcKemSecret_clear(&sent);
    UA_ByteString_clear(&response);
    UA_ByteString_clear(&request);
}
END_TEST

int
main(void) {
    Suite *suite = suite_create("ML-KEM-768 SecureChannel nonce fields");
    TCase *tc = tcase_create("exchange");
    tcase_add_test(tc, exchangeFreshKeys);
    tcase_add_test(tc, rejectWrongLengthsAndAbort);
    tcase_add_test(tc, rejectNoncanonicalEncapsulationKey);
    tcase_add_test(tc, preserveReceivedTail);
    tcase_add_test(tc, implicitRejectionYieldsDifferentSecret);
    suite_add_tcase(suite, tc);
    SRunner *runner = srunner_create(suite);
    srunner_set_fork_status(runner, CK_NOFORK);
    srunner_run_all(runner, CK_NORMAL);
    int failed = srunner_ntests_failed(runner);
    srunner_free(runner);
    return failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
