/* SPDX-License-Identifier: MPL-2.0 */

#include <stdio.h>
#include <stdlib.h>

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>

/* Copy only the bytes available to the peer into a separate public key. */
static EVP_PKEY *
publicKey(EVP_PKEY *pair, const char *algorithm, size_t expectedSize) {
    unsigned char *encoded = OPENSSL_malloc(expectedSize);
    size_t size = expectedSize;
    EVP_PKEY *key = NULL;
    if(encoded && EVP_PKEY_get_raw_public_key(pair, encoded, &size) == 1 &&
       size == expectedSize)
        key = EVP_PKEY_new_raw_public_key_ex(NULL, algorithm, NULL, encoded, size);
    OPENSSL_free(encoded);
    return key;
}

static int
checkKem(void) {
    const char *algorithm = "ML-KEM-768";
    EVP_PKEY *pair = EVP_PKEY_Q_keygen(NULL, NULL, algorithm);
    EVP_PKEY *peer = NULL;
    EVP_PKEY_CTX *enc = NULL;
    EVP_PKEY_CTX *dec = NULL;
    unsigned char ciphertext[1088], senderSecret[32], receiverSecret[32];
    size_t ciphertextSize = sizeof(ciphertext);
    size_t senderSize = sizeof(senderSecret), receiverSize = sizeof(receiverSecret);
    int ok = 0;

    if(!pair || !(peer = publicKey(pair, algorithm, 1184)))
        goto done;
    enc = EVP_PKEY_CTX_new_from_pkey(NULL, peer, NULL);
    dec = EVP_PKEY_CTX_new_from_pkey(NULL, pair, NULL);
    if(!enc || !dec || EVP_PKEY_encapsulate_init(enc, NULL) <= 0 ||
       EVP_PKEY_decapsulate_init(dec, NULL) <= 0)
        goto done;
    if(EVP_PKEY_encapsulate(enc, ciphertext, &ciphertextSize,
                            senderSecret, &senderSize) <= 0 ||
       ciphertextSize != sizeof(ciphertext) || senderSize != sizeof(senderSecret))
        goto done;
    if(EVP_PKEY_decapsulate(dec, receiverSecret, &receiverSize, ciphertext,
                            ciphertextSize) <= 0 ||
       receiverSize != sizeof(receiverSecret))
        goto done;
    ok = CRYPTO_memcmp(senderSecret, receiverSecret, sizeof(senderSecret)) == 0;

done:
    OPENSSL_cleanse(senderSecret, sizeof(senderSecret));
    OPENSSL_cleanse(receiverSecret, sizeof(receiverSecret));
    EVP_PKEY_CTX_free(dec);
    EVP_PKEY_CTX_free(enc);
    EVP_PKEY_free(peer);
    EVP_PKEY_free(pair);
    return ok;
}

static int
checkSignature(void) {
    const char *algorithm = "ML-DSA-65";
    EVP_PKEY *pair = EVP_PKEY_Q_keygen(NULL, NULL, algorithm);
    EVP_PKEY *peer = NULL;
    EVP_MD_CTX *signer = EVP_MD_CTX_new();
    EVP_MD_CTX *verifier = EVP_MD_CTX_new();
    unsigned char message[] = "OPC UA PQC provider check";
    unsigned char signature[3309];
    size_t signatureSize = sizeof(signature);
    int ok = 0;

    if(!signer || !verifier || !pair || !(peer = publicKey(pair, algorithm, 1952)))
        goto done;
    if(EVP_DigestSignInit_ex(signer, NULL, NULL, NULL, NULL, pair, NULL) != 1 ||
       EVP_DigestSign(signer, signature, &signatureSize, message, sizeof(message) - 1) != 1 ||
       signatureSize != sizeof(signature))
        goto done;
    if(EVP_DigestVerifyInit_ex(verifier, NULL, NULL, NULL, NULL, peer, NULL) != 1 ||
       EVP_DigestVerify(verifier, signature, signatureSize, message, sizeof(message) - 1) != 1)
        goto done;
    message[0] ^= 1;
    if(EVP_DigestVerifyInit_ex(verifier, NULL, NULL, NULL, NULL, peer, NULL) != 1)
        goto done;
    /* Zero means an invalid signature. A negative return is an API error. */
    ok = EVP_DigestVerify(verifier, signature, signatureSize, message, sizeof(message) - 1) == 0;

done:
    EVP_MD_CTX_free(verifier);
    EVP_MD_CTX_free(signer);
    EVP_PKEY_free(peer);
    EVP_PKEY_free(pair);
    return ok;
}

int
main(void) {
    puts(OpenSSL_version(OPENSSL_VERSION));
    if(!checkKem()) {
        fputs("FAIL: ML-KEM-768 key agreement\n", stderr);
        ERR_print_errors_fp(stderr);
        return EXIT_FAILURE;
    }
    puts("PASS: ML-KEM-768 shared secrets match");
    if(!checkSignature()) {
        fputs("FAIL: ML-DSA-65 signature verification check\n", stderr);
        ERR_print_errors_fp(stderr);
        return EXIT_FAILURE;
    }
    puts("PASS: ML-DSA-65 verified the signature and rejected a modified message");
    return EXIT_SUCCESS;
}
