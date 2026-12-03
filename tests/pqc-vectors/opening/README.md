# Signed OpenSecureChannel Issue pair

These project-authored, frozen binary fixtures exercise the provisional ML-KEM-768 / ML-DSA-65 suite in revision 02 of the individual Internet-Draft. Each file is a complete final OPN chunk. An implementation can consume the exact transmitted octets without a running server. [Draft §§8–12](https://www.ietf.org/archive/id/draft-liu-iotops-pqc-uasc-02.html#section-12) · [OPC UA Part 6, security header](https://reference.opcfoundation.org/specs/OPC-10000-6/6.7.2.3)

| File | Direction | Chunk bytes | Signed bytes | Channel ID | Sequence / request ID |
| --- | --- | ---: | ---: | ---: | --- |
| [issue-request.bin](issue-request.bin) | client → server | 5184 | 1875 | 0 | 1 / 1 |
| [issue-response.bin](issue-response.bin) | server → client | 5186 | 1877 | 0x11223344 | 1 / 1 |

The request selects Issue and SignAndEncrypt. The response returns token 0x55667788. Both use a ten-minute lifetime and handle 1. The request timestamp is 3 December 2026 at 12:00:00 UTC. The response and token creation follow one second later. Each 3309-byte ML-DSA-65 signature covers its own message from the first header octet through the final zero padding-size octet. The size in the header includes the signature. Both opening service bodies are visible on the wire.

[fixture.json](fixture.json) records packet and signing-input SHA-256 digests, the two provisioned certificate and ML-DSA key pins, and the **public test-only KEM shared secret** for deriving this exchange's traffic keys. Its key schedule uses the actual nonce fields in these packets. The separate section 11 unit fixture uses patterned inputs.

## Generation and verification

For this pair, open62541 v1.5.10 `UA_encodeBinary` serialized the namespace-zero service type IDs (446/449) and the corresponding typed request and response. OpenSSL 3.6.4 generated a fresh ML-KEM-768 key pair and encapsulation. Decapsulation reproduced the exported test secret before the temporary keys were discarded. The client nonce carries the 1184-byte raw encapsulation key. The server nonce carries the 1088-byte ciphertext and 96 zero bytes. OpenSSL signed both final transcripts using pure ML-DSA-65 with the default empty context. All private keys were disposable. The repository contains the public verification keys and the signed artifacts. Re-signing with fresh keys produces different bytes.

Run the offline check from the repository root with Python 3 and OpenSSL 3.5 or later.

```sh
python3 tests/pqc-vectors/opening/check_opening.py --openssl openssl
```

The verifier checks the outer header, selected suite, service fields, exact signing boundaries, certificate pins and URI SANs, and both signatures. It changes the signed padding-size byte in each temporary verification input to confirm signature rejection.

Each application has a distinct self-signed P-256 X.509 leaf with a role-specific URI SAN and extended key usage. The offline verifier matches a preconfigured role, application URI, certificate pin and independent ML-DSA key pin. It verifies the certificates at the recorded time of the exchange. The SHA-1 of the intended receiver's DER leaf occupies the header thumbprint field, following the Part 6 ECC receiver convention. External peers still need to confirm this convention for the provisional policy.

The frozen certificates are synthetic inputs for wire-format verification. Their subject names lack the Organization attribute required by the live application-certificate profile. The native tests generate profile-compatible certificates for live trust and renewal checks. [OPC UA Part 6, Application Instance Certificate](https://reference.opcfoundation.org/specs/OPC-10000-6/6.2.2) · [Draft §17](https://www.ietf.org/archive/id/draft-liu-iotops-pqc-uasc-02.html#section-17)
