# First protected service message

The first case continues the [signed Issue exchange](../opening/) with a client-to-server GetEndpoints request. This discovery service can run before a session exists. The request uses channel `0x11223344`, token `0x55667788`, sequence 2 and request ID 2. It asks for endpoints at `opc.tcp://localhost:4840` with empty locale and transport-profile lists. All keys and packets in these offline fixtures are public test data. [GetEndpoints parameters](https://reference.opcfoundation.org/specs/OPC-10000-4/5.5.4.2)

Run with Python 3 and the `cryptography` package from the repository root. On Debian the package is `python3-cryptography`. Run the opening checker as well to verify the signatures and identities.

```sh
python3 tests/pqc-vectors/opening/check_opening.py
python3 tests/pqc-vectors/traffic/check_msg.py
```

[msg-02.json](msg-02.json) contains the exact 109 transmitted octets for each case. The first 16 octets are authenticated headers, the next 77 are ciphertext, and the final 16 are the GCM tag. The plaintext begins with the 8-byte sequence header followed by the [69-byte service encoding](first-get-endpoints-body.bin), including the namespace-zero binary encoding NodeId 428. The timestamp is one second after the server issued the token. The second case starts from the last allowed sequence value and epoch 0 to exercise the transition to sequence 1 and epoch 1. It uses the same public key and payload in a separate synthetic receiver state. [Draft §§13–15](https://www.ietf.org/archive/id/draft-liu-iotops-pqc-uasc-02.html#section-13)

The upstream open62541 v1.5.10 binary encoder produced the service bytes. Go 1.24's standard-library HKDF and AES-GCM produced the frozen keys, nonces and chunks. The Python verifier separately encodes the service, parses both opening nonces, derives the directional material from those fields and the public KEM secret, and checks the wire bytes against the frozen results. It authenticates and decrypts each message and verifies that a changed tag yields an error before the API returns plaintext. Live channel operation, per-key budgets, renewal and independent peer interoperability have separate milestones.
