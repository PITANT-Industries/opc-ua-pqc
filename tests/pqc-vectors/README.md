# Experimental SecureChannel key-schedule vector

This project-authored, noncanonical fixture exercises the key schedule in section 11 of the individual Internet-Draft `draft-liu-iotops-pqc-uasc-02` (24 November 2026). It gives future client and server implementations fixed expected bytes for both directions. All inputs and outputs are public synthetic data. Its scope is key derivation only. [Draft sections 10 and 11](https://www.ietf.org/archive/id/draft-liu-iotops-pqc-uasc-02.html#section-11)

Run from the repository root with Python 3.7 or newer. The second command also invokes the OpenSSL 3.x or newer CLI and checks both results against the same fixture.

```sh
python3 tests/pqc-vectors/check_key_schedule.py
python3 tests/pqc-vectors/check_key_schedule.py --openssl openssl
```

[key-schedule-02.json](key-schedule-02.json) stores complete input and expected output bytes in hexadecimal. For independent reproduction, each pattern starts at index zero.

| Input | Construction |
| --- | --- |
| Client nonce | 1,184 bytes where byte `i` equals `i mod 256` |
| Server nonce | 1,088 bytes where byte `i` equals `255 - (i mod 256)`, followed by 96 zero bytes |
| Shared secret | 32 consecutive bytes from `40` through `5f` in hexadecimal |

These patterns stand in for the KEM public key, ciphertext and shared secret. Compute SHA-256 over the two complete nonce fields in client–server order, including the 96-byte tail. Feed that salt and shared secret to HKDF-SHA-256 twice using the direction-specific ASCII labels in section 11. Each direction yields a 32-byte AES key followed by a 12-byte base IV. A future test of the native channel can import the same fixture to check its own key schedule.
