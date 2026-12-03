# Experimental SecureChannel tests

The [signed opening pair](opening/README.md) and the [first protected message](traffic/README.md) represent the same offline exchange. It starts with two provisioned applications and ends with a client requesting `GetEndpoints`. All packet bytes, credentials in the packets and the disclosed fixture shared secret are public test material.

From the repository root, run the wire checks with Python 3, the Python `cryptography` package and OpenSSL 3.5+ on PATH.

```sh
python3 tests/pqc-vectors/check_key_schedule.py --openssl openssl
python3 tests/pqc-vectors/opening/check_opening.py --openssl openssl
python3 tests/pqc-vectors/traffic/check_msg.py
```

To check fresh ML-KEM exchanges and round-trip the fixture service bodies through open62541's native codec, install the [classical unit-test build dependencies](../../doc/pqc-project.md#running-the-initial-checks) and OpenSSL 3.5+ development headers. The build switch makes the experimental policy available for explicit registration. See the [live SecureChannel demonstration](../../doc/pqc-issue.md) for the TCP exchange, protected discovery and renewal.

```sh
cmake -S . -B build/pqc-native -DCMAKE_BUILD_TYPE=Debug \
  -DUA_ENABLE_ENCRYPTION=OPENSSL -DUA_BUILD_UNIT_TESTS=ON \
  -DUA_ENABLE_EXPERIMENTAL_PQC_KEM=ON
CPATH="$PWD/plugins${CPATH:+:$CPATH}" cmake --build build/pqc-native --parallel 4 \
  --target check_pqc_service_wire check_pqc_kem
ctest --test-dir build/pqc-native --no-tests=error --output-on-failure \
  -R '^check_pqc_(service_wire|kem)$'
```

## Independent key-schedule vector

This project-authored, noncanonical fixture exercises the key schedule in section 11 of the individual Internet-Draft `draft-liu-iotops-pqc-uasc-02` (24 November 2026). It gives future client and server implementations fixed expected bytes for both directions. All inputs and outputs are public synthetic data. Its scope is key derivation only. [Draft sections 10 and 11](https://www.ietf.org/archive/id/draft-liu-iotops-pqc-uasc-02.html#section-11)

The standalone `check_key_schedule.py` also runs with Python 3.7+ alone. Pass `--openssl openssl` to verify the fixed results with both implementations.

[key-schedule-02.json](key-schedule-02.json) stores complete input and expected output bytes in hexadecimal. For independent reproduction, each pattern starts at index zero.

| Input | Construction |
| --- | --- |
| Client nonce | 1,184 bytes where byte `i` equals `i mod 256` |
| Server nonce | 1,088 bytes where byte `i` equals `255 - (i mod 256)`, followed by 96 zero bytes |
| Shared secret | 32 consecutive bytes from `40` through `5f` in hexadecimal |

These patterns stand in for the KEM public key, ciphertext and shared secret. Compute SHA-256 over the two complete nonce fields in client–server order, including the 96-byte tail. Feed that salt and shared secret to HKDF-SHA-256 twice using the direction-specific ASCII labels in section 11. Each direction yields a 32-byte AES key followed by a 12-byte base IV. A future test of the native channel can import the same fixture to check its own key schedule.
