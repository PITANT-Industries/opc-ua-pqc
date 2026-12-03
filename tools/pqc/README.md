# Post-quantum provider check

This standalone C program exercises two operations through the linked OpenSSL
library. An ML-KEM-768 public key encapsulates a secret that the private key
recovers. An ML-DSA-65 public key verifies a signature on the original message
and rejects it after a one-bit change. All keys and shared secrets exist only
in process memory.

From the repository root, with a C compiler, CMake 3.20+ and OpenSSL 3.5+
development files installed, run

```sh
cmake -S tools/pqc -B build/pqc-provider
cmake --build build/pqc-provider
ctest --test-dir build/pqc-provider --verbose
```

With Homebrew, add `-DOPENSSL_ROOT_DIR="$(brew --prefix openssl@3)"` to the
first command if CMake needs help finding the library.

A passing run establishes local provider capability. OPC UA endpoint
negotiation, application certificates, SecureChannel traffic and cross-stack
interoperability each require separate integration tests. The public-key,
ciphertext, shared-secret and signature sizes used here come from
[FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) and
[FIPS 204](https://csrc.nist.gov/pubs/fips/204/final).
