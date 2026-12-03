# Stock client compatibility

From a Git checkout with the open62541 v1.5.10 source commit available locally, run the acceptance test with Python 3, CMake, a C compiler, tar, and an OpenSSL 3.5+ executable and development library.

```sh
python3 tests/pqc-live/stock/run.py
```

Set `OPENSSL` to select a particular CLI and `OPENSSL_ROOT_DIR` to select the development installation. The runner builds its stock client from `git archive 93c3bdfc9ea4718b503c6cbf57876237addd0f2c` and builds the server against the current fork with experimental PQC enabled. The peer binaries use different include paths and libraries.

A single loopback server advertises both the provisional PQ Issue endpoint and the classical ECC_nistP256_AesGcm endpoint. The stock client obtains both through GetEndpoints, explicitly selects the classical policy, activates a session and checks the runtime policy URI and SignAndEncrypt mode. It reads the standard ServerStatus.State node and expects the integer enum value Running. Fresh P-256 identities are explicitly trusted for the classical exchange. The server also receives separately provisioned ML-DSA credentials for its experimental endpoint. Keys, builds and logs are scoped to a temporary directory. This test measures ordinary-client compatibility while the PQ endpoint is enabled.
