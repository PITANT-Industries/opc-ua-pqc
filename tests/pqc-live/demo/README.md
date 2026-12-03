# Separate-process OPC UA PQC Session demo

The client discovers the loopback server and checks its advertised endpoints against the provisioned server identity. It opens the selected `SignAndEncrypt` endpoint, activates an anonymous-user Session with provisioned application identities, and reads the typed standard `ServerStatus.State` value. It waits until the negotiated schedule allows a Renew, observes a new SecurityToken, and reads `Running` again on the same SecureChannel and Session. Each process exits after closing its connection or listener.

Run this from the repository root with CMake, a C compiler, Python 3.9 or later, and OpenSSL 3.5 or later with headers.

```sh
python3 tests/pqc-live/demo/run.py
```

Set `OPENSSL` or `OPENSSL_ROOT_DIR` to select a specific installation. Each invocation generates disposable P-256 certificates and ML-DSA-65 key pairs in a temporary directory. The server binds to an available loopback port and the clients use an isolated trust store. The default runs the PQ profile and the classical ECC_nistP256_AesGcm control against identically configured servers. Each sample starts fresh server and client processes.

```sh
python3 tests/pqc-live/demo/run.py --samples 20 --build-dir build/pqc-demo
```

Each `DEMO_SAMPLE` reports protocol, typed Read result, token IDs, revised lifetime, negotiated client buffer sizes, public credential sizes, and per-stage timing and byte counts. It also reports client and server peak resident memory in bytes across each process lifetime. The connection timing includes the authenticated SecureChannel and Session activation. Renewal timing starts when the outgoing OPN reaches the transport and ends when the client observes the new token, including ordinary event-loop scheduling. The wait until renewal is due is excluded. Directional byte counts cover TCP payload at the client transport and exclude network headers and retransmissions. The optional `DEMO_SUMMARY` reports median and nearest-rank 95th-percentile latency for repeated trials. `DEMO_ENVIRONMENT` records the OS, architecture, OpenSSL CLI version and loopback network.

Run four concurrent clients against one loopback server per sample and policy with

```sh
python3 tests/pqc-live/demo/run.py --clients 4 --samples 5 --build-dir build/pqc-demo
```

The processes share the provisioned test application identity and each has a distinct SecureChannel and Session. Each client must read, renew and read again on its own Session. The summary pools per-client observations at the chosen concurrency. Server peak resident memory covers all clients in that sample and is repeated on their results. Leaving `--clients` unspecified runs one client per server.

When PQ is selected, the harness also generates a second P-256 client certificate and retains the original ML-DSA signing key and server binding. The server must reject the substituted application certificate with `BadSecurityChecksFailed` before opening the channel. The harness reports this separately as `DEMO_REJECTION`.

Use `--protocol pqc` for one PQ run and `--protocol classical` for a classical-only build. Use `--lifetime-ms` to choose a longer demo lifetime when needed. The short default lifetime makes a complete scheduled renewal observable in a few seconds. Provisioned application keys and Session authentication tokens stay out of the results.
