# Open and renew a post-quantum OPC UA SecureChannel

The native client and server implement `OpenSecureChannel(Issue)` for the experimental revision 02 policy. The opening is signed and visible on the wire. A successful exchange authenticates both provisioned applications and derives directional traffic keys. The peers confirm possession of the keys with AES-256-GCM protected messages and renew with a fresh signed ML-KEM exchange. The separate Session demonstration activates a Session and reads a typed value before and after renewal. [Session demonstration](../tests/pqc-live/demo/README.md) [Wire profile and identity decisions](pqc-profile-02.md)

## Run the loopback demonstration

Use a C compiler, CMake, Python 3, pkg-config, Check and OpenSSL 3.5 or later with development headers. The Linux upstream test build also requires libpcap development headers. From the repository root, run

```sh
cmake -S . -B build/pqc-native -DCMAKE_BUILD_TYPE=Debug \
  -DUA_ENABLE_ENCRYPTION=OPENSSL -DUA_BUILD_UNIT_TESTS=ON \
  -DUA_ENABLE_EXPERIMENTAL_PQC_KEM=ON
CPATH="$PWD/plugins${CPATH:+:$CPATH}" cmake --build build/pqc-native --parallel 4 \
  --target check_pqc_open_channel
ctest --test-dir build/pqc-native --no-tests=error --verbose \
  -R '^check_pqc_open_channel$'
```

The test generates disposable application certificates and ML-DSA-65 identities, then starts a native server and client on `opc.tcp://localhost:48679`. The positive case checks the negotiated policy, channel ID, token and lifetime. An observer preserves the actual request and response seen by the two signature verifiers. A second OpenSSL verification checks each signed prefix, and the native decoder compares the frame boundaries, service types, nonce sizes and signed padding with the frozen Issue pair. The test also compares the two peers’ derived 32-byte keys and 12-byte base IVs in memory for each direction. Per-exchange keys, certificates, token identifiers and timestamps vary between runs. [Loopback test](../tests/encryption/check_pqc_open_channel.c) · [Reference wire messages](../tests/pqc-vectors/opening/README.md)

The same native suite exercises protected `GetEndpoints` before and after renewal. It verifies the signed renewal, fresh directional keys, token overlap and retirement, and uninterrupted sequence numbering across rollover. The backend test compares the first protected record and the rollover record byte for byte with the frozen fixtures. [Backend tests](../tests/pqc-live/check_pqc_trust.c) · [Protected message fixtures](../tests/pqc-vectors/traffic/README.md)

To check compatibility, run `python3 tests/pqc-live/stock/run.py` from a checkout with the pinned upstream commit available. An unmodified open62541 v1.5.10 client discovers both policies, selects the classical endpoint and reads `ServerStatus.State` from the same server. [Stock client test](../tests/pqc-live/stock/README.md)

## Configure an application

1. Start from an initialized server or client configuration. Set its local application URI and its normal OPC UA certificate verification policy. Provision a local and a peer `UA_PqcApplicationBinding` independently. Each contains its client or server role, application URI, P-256 DER end-entity certificate, 1,952-byte raw ML-DSA-65 public key, validity interval and revocation flag. A revoked binding is rejected. The server binding also names the DNS host or IP address in its certificate SAN.
2. Supply the local ML-DSA private key and a private trust list for the peer. A directly trusted self-signed leaf must be explicitly authorized. A CA-issued peer must validate to a configured trust anchor with current revocation information. An incoming certificate or a discovery result cannot create that authorization. Provision one peer relationship per experimental policy instance.
3. Before startup, call `UA_ServerConfig_addPqcIssueEndpoint` on the server. This registers the exact draft URI with `SignAndEncrypt`. On the disconnected client use `UA_ClientConfig_setPqcIssueEndpoint` with the provisioned URL. It pins the endpoint, selects operation without a Session and disables automatic reconnect. Check both configuration return values before attempting a connection.
4. Call `UA_Client_connectSecureChannel` with the configured URL and inspect its return status. A policy mismatch, wrong signing key or untrusted certificate must terminate the attempt. Close the channel when finished. To withdraw a directly trusted binding, close its channels and replace the configuration before reconnecting.

The private signing key for the opening is separate from the private key of the P-256 application certificate. The opening proves possession of the ML-DSA key bound to that certificate. The Session layer uses separate application-certificate proofs. [Binding API](../plugins/include/open62541/plugin/securitypolicy_pqc.h) · [Configuration helpers](../plugins/crypto/openssl/pqc_config.c)
