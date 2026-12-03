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
2. Use X.509 v3 certificates with a subject Common Name and Organization, end-entity Basic Constraints, digital signature key usage, and the role-specific extended key usage. A self-signed leaf also requires the certificate-signing key usage. A CA-issued leaf requires an Authority Key Identifier with a key identifier. Supply the local ML-DSA private key and a private trust list for the peer. Explicitly authorize directly trusted self-signed leaves. A CA-issued peer must validate to a configured trust anchor with current revocation information. Provision one peer relationship per experimental policy instance. [OPC UA Part 6, Application Instance Certificate](https://reference.opcfoundation.org/specs/OPC-10000-6/6.2.2)
3. Before startup, call `UA_ServerConfig_addPqcIssueEndpoint` on the server. This registers the exact draft URI with `SignAndEncrypt`. Start the server and call `UA_Client_getEndpoints` for the provisioned URL using a separate discovery-only client. Pass the returned count and endpoint list with the provisioned URL to `UA_ClientConfig_setPqcIssueEndpoint` on the disconnected PQ client. Exactly one advertisement must match the pinned identity, endpoint URL, binary transport, policy and security mode. The helper selects operation without a Session and disables automatic reconnect. Check the configuration results before attempting a connection. [Draft §18](https://www.ietf.org/archive/id/draft-liu-iotops-pqc-uasc-02.html#section-18)
4. Call `UA_Client_connectSecureChannel` with the configured URL and inspect its return status. A policy mismatch, wrong signing key or untrusted certificate must terminate the attempt. Close the channel when finished. To withdraw a directly trusted binding, close its channels and replace the configuration before reconnecting.

The private signing key for the opening is separate from the private key of the P-256 application certificate. The opening proves possession of the ML-DSA key bound to that certificate. The Session layer uses separate application-certificate proofs. [Binding API](../plugins/include/open62541/plugin/securitypolicy_pqc.h) · [Configuration helpers](../plugins/crypto/openssl/pqc_config.c)
