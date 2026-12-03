# OPC UA PQC project charter

**Objective.** Give industrial software teams a C library that can protect native OPC UA Client/Server traffic against a future adversary who records it today. Both peers must support the experimental policy. The first users are gateway and controller developers who can configure the peer identities and upgrade both ends. PITANT plans to release the source after reviewing the implementation and its evidence.

**First deliverable.** A client discovers a server on `opc.tcp`, selects the configured experimental policy, verifies the server, opens a channel, activates a session and reads a known typed value. The server authenticates the client application. Both peers renew their channel keys and repeat the Read. The demo uses an anonymous *user* on a read-only node so that a successful Read depends on application authentication without adding a user-password or user-certificate protocol to the first milestone. Subscriptions, additional user-token modes, PubSub, TLS gateways and hardware-backed keys are outside this initial scope.

## Stack selection

Use the portable open62541 C library, with its existing client, server, security-policy plugins and OpenSSL backend. On 3 December 2026, the public GitHub API reported the following for four prominent stacks. Stars and forks measure developer interest. They give no installed-base ranking.

| Project | Stars | Forks | Relevance |
| --- | ---: | ---: | --- |
| [open62541](https://github.com/open62541/open62541) | 3,296 | 1,491 | Portable native C including embedded targets |
| [OPC Foundation UA .NET Standard](https://github.com/OPCFoundation/UA-.NETStandard) | 2,448 | 1,062 | Foundation-maintained .NET implementation |
| [node-opcua](https://github.com/node-opcua/node-opcua) | 1,678 | 518 | JavaScript/TypeScript client and server |
| [opcua-asyncio](https://github.com/FreeOpcUa/opcua-asyncio) | 1,524 | 465 | Async Python client and server |

The project starts at the latest tagged stable release checked on that date, `v1.5.10` (`93c3bdfc9ea4718b503c6cbf57876237addd0f2c`). The fork includes the upstream 1.5 maintenance branch through `f3dfb9b15dfa4c5b7573ba0dfe059064d76b30e5`. The stock compatibility test still builds the unmodified v1.5.10 client. A private standalone GitHub repository retains the tag and its Git ancestry. For a fresh clone, add the original project as a second remote with `git remote add upstream https://github.com/open62541/open62541.git`. [Release](https://github.com/open62541/open62541/releases/tag/v1.5.10) · [Maintenance changes](https://github.com/open62541/open62541/compare/v1.5.10...1.5) · [Fork visibility](https://docs.github.com/en/pull-requests/reference/forks)

## Candidate security policy

Prototype the mandatory suite of the 24 November 2026 individual Internet-Draft `draft-liu-iotops-pqc-uasc-02`. It gives independently written peers a common wire format. Its identifiers are provisional. The public OPC Foundation specifications and profiles reviewed do not establish this proposal as a standard OPC UA policy. Earlier researchers explored both pure and hybrid PQC for OPC UA. The draft authors reported a private open62541 prototype against an earlier mapping. Independent interoperability on revision 02 remains an open deliverable. [Draft and status](https://datatracker.ietf.org/doc/draft-liu-iotops-pqc-uasc/) · [Earlier implementation report](https://www.ietf.org/archive/id/draft-liu-iotops-pqc-uasc-00.html#section-14) · [Earlier research](https://eprint.iacr.org/2021/1563) · [OPC Foundation profiles](https://profiles.opcfoundation.org/profile/)

| Function | Initial implementation choice |
| --- | --- |
| Establish a fresh shared secret | ML-KEM-768 using OpenSSL EVP and fresh exchange material on Issue and Renew. [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) |
| Authenticate the opening | ML-DSA-65 signatures, existing OPC UA certificate checks, and a separately provisioned binding between the application URI, role, suite and exact ML-DSA verification key. [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) · [Draft §17](https://www.ietf.org/archive/id/draft-liu-iotops-pqc-uasc-02.html#section-17) |
| Derive traffic keys | HKDF-SHA-256 over the shared secret with a salt derived from both encoded nonce fields. Each direction has its own key and base IV. [Draft §11](https://www.ietf.org/archive/id/draft-liu-iotops-pqc-uasc-02.html#section-11) |
| Protect application traffic | AES-256-GCM for MSG and CLO chunks. The opening (OPN) is signed and visible, including its metadata. [Draft §§12–14](https://www.ietf.org/archive/id/draft-liu-iotops-pqc-uasc-02.html#section-12) |

Select `urn:open62541-pqc:SecurityPolicy#ML-KEM-768-ML-DSA-65-AES-256-GCM-Rollover-v2` and `SignAndEncrypt` through explicit application configuration. Preserve ordinary OPC UA endpoints for operators who deliberately select them. A client requiring PQC must stop if the selected policy, identity or trust binding fails. The candidate uses a pure post-quantum key exchange. A hybrid design would need a distinct, reviewed profile. [Draft §§8 and 18](https://www.ietf.org/archive/id/draft-liu-iotops-pqc-uasc-02.html#section-8) · [OPC UA Secure Conversation](https://reference.opcfoundation.org/specs/OPC-10000-6/6.7)

## Where to change the stack

| Area | Source entry points and first design question |
| --- | --- |
| Policy and provider | [Policy API](../include/open62541/plugin/securitypolicy.h) and [OpenSSL AEAD example](../plugins/crypto/openssl/securitypolicy_eccnistp256_aesgcm.c). The API has ECC-specific policy types. Determine the smallest explicit capability needed for a client KEM public key and a server encapsulation. Keep secrets per channel and off the shared policy object. |
| Opening and renewal | [Client connect](../src/client/ua_client_connect.c), [server OpenSecureChannel](../src/server/ua_services_securechannel.c) and [key handling](../src/ua_securechannel_crypto.c). The existing nonce generator receives a local output buffer. The server's KEM operation also needs the authenticated client key. Map both roles, token overlap and error cleanup before adding a callback. |
| Identity and session | [OpenSSL certificate group](../plugins/crypto/openssl/certificategroup.c), [session services](../src/server/ua_services_session.c) and [endpoint configuration](../plugins/ua_config_default.c). Check trust, revocation, URI, role and the provisioned signing key together. Map the CreateSession and ActivateSession application signatures explicitly and recheck discovery data. [OPC UA Part 4](https://reference.opcfoundation.org/specs/OPC-10000-4/5.7.2) |
| Framing and traffic | [Channel state](../src/ua_securechannel.h), [framing](../src/ua_securechannel.c) and [classical AEAD tests](../tests/encryption/check_encryption_eccnistp256_aesgcm.c). Budget for the certificate chain and larger signature in the opening chunk. Test directional sequence and epoch handling, key limits and old-token overlap under the profile's rules. [OPC UA security header](https://reference.opcfoundation.org/specs/OPC-10000-6/6.7.2.3) |

## Milestones

Each work item has acceptance criteria. The first externally meaningful demonstration is milestone 4.

| Milestone | Evidence to finish |
| --- | --- |
| [1. Freeze the profile and trust model](https://github.com/PITANT-Industries/opc-ua-pqc/issues/1) | [Profile decision and open questions](pqc-profile-02.md), [signed opening pair](../tests/pqc-vectors/opening/README.md) and the [first protected service request](../tests/pqc-vectors/traffic/README.md) are available for the pinned experimental revision. |
| [2. Implement the authenticated opening](https://github.com/PITANT-Industries/opc-ua-pqc/issues/2) | Two explicitly configured peers verify both identities and open a channel over TCP. The [live opening check](pqc-issue.md) exercises credential and policy rejection and verifies the received bytes against the reference pair. |
| [3. Protect traffic and renew keys](https://github.com/PITANT-Industries/opc-ua-pqc/issues/3) | [Live encrypted discovery and renewal](pqc-issue.md), bounded token overlap, rollover and per-direction key usage. The native backend verifies the first protected record against the independent fixture. |
| [4. Deliver the Read demonstration](https://github.com/PITANT-Industries/opc-ua-pqc/issues/4) | [Separate-process typed Read before and after renewal](../tests/pqc-live/demo/README.md), mutual application proofs, discovery checks, rejection of untrusted peers and a classical control. |
| [5. Verify interoperability and device costs](https://github.com/PITANT-Industries/opc-ua-pqc/issues/5) | An exchange with a separately developed peer in both roles, plus desktop and ARM measurements of connection and renewal latency, memory and traffic against the classical baseline. |
| [6. Prepare public release](https://github.com/PITANT-Industries/opc-ua-pqc/issues/6) | [Release validation and source packaging](pqc-release.md), independent review and remediation, supported platforms, interoperability status, security reporting and publication approval. |

An experimental source release can describe any open interoperability or device gaps. A production recommendation needs independent protocol and implementation review, interoperability evidence and measurements against the intended deployment's resource limits. Applying the NIST algorithms does not by itself confer FIPS module validation or OPC Foundation certification.

## Running the initial checks

Run the [live opening](pqc-issue.md) to exercise the native Issue exchange. The [provider check](../tools/pqc/README.md) covers the underlying algorithms. The [wire and component tests](../tests/pqc-vectors/README.md) cover the opening, an offline protected discovery request, the service codec and the ML-KEM adapter.

For the upstream classical control, install a C compiler, CMake, Python 3, pkg-config, the Check C unit-testing library and OpenSSL development headers. Run from the repository root with local TCP port 4840 available.

```sh
cmake -S . -B build/classical -DUA_ENABLE_ENCRYPTION=OPENSSL \
  -DUA_BUILD_UNIT_TESTS=ON -DCMAKE_BUILD_TYPE=Debug
CPATH="$PWD/plugins${CPATH:+:$CPATH}" cmake --build build/classical --parallel 4 \
  --target check_encryption_eccnistp256_aesgcm
ctest --test-dir build/classical --output-on-failure --no-tests=error \
  -R '^check_encryption_eccnistp256_aesgcm$'
```

This upstream loopback fixture covers encrypted read/write and renewal. It configures an accept-all certificate group in the fixture, so application trust and revocation need separate evidence. The PQC demonstration must use explicit trust stores. Preserve [MPL-2.0](../LICENSE), [CC0](../LICENSE-CC0) and dependency-specific notices when preparing a distribution.

The initial macOS arm64 baseline passed **103 checks in eight upstream suites** with AppleClang 21.0.0, CMake 4.2.1, Check 0.15.2 and OpenSSL 3.6.4. It exercised P-256/AES-GCM read/write and token renewal, RSA-PSS, P-256, chunking, SecureChannel internals, certificate chains and revocation. To repeat the eight-suite run after configuring the build above, use the following commands. On Linux install libpcap development headers for the upstream test plugins. The [private CI workflow](../.github/workflows/pqc-baseline.yml) runs an RSA-PSS client/server control alongside the provider, wire and native component tests on Linux.

```sh
CPATH="$PWD/plugins${CPATH:+:$CPATH}" cmake --build build/classical --parallel 4 --target \
  check_chunking check_securechannel check_securechannel_unit check_crl_validation \
  check_ca_chain check_encryption_aes256sha256rsapss check_encryption_eccnistp256 \
  check_encryption_eccnistp256_aesgcm
ctest --test-dir build/classical -j1 --no-tests=error --output-on-failure \
  -R '^check_(chunking|securechannel(_unit)?|ca_chain|crl_validation|encryption_(eccnistp256(_aesgcm)?|aes256sha256rsapss))$'
```
