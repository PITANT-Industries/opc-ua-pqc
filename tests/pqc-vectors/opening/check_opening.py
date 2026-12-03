# SPDX-License-Identifier: MPL-2.0
"""Verify the frozen draft -02 Issue request and response. For offline fixtures only."""

import argparse
import hashlib
import json
import struct
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
POLICY = b"urn:open62541-pqc:SecurityPolicy#ML-KEM-768-ML-DSA-65-AES-256-GCM-Rollover-v2"
CHANNEL = 0x11223344
TOKEN = 0x55667788
SIGNATURE_SIZE = 3309
REQUEST_TIME = 134407728000000000  # OPC UA DateTime for 2026-12-03 12:00:00 UTC.
RESPONSE_TIME = REQUEST_TIME + 10_000_000
# DER prefix with ML-DSA-65 OID, absent parameters, and 1952 public-key bytes.
ML_DSA_65_SPKI = bytes.fromhex("308207b2300b0609608648016503040312038207a100")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def parse_opening(packet, role):
    """Read this fixture's fixed service fields and return its signed nonce and identities."""
    signed = packet[:-SIGNATURE_SIZE]
    require(len(signed) >= 12, "short opening header")
    tag, size, channel = struct.unpack_from("<4sII", signed)
    require(tag == b"OPNF" and size == len(packet), "opening type or MessageSize")
    require(role in ("client", "server"), "unknown fixture role")
    require(channel == (0 if role == "client" else CHANNEL), "opening channel ID")
    offset = 12

    def take(length):
        nonlocal offset
        require(0 <= length <= len(signed) - offset, "invalid fixture field size")
        value = signed[offset:offset + length]
        offset += length
        return value

    def fields(fmt):
        return struct.unpack(fmt, take(struct.calcsize(fmt)))

    def bytestring():
        return take(fields("<i")[0])

    require(bytestring() == POLICY, "policy differs")
    certificate = bytestring()
    thumbprint = bytestring()
    require(fields("<II") == (1, 1), "initial sequence or request ID")
    # The upstream binary encoder uses a four-byte numeric NodeId for ns=0, i=446/449.
    require(fields("<BBH") == (1, 0, 446 if role == "client" else 449), "service type")
    if role == "client":
        require(take(2) == bytes(2), "authentication token")
        require(fields("<qIIiI") == (REQUEST_TIME, 1, 0, -1, 5000), "RequestHeader")
        require(take(3) == bytes(3), "additional header")
        require(fields("<III") == (0, 0, 3), "protocol, Issue or SignAndEncrypt")
        nonce = bytestring()
        require(fields("<I") == (600000,), "requested lifetime")
    else:
        require(fields("<qIIBi") == (RESPONSE_TIME, 1, 0, 0, -1), "ResponseHeader")
        require(take(3) == bytes(3), "additional header")
        require(fields("<IIIqI") == (0, CHANNEL, TOKEN, RESPONSE_TIME, 600000), "channel token")
        nonce = bytestring()
        require(nonce[1088:] == bytes(96), "generated server nonce padding")
    require(len(nonce) == 1184, "incorrect KEM nonce size")
    require(take(1) == b"\x00" and offset == len(signed), "signed padding or trailing data")
    return nonce, certificate, thumbprint


def verify(ssl):
    fixture = json.loads((HERE / "fixture.json").read_text(encoding="ascii"))
    certificates = {}
    recipients = {}
    for role, name, purpose in (("client", "request", "sslclient"), ("server", "response", "sslserver")):
        packet = (HERE / ("issue-" + name + ".bin")).read_bytes()
        expected = fixture["packets"][name]
        signed = packet[:-SIGNATURE_SIZE]
        require(len(packet) == expected["size"], name + " size")
        require(hashlib.sha256(packet).hexdigest() == expected["sha256"], name + " fixture digest")
        require(hashlib.sha256(signed).hexdigest() == expected["signature_input_sha256"], name + " transcript")
        _, cert, recipients[role] = parse_opening(packet, role)
        certificates[role] = cert
        binding = fixture["peers"][role]
        require(hashlib.sha256(cert).hexdigest() == binding["certificate_sha256"], role + " X.509 pin")
        public_path = HERE / (role + "-mldsa65.spki")
        spki = public_path.read_bytes()
        require(len(spki) == len(ML_DSA_65_SPKI) + 1952 and spki.startswith(ML_DSA_65_SPKI), "ML-DSA suite")
        require(hashlib.sha256(spki).hexdigest() == binding["mldsa_spki_sha256"], role + " ML-DSA pin")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pem = root / "identity.pem"
            pem.write_bytes(subprocess.check_output([ssl, "x509", "-inform", "DER"], input=cert))
            subprocess.run([ssl, "verify", "-attime", "1796299201", "-check_ss_sig", "-purpose", purpose,
                            "-trusted", str(pem), str(pem)], check=True, stdout=subprocess.DEVNULL)
            san = subprocess.check_output([ssl, "x509", "-in", str(pem), "-noout", "-ext", "subjectAltName"],
                                         text=True)
            entries = [entry.strip() for entry in " ".join(san.splitlines()[1:]).split(",")]
            require("URI:" + binding["application_uri"] in entries, role + " URI SAN")
            source = root / "signed.bin"
            sig = root / "signature.bin"
            source.write_bytes(signed)
            sig.write_bytes(packet[-SIGNATURE_SIZE:])
            verify_signature = [ssl, "pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER",
                                "-inkey", str(public_path), "-in", str(source), "-sigfile", str(sig)]
            subprocess.run(verify_signature, check=True, stdout=subprocess.DEVNULL)
            # The signed-only OPN mapping authenticates the final padding-size byte.
            source.write_bytes(signed[:-1] + b"\x01")
            result = subprocess.run(verify_signature, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            require(result.returncode == 1, name + " changed padding byte accepted or API error")
    for role, peer in (("client", "server"), ("server", "client")):
        require(recipients[role] == hashlib.sha1(certificates[peer]).digest(), role + " recipient thumbprint")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--openssl", default="openssl", help="OpenSSL 3.5+ executable")
    verify(parser.parse_args().openssl)
    print("PASS: signed OPN Issue request and response, application bindings and service fields")
