# SPDX-License-Identifier: MPL-2.0
"""Check fixed client-to-server MSG bytes for the revision 02 fixtures."""

import hashlib
import json
import struct
import sys
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


HERE = Path(__file__).resolve().parent
OPENING = HERE.parent / "opening"
LAST_SEQUENCE = 4294966271
sys.path.insert(0, str(HERE.parent))
from opening import check_opening


def check(label, actual, expected):
    if actual != expected:
        raise ValueError(f"{label} differs from expected")


def issue_nonce(name, role, manifest):
    packet = (OPENING / f"issue-{name}.bin").read_bytes()
    check(name + " packet digest", hashlib.sha256(packet).hexdigest(),
          manifest["packets"][name]["sha256"])
    nonce, _, _ = check_opening.parse_opening(packet, role)
    return nonce


def channel_material():
    manifest = json.loads((OPENING / "fixture.json").read_text())
    client_nonce = issue_nonce("request", "client", manifest)
    server_nonce = issue_nonce("response", "server", manifest)
    salt = hashlib.sha256(client_nonce + server_nonce).digest()
    secret = bytes.fromhex(manifest["kem_shared_secret"])
    check("public fixture secret length", len(secret), 32)
    material = HKDF(hashes.SHA256(), 44, salt,
                    b"open62541-private-PQC-UASC-v2/c2s").derive(secret)
    return material[:32], material[32:]


def get_endpoints_body(timestamp):
    url = b"opc.tcp://localhost:4840"
    type_id = struct.pack("<BBH", 1, 0, 428)
    null_token = b"\x00\x00"
    # Timestamp, handle, diagnostics, null audit string and timeout in ms.
    header = struct.pack("<qIIiI", timestamp, 2, 0, -1, 5000)
    null_additional_header = bytes(3)
    endpoint = struct.pack("<i", len(url)) + url
    empty_arrays = struct.pack("<ii", 0, 0)
    return type_id + null_token + header + null_additional_header + endpoint + empty_arrays


def check_case(case, channel, token, cipher, base_iv, body):
    # These are two independent starting states, each with a single successor.
    sequence = case["previous_sequence"] + 1
    epoch = case["previous_epoch"]
    if case["previous_sequence"] == LAST_SEQUENCE:
        sequence = 1
        epoch += 1
    mask = struct.pack("<III", token, (sequence - 2) & 0xffffffff, epoch)
    nonce = bytes(iv ^ m for iv, m in zip(base_iv, mask))
    check("nonce", nonce.hex(), case["nonce"])
    plaintext = struct.pack("<II", sequence, 2) + body
    size = 16 + len(plaintext) + 16
    aad = b"MSGF" + struct.pack("<III", size, channel, token)
    wire = bytes.fromhex(case["wire"])
    check("complete encrypted MSG", aad + cipher.encrypt(nonce, plaintext, aad), wire)

    # The receiver authenticates transmitted header bytes and releases the body
    # only after both GCM verification and the predicted sequence check.
    verified = cipher.decrypt(nonce, wire[16:], wire[:16])
    check("verified sequence and request ID", struct.unpack_from("<II", verified), (sequence, 2))
    check("verified service bytes", verified[8:], body)
    damaged = wire[:-1] + bytes([wire[-1] ^ 1])
    try:
        cipher.decrypt(nonce, damaged[16:], damaged[:16])
    except InvalidTag:
        return
    raise ValueError("AES-GCM returned plaintext for the altered fixture tag")


def main():
    fixture = json.loads((HERE / "msg-02.json").read_text())
    key, base_iv = channel_material()
    check("direction", fixture["direction"], "c2s")
    check("traffic key", key.hex(), fixture["key"])
    check("base IV", base_iv.hex(), fixture["base_iv"])
    body = (HERE / "first-get-endpoints-body.bin").read_bytes()
    # The first service timestamp is one second after the Issue response.
    check("native GetEndpoints encoding", get_endpoints_body(check_opening.RESPONSE_TIME + 10_000_000), body)
    check("fixture starting states", [(c["previous_sequence"], c["previous_epoch"])
                                      for c in fixture["cases"]], [(1, 0), (LAST_SEQUENCE, 0)])
    for case in fixture["cases"]:
        check_case(case, check_opening.CHANNEL, check_opening.TOKEN, AESGCM(key), base_iv, body)
    print("PASS: first MSG and sequence-rollover MSG match the fixed wire bytes; "
          "both authenticate GetEndpoints and reject a modified tag")


if __name__ == "__main__":
    main()
