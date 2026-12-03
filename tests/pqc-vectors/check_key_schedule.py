# SPDX-License-Identifier: MPL-2.0
"""Verify a public, synthetic fixture for section 11 of the November 2026 draft."""

import argparse
import hashlib
import hmac
import json
from pathlib import Path
import subprocess


def python_hkdf(shared_secret, salt, info):
    # The draft needs 44 bytes, so HKDF-Expand uses two SHA-256 blocks.
    prk = hmac.digest(salt, shared_secret, "sha256")
    first = hmac.digest(prk, info + b"\x01", "sha256")
    second = hmac.digest(prk, first + info + b"\x02", "sha256")
    return first + second[:12]


def openssl_hkdf(executable, shared_secret, salt, info):
    # Every argument passed to the CLI here is public fixture data.
    return subprocess.check_output([
        executable, "kdf", "-binary", "-keylen", "44", "-digest", "SHA256",
        "-kdfopt", "mode:EXTRACT_AND_EXPAND",
        "-kdfopt", "hexkey:" + shared_secret.hex(),
        "-kdfopt", "hexsalt:" + salt.hex(),
        "-kdfopt", "hexinfo:" + info.hex(), "HKDF",
    ])


def check(label, actual, expected):
    if actual != expected:
        raise SystemExit(f"FAIL: {label} differs from the fixture")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--openssl", metavar="EXECUTABLE",
                        help="also verify the vector with the OpenSSL 3.x+ CLI")
    args = parser.parse_args()
    fixture_path = Path(__file__).with_name("key-schedule-02.json")
    fixture = json.loads(fixture_path.read_text(encoding="ascii"))
    inputs = fixture["inputs"]
    client = bytes.fromhex(inputs["client_nonce"])
    server = bytes.fromhex(inputs["server_nonce"])
    shared_secret = bytes.fromhex(inputs["shared_secret"])
    check("input lengths", (len(client), len(server), len(shared_secret)), (1184, 1184, 32))
    check("synthetic server padding", server[1088:], bytes(96))

    transcript = client + server
    expected = fixture["expected"]
    salt = hashlib.sha256(transcript).digest()
    check("Python transcript salt", salt.hex(), expected["salt"])
    if args.openssl:
        openssl_salt = subprocess.check_output(
            [args.openssl, "dgst", "-sha256", "-binary"], input=transcript)
        check("OpenSSL transcript salt", openssl_salt.hex(), expected["salt"])
    for direction in ("c2s", "s2c"):
        info = ("open62541-private-PQC-UASC-v2/" + direction).encode("ascii")
        key = bytes.fromhex(expected[direction]["key"])
        iv = bytes.fromhex(expected[direction]["base_iv"])
        check(direction + " expected lengths", (len(key), len(iv)), (32, 12))
        check("Python " + direction, python_hkdf(shared_secret, salt, info), key + iv)
        if args.openssl:
            material = openssl_hkdf(args.openssl, shared_secret, openssl_salt, info)
            check("OpenSSL " + direction, material, key + iv)
    backends = "Python and OpenSSL" if args.openssl else "Python"
    print(f"PASS ({backends}): transcript salt, both directional keys and base IVs")


if __name__ == "__main__":
    main()
