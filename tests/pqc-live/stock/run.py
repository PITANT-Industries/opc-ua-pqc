# SPDX-License-Identifier: MPL-2.0
"""Build the pinned upstream client and current fork server, then run one local Read."""

import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
UPSTREAM = "93c3bdfc9ea4718b503c6cbf57876237addd0f2c"  # open62541 v1.5.10
OPENSSL = os.environ.get("OPENSSL", "openssl")


def build(source, out, pq):
    mode = "ON" if pq else "OFF"
    args = ["cmake", "-S", str(HERE), "-B", str(out), "-DSTACK_SOURCE=" + str(source),
            "-DUA_ENABLE_ENCRYPTION=OPENSSL", "-DCMAKE_BUILD_TYPE=Release",
            "-DCMAKE_INTERPROCEDURAL_OPTIMIZATION=OFF"]
    if pq:
        args.append("-DUA_ENABLE_EXPERIMENTAL_PQC_KEM=ON")
    if os.environ.get("OPENSSL_ROOT_DIR"):
        args.append("-DOPENSSL_ROOT_DIR=" + os.environ["OPENSSL_ROOT_DIR"])
    print(f"Building {source.name} (experimental policy {mode})", flush=True)
    for command in (args, ["cmake", "--build", str(out), "--parallel", "4", "--target", "probe"]):
        p = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if p.returncode:
            raise RuntimeError(p.stdout[-12000:])
    return out / "probe"


def make_identities(directory):
    # Only the public raw ML-DSA key enters the binding. The DER prefix also checks
    # that OpenSSL emitted the expected OID, absent parameters and BIT STRING size.
    mldsa65 = bytes.fromhex("308207b2300b0609608648016503040312038207a100")
    for role in ("client", "server"):
        def ssl(*args):
            return subprocess.check_output([OPENSSL, *args], cwd=directory)

        ssl("genpkey", "-algorithm", "EC", "-pkeyopt", "group:P-256", "-out", role + ".ec")
        ssl("req", "-new", "-x509", "-sha256", "-days", "1", "-key", role + ".ec",
            "-subj", "/O=OPC UA PQC Tests/CN=OPC UA stock test " + role,
            "-outform", "DER", "-out", role + ".der",
            "-addext", "basicConstraints=critical,CA:FALSE",
            "-addext", "keyUsage=critical,digitalSignature,nonRepudiation,keyAgreement,keyCertSign",
            "-addext", "extendedKeyUsage=" + role + "Auth", "-addext",
            "subjectAltName=URI:urn:pitant:stock-test:" + role + ",IP:127.0.0.1")
        ssl("genpkey", "-algorithm", "ML-DSA-65", "-out", role + ".dsa")
        public = ssl("pkey", "-in", role + ".dsa", "-pubout", "-outform", "DER")
        if not public.startswith(mldsa65) or len(public) != len(mldsa65) + 1952:
            raise ValueError("Unexpected ML-DSA-65 public key format")
        (directory / (role + ".raw")).write_bytes(public[len(mldsa65):])


def exercise(client, server, credentials):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    url = f"opc.tcp://127.0.0.1:{port}"
    logfile = credentials / "server.log"
    with logfile.open("w") as log:
        proc = subprocess.Popen([str(server), url, str(port)], cwd=credentials,
                                stdout=log, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 15
            while not (credentials / "ready").exists():
                if proc.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError("Server startup failed\n" + logfile.read_text()[-6000:])
                time.sleep(0.05)
            p = subprocess.run([str(client), url], cwd=credentials, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, text=True, timeout=25)
            if p.returncode:
                raise RuntimeError(p.stdout[-6000:] + "\nServer log\n" + logfile.read_text()[-6000:])
            print(p.stdout.splitlines()[-1], flush=True)
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
        if proc.returncode:
            raise RuntimeError("Server shutdown failed\n" + logfile.read_text()[-6000:])


def main():
    with tempfile.TemporaryDirectory(prefix="ua-pqc-stock-") as tmp:
        work = Path(tmp)
        upstream = work / "upstream"
        upstream.mkdir()
        tar = work / "source.tar"
        subprocess.run(["git", "-C", str(ROOT), "archive", "--format=tar", "--output", str(tar),
                        UPSTREAM], check=True)
        subprocess.run(["tar", "-xf", str(tar), "-C", str(upstream)], check=True)
        client = build(upstream, work / "stock-build", False)
        server = build(ROOT, work / "fork-build", True)
        identity = work / "credentials"
        identity.mkdir(mode=0o700)
        make_identities(identity)
        exercise(client, server, identity)


if __name__ == "__main__":
    main()
