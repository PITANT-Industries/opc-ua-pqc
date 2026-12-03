# SPDX-License-Identifier: MPL-2.0
"""Run the separate-process Session demo with temporary loopback identities."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import math
import os
from pathlib import Path
import platform
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from stock.run import OPENSSL, make_identities


def build(directory, pqc):
    configure = [
        "cmake", "-S", str(HERE), "-B", str(directory),
        "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_INTERPROCEDURAL_OPTIMIZATION=OFF",
        "-DUA_ENABLE_ENCRYPTION=OPENSSL",
        "-DUA_ENABLE_EXPERIMENTAL_PQC_KEM=" + ("ON" if pqc else "OFF"),
    ]
    if os.environ.get("OPENSSL_ROOT_DIR"):
        configure.append("-DOPENSSL_ROOT_DIR=" + os.environ["OPENSSL_ROOT_DIR"])
    compile_demo = [
        "cmake", "--build", str(directory), "--parallel", "4", "--target",
        "demo_server", "demo_client",
    ]
    for command in (configure, compile_demo):
        result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if result.returncode:
            raise RuntimeError(result.stdout[-16000:])


def listen_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return str(sock.getsockname()[1])


def result_record(output, marker):
    for line in output.splitlines():
        if line.startswith(marker):
            return json.loads(line.removeprefix(marker))
    raise RuntimeError(f"Process did not report {marker.strip()}")


def exercise(build_dir, identities, policy, lifetime_ms, clients=1, untrusted=None):
    port = listen_port()
    lifetime = str(lifetime_ms)
    path = identities / "server.log"
    with path.open("w") as log:
        server = subprocess.Popen(
            [str(build_dir / "demo_server"), port, lifetime],
            cwd=identities, stdout=log, stderr=subprocess.STDOUT,
        )
        try:
            deadline = time.monotonic() + 15
            while "DEMO_READY" not in path.read_text(errors="replace"):
                if server.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError("Server startup failed\n" + path.read_text(errors="replace")[-6000:])
                time.sleep(0.02)

            command = [str(build_dir / "demo_client"), port, lifetime, policy]
            if untrusted is not None:
                command.append("reject-untrusted")

            def run_client(number):
                client = subprocess.run(
                    command, cwd=untrusted or identities,
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    text=True, timeout=max(20, 10 + lifetime_ms / 500),
                )
                if client.returncode:
                    raise RuntimeError(f"Client {number} failed\n" + client.stdout[-6000:] +
                                       "\nServer log\n" + path.read_text(errors="replace")[-6000:])
                return result_record(client.stdout, "DEMO_RESULT ")

            if clients == 1:
                results = [run_client(1)]
            else:
                with ThreadPoolExecutor(max_workers=clients) as workers:
                    results = list(workers.map(run_client, range(1, clients + 1)))
        finally:
            if server.poll() is None:
                server.terminate()
                try:
                    server.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait()
    if server.returncode:
        raise RuntimeError("Server shutdown failed\n" + path.read_text(errors="replace")[-6000:])
    if untrusted is not None:
        return results
    original_tokens = set()
    renewed_tokens = set()
    for result in results:
        if (result["policy"] != policy or result["state"] != "Running" or
                not result["same_session"] or result["token_before"] == result["token_after"]):
            raise RuntimeError("Client did not demonstrate Read, Renew and Read on the same Session")
        original_tokens.add(result["token_before"])
        renewed_tokens.add(result["token_after"])
    if len(original_tokens | renewed_tokens) != 2 * clients:
        raise RuntimeError("Expected distinct issued and renewed channel tokens for every client")
    sizes = {f"{role}_certificate_der_bytes": (identities / f"{role}.der").stat().st_size
             for role in ("client", "server")}
    if policy == "pqc":
        sizes.update({f"{role}_mldsa65_public_key_bytes": (identities / f"{role}.raw").stat().st_size
                      for role in ("client", "server")})
    server_result = result_record(path.read_text(errors="replace"), "DEMO_SERVER_RESULT ")
    return [{**result, **server_result, "public_credentials": sizes} for result in results]


def summarize(results, clients):
    stages = ("discovery", "connect", "read_before", "renew", "read_after")
    for policy, samples in results.items():
        stats = {}
        for stage in stages:
            times = sorted(sample[stage]["ms"] for sample in samples)
            stats[stage] = {
                "p50_ms": statistics.median(times),
                "p95_ms": times[math.ceil(0.95 * len(times)) - 1],
            }
        print("DEMO_SUMMARY " + json.dumps({"policy": policy, "clients": clients,
              "samples": len(samples), **stats}),
              flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--protocol", choices=("both", "pqc", "classical"), default="both")
    parser.add_argument("--samples", type=int, default=1)
    parser.add_argument("--clients", type=int, default=1, help="Concurrent client processes per server.")
    parser.add_argument("--lifetime-ms", type=int, default=3000)
    parser.add_argument("--build-dir", type=Path, help="Reuse a CMake output directory across runs.")
    args = parser.parse_args()
    if not 1 <= args.samples <= 100:
        parser.error("--samples must be between 1 and 100")
    if not 1 <= args.clients <= 16:
        parser.error("--clients must be between 1 and 16")
    if not 500 <= args.lifetime_ms <= 15000:
        parser.error("--lifetime-ms must be between 500 and 15000")
    policies = ("pqc", "classical") if args.protocol == "both" else (args.protocol,)

    with tempfile.TemporaryDirectory(prefix="ua-pqc-session-") as tmp:
        work = Path(tmp)
        build_dir = args.build_dir.resolve() if args.build_dir else work / "build"
        # Classical-only can run even when the PQ endpoint implementation is unavailable.
        build(build_dir, args.protocol != "classical")
        identities = work / "identities"
        identities.mkdir(mode=0o700)
        make_identities(identities)

        openssl = subprocess.check_output([OPENSSL, "version"], text=True).strip()
        print("DEMO_ENVIRONMENT " + json.dumps({"os": platform.system(),
              "release": platform.release(), "architecture": platform.machine(),
              "openssl": openssl, "network": "IPv4 loopback"}), flush=True)

        results = {policy: [] for policy in policies}
        for sample in range(args.samples):
            for policy in policies:
                clients = exercise(build_dir, identities, policy, args.lifetime_ms, clients=args.clients)
                results[policy].extend(clients)
                for number, result in enumerate(clients, 1):
                    print("DEMO_SAMPLE " + json.dumps({"sample": sample + 1, "client": number,
                          "clients": args.clients, **result}), flush=True)
        if args.samples * args.clients > 1:
            summarize(results, args.clients)
        if "pqc" in policies:
            untrusted = work / "substituted-certificate"
            untrusted.mkdir(mode=0o700)
            make_identities(untrusted)
            # Keep the original ML-DSA signing key and approved server binding.
            # Only the client's P-256 certificate and corresponding private key differ.
            for name in ("server.der", "server.raw", "client.dsa", "client.raw"):
                shutil.copyfile(identities / name, untrusted / name)
            result, = exercise(build_dir, identities, "pqc", args.lifetime_ms, untrusted=untrusted)
            print("DEMO_REJECTION " + json.dumps(result), flush=True)


if __name__ == "__main__":
    main()
