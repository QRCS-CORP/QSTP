"""
/* 2025-2026 Quantum Resistant Cryptographic Solutions Corporation
 * All Rights Reserved.
 *
 * NOTICE:
 * This software and all accompanying materials are the exclusive property of
 * Quantum Resistant Cryptographic Solutions Corporation (QRCS). The intellectual
 * and technical concepts contained herein are proprietary to QRCS and are
 * protected under applicable Canadian, U.S., and international copyright,
 * patent, and trade secret laws.
 *
 * CRYPTOGRAPHIC ALGORITHMS AND IMPLEMENTATIONS:
 * - This software includes implementations of cryptographic primitives and
 *   algorithms that are standardized or in the public domain, such as AES
 *   and SHA-3, which are not proprietary to QRCS.
 * - This software also includes cryptographic primitives, constructions, and
 *   algorithms designed by QRCS, including but not limited to RCS, SCB, CSX, QMAC, and
 *   related components, which are proprietary to QRCS.
 * - All source code, implementations, protocol compositions, optimizations,
 *   parameter selections, and engineering work contained in this software are
 *   original works of QRCS and are protected under this license.
 *
 * LICENSE AND USE RESTRICTIONS:
 * - This software is licensed under the Quantum Resistant Cryptographic Solutions
 *   Public Research and Evaluation License (QRCS-PREL), 2025-2026.
 * - Permission is granted solely for non-commercial evaluation, academic research,
 *   cryptographic analysis, interoperability testing, and feasibility assessment.
 * - Commercial use, production deployment, commercial redistribution, or
 *   integration into products or services is strictly prohibited without a
 *   separate written license agreement executed with QRCS.
 * - Licensing and authorized distribution are solely at the discretion of QRCS.
 *
 * EXPERIMENTAL CRYPTOGRAPHY NOTICE:
 * Portions of this software may include experimental, novel, or evolving
 * cryptographic designs. Use of this software is entirely at the user's risk.
 *
 * DISCLAIMER:
 * THIS SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO WARRANTIES OF MERCHANTABILITY, FITNESS
 * FOR A PARTICULAR PURPOSE, SECURITY, OR NON-INFRINGEMENT. QRCS DISCLAIMS ALL
 * LIABILITY FOR ANY DIRECT, INDIRECT, INCIDENTAL, OR CONSEQUENTIAL DAMAGES
 * ARISING FROM THE USE OR MISUSE OF THIS SOFTWARE.
 *
 * FULL LICENSE:
 * This software is subject to the Quantum Resistant Cryptographic Solutions
 * Public Research and Evaluation License (QRCS-PREL), 2025-2026. The complete license terms
 * are provided in the accompanying LICENSE file or at https://www.qrcscorp.ca.
 *
 * Written by: John G. Underhill
 * Contact: contact@qrcscorp.ca
 */

"""

import json
import re
import socket
import struct
import subprocess
import sys
import tempfile
from pathlib import Path


def require(ok, message):
    """Keep evidence checks active even with Python optimization."""
    if not ok:
        raise ValueError(message)


def pair():
    """Create one local connected TCP pair with OS-selected ports."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        client.connect(listener.getsockname())
        server, address = listener.accept()
        require(address == client.getsockname(), "unexpected peer")
        return client, server


def launch(exe, role, channels, work, log):
    """Pass only one role's socket descriptors to an isolated endpoint."""
    fds = tuple(s.fileno() for s in channels)
    return subprocess.Popen([exe, role, *map(str, fds), work / (role + ".log")],
                            cwd=work, stdin=subprocess.DEVNULL, pass_fds=fds,
                            stdout=log, stderr=subprocess.STDOUT)


def endpoint(log, work, role, pid):
    """Independently check role, outcome, wire fields and application markers."""
    lines = log.read_text(encoding="ascii").splitlines()
    profile = "dilithium-s5_kyber-s5_rcs-256_sha3-256"
    require(lines[0] == f"QSTP public peer {role} pid={pid} profile={profile}", "identity")
    require(lines[1:3] == ["KEX status=0 tx=2 rx=2"] * 2, "KEX completion")
    require(lines[-1] == "Peer summary PASS 6/6", "peer summary")
    expected = ["AT-07", "AT-08-A", "AT-08-B", "AT-15-A", "AT-15-B", "SR-04"]
    phases = [x.split()[1] for x in lines if x.startswith("[PASS] ")]
    require(phases == expected and len(lines) == 16, "endpoint diagnostics or missing phase")
    require((work / (role + ".log")).read_bytes().count(b"QSTP public peer complete") == 1,
            "production logger marker")
    records = {}
    for line in lines:
        if not line.startswith("RECORD "):
            continue
        m = re.fullmatch(r"RECORD (TX|RX) ([AB]) ([12]) ([0-9a-f]{42}) ([0-9a-f]{16})", line)
        require(m, "record syntax")
        direction, stream, generation, header, payload = m.groups()
        who = role if direction == "TX" else ("S" if role == "C" else "C")
        slot = (stream, who, int(generation))
        require(slot not in records, "duplicate observation")
        sequence = 3 if generation == "1" else (5 if who == "C" else 4)
        utc = int.from_bytes(bytes.fromhex(header)[13:], "little")
        require(utc > 0 and header == struct.pack("<BIQQ", 4, 40, sequence, utc).hex(),
                "independent 21-byte header fixture")
        marker = bytes([ord(stream), 0, ord(who), 255, int(generation), 147, 17, 0])
        require(payload == marker.hex(), "binary marker mismatch")
        records[slot] = (header, payload)
    require(set(records) == {("A", "C", 1), ("A", "S", 1), ("B", "C", 1),
                             ("B", "S", 1), ("A", "C", 2), ("A", "S", 2)}, "channel set")
    return records


def exchange(exe, out, work):
    """Run one coordinated exchange and reconcile both endpoint observations."""
    ca, sa = pair()
    cb, sb = pair()
    cc, sc = socket.socketpair()
    client = server = None
    try:
        with ca, sa, cb, sb, cc, sc, (out / "client.log").open("xb") as c, (out / "server.log").open("xb") as s:
            server = launch(exe, "S", (sa, sb, sc), work, s)
            client = launch(exe, "C", (ca, cb, cc), work, c)
        client_status = client.wait(timeout=90)
        server_status = server.wait(timeout=10)
        require(client_status == server_status == 0, f"peer exits {client_status} {server_status}")
        require(client.pid != server.pid, "process identity")
        sent = endpoint(out / "client.log", work, "C", client.pid)
        received = endpoint(out / "server.log", work, "S", server.pid)
        require(sent == received, "endpoint observations differ")
        result = {"client_pid": client.pid, "server_pid": server.pid,
                  "profile": "03", "connections": 2, "matched_records": len(sent),
                  "production_log_markers": 2, "result": "pass"}
        (out / "summary.json").write_text(json.dumps(result, indent=2) + "\n", encoding="ascii")
        print("PASS separate public endpoint observations and six matched records")
    finally:
        if client and client.poll() is None:
            client.kill()
            client.wait()
        if server and server.poll() is None:
            server.kill()
            server.wait()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as scratch:
        exchange(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(), Path(scratch))
