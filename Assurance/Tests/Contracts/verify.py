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

import gzip
import hashlib
import json
from pathlib import Path
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
ARCHIVES = HERE.parents[1] / "Results" / "PA02"
REVISION = "61837e7e3baad1779aaa707c1323693a1bd6ae9d"
BASE = ["f57dcda40d0e5af6eac4a56e65f922e1d7bd4a10", "8bf4e7630f7aada0698217c51ce2759e0574a4fa"]


def require(ok, reason):
    """Reject a missing or inconsistent observation even in optimized Python."""
    if not ok:
        raise ValueError(reason)


def digest(data):
    """Compute the SHA-256 of an unchanged byte sequence."""
    return hashlib.sha256(data).hexdigest()


def retained(number, size, sha, job):
    """Validate GitHub identity and all packaged member digests without extraction."""
    path = ARCHIVES / f"{number}.zip"
    require(path.stat().st_size == size and digest(path.read_bytes()) == sha, "archive identity")
    with ZipFile(path) as z:
        members = {k: z.read(k) for k in z.namelist()}
        require(len(members) == len(z.namelist()), "duplicate archive member")
    hashes = members.pop("SHA256SUMS").decode().splitlines()
    require(sorted(hashes) == sorted(f"{digest(v)}  ./{k}" for k, v in members.items()), "member digest")
    host = members["host.txt"].decode().splitlines()
    require(host[:3] == [REVISION, *BASE] and f"52673744393 1 {job}" in host, "host identity")
    inputs = {v[66:]: v[:64] for v in members["inputs.sha256"].decode().splitlines()}
    require(inputs["Assurance/campaign.json"] == "1615e8d22f278a4ac866fd7b87dbe827d0c0c482c556e8750a3b08d45e24ea23",
            "branch register")
    require(inputs[".github/workflows/qstp-pa02-contracts.yml"] ==
            "67665d7877caa1831b0c9b2b151478f5ed9ee16c9da5fa624d6aa9dacfa34fcd", "workflow")
    for name in ("CMakeLists.txt", "peer.c", "peers.py", "QSTP_Ordinal.c", "extract.py"):
        require(inputs["Assurance/Tests/Contracts/" + name] == digest((HERE / name).read_bytes()), name)
    return members


def ordinal():
    """Read CBMC 6.6.0 output with separate terminal and assertion status spellings."""
    files = retained(18208369663, 12207, "5da9351f875c6e549381a1952eda2025ffad0fe1920d0f30bb12d89a9aefadf8", "ordinal")
    require(files["ordinal-input/QSTP_Ordinal.c"] == (HERE / "QSTP_Ordinal.c").read_bytes(), "adapter")
    require(files["version.txt"].startswith(b"6.6.0 ") and files["ordinal.stderr"] == b"", "solver diagnostics")
    data = json.loads(files["ordinal.json"])
    require([x["cProverStatus"] for x in data if "cProverStatus" in x] == ["success"], "final status")
    require([x["messageText"] for x in data if "messageText" in x][-1] == "VERIFICATION SUCCESSFUL", "final message")
    rows = [item for x in data for item in x.get("result", [])]
    names = ["QSTP_HEADER_ADMIT", "QSTP_HEADER_FIELDS", "QSTP_HEADER_STEP",
             "QSTP_RECORD_ADMIT", "QSTP_RECORD_FIELDS", "QSTP_RECORD_STEP", "QSTP_RECORD_UNIQUE"]
    require([x["description"] for x in rows] == names, "property names")
    require(len({x["property"] for x in rows}) == 7 and all(x["status"] == "SUCCESS" for x in rows),
            "individual statuses")
    return {x["description"]: x["status"] for x in rows}


def markers(files, role, origin, other):
    """Read one retained log and check the declared record fields and marker bytes."""
    log = files[role + ".log"].decode().splitlines()
    summary = json.loads(files["summary.json"])
    profile = "dilithium-s5_kyber-s5_rcs-256_sha3-256"
    require(log[0] == f"QSTP public peer {origin} pid={summary[role + '_pid']} profile={profile}", "role")
    require(log[1:3] == ["KEX status=0 tx=2 rx=2"] * 2 and log[-1] == "Peer summary PASS 6/6", "endpoint")
    require(len(log) == 16 and [s.split()[1] for s in log if s.startswith("[PASS] ")] ==
            ["AT-07", "AT-08-A", "AT-08-B", "AT-15-A", "AT-15-B", "SR-04"], "phase list")
    result = {}
    for line in log:
        if line.startswith("RECORD "):
            _, action, channel, step, header, marker = line.split()
            require(action in ("TX", "RX"), "direction")
            sender = origin if action == "TX" else other
            key = channel + step + sender
            raw = bytes.fromhex(header)
            seq = 3 if step == "1" else (5 if sender == "C" else 4)
            require(key not in result and len(raw) == 21 and raw[:5] == b"\x04\x28\x00\x00\x00", "framing")
            require(int.from_bytes(raw[5:13], "little") == seq and any(raw[13:]), "ordinal and time")
            require(bytes.fromhex(marker) == bytes([ord(channel), 0, ord(sender), 255, int(step), 147, 17, 0]),
                    "payload")
            result[key] = (header, marker)
    require(set(result) == {"A1C", "A1S", "B1C", "B1S", "A2C", "A2S"}, "record set")
    return result


def counters(files):
    """Count unique instrumented production lines, taken branches and function entries by unit."""
    totals = {}
    for name, raw in files.items():
        if name.startswith("gcov/"):
            unit = name[5:].removesuffix(".gcov.json.gz")
            entry, = [f for f in json.loads(gzip.decompress(raw))["files"] if f["file"].endswith("/Source/QSTP/" + unit)]
            lines = entry["lines"]
            branches = [b for line in lines for b in line["branches"]]
            functions = entry["functions"]
            totals[unit] = [len({x["line_number"] for x in lines if x["count"] > 0}),
                            len({x["line_number"] for x in lines}),
                            sum(x["count"] > 0 for x in branches), len(branches),
                            sum(x["execution_count"] > 0 for x in functions), len(functions)]
    require(len(totals) == 8 and totals["logger.c"][0] > 0, "production scope")
    totals["total"] = [sum(column) for column in zip(*totals.values())]
    return totals


def peers():
    """Compare two saved logs and recover only the counters from the same invocation."""
    files = retained(18209740221, 40438, "7b51ab7ee2cdfa737789be96a8ae920108c589b6b329e40d009903d1516a1f3b", "peers")
    require(b"1a84e4d21b39bca680b08a7ce67c4ed185c7426b" in files["host.txt"], "QSC pin")
    s = json.loads(files["summary.json"])
    require(s["client_pid"] != s["server_pid"] and s["result"] == "pass" and s["matched_records"] == 6 and
            s["connections"] == 2 and s["production_log_markers"] == 2 and s["profile"] == "03", "summary")
    require(markers(files, "client", "C", "S") == markers(files, "server", "S", "C"), "correspondence")
    commands = json.loads(gzip.decompress(files["commands.json.gz"]))
    require(len(commands) == 190 and all("-fsanitize=address,undefined" in x["command"]
            and "QSTP_TEST_RUNNER" not in x["command"] for x in commands), "instrumentation")
    require(sum("/Source/QSTP/" in x["file"] for x in commands) == 8, "production unit count")
    return {"summary": s, "image_sha256": files["image.sha256"].decode().split()[0], "gcov": counters(files)}


if __name__ == "__main__":
    print(json.dumps({"ordinal": ordinal(), "peers": peers()}, indent=2))
