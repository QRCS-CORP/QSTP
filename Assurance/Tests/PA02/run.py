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

import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile

from fixtures import generate, require

QSC = "1a84e4d21b39bca680b08a7ce67c4ed185c7426b"
OPENSSL = "67b5686b4419b4cb8caa502711c41815f5279751"
SELECTION = "2c0ab70889a6f575b6b855909839640bb5720470428f07dedfceea797116f0df"
HERE = Path(__file__).resolve().parent
BUILD = Path(os.environ["RUNNER_TEMP"]) / "pa02-build"
FILES = ("inputs.json", "build.log", "verdicts.log", "summary.json")


def command(*args):
    """Read one tool version or Git identifier, rejecting command errors."""
    return subprocess.check_output(args, text=True).strip()


def canonical(value):
    """Follow the published manifest's digest convention."""
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False,
                                     separators=(",", ":")).encode()).hexdigest()


def save(path, value):
    """Write only the public report fields supplied by the caller."""
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def validate(mode, inputs):
    """Check the evidence boundary and, separately, the one-run product release gate."""
    env = os.environ
    require(env["GITHUB_REPOSITORY"] == "QRCS-CORP/QSTP" and env["GITHUB_RUN_ATTEMPT"] == "1",
            "Public first attempts only")
    require(platform.machine() == "x86_64" and env["ImageOS"] == "ubuntu24", "Runner mismatch")
    inputs.update({key: env[key] for key in ("GITHUB_SHA", "GITHUB_RUN_ID", "GITHUB_RUN_NUMBER",
                                            "GITHUB_RUN_ATTEMPT", "ImageOS", "ImageVersion")})
    require(command("git", "rev-parse", "HEAD") == env["GITHUB_SHA"], "Checkout mismatch")
    record = json.loads(Path("Assurance/campaign.json").read_text())
    manifest = json.loads(Path("Assurance/MANIFEST.json").read_text())["residual_execution_manifest"]
    frozen = record["residual_execution_manifest"]
    inputs["manifest_sha256"] = canonical(frozen)
    require(inputs["manifest_sha256"] == manifest["sha256"] and frozen["scope_status"] == "frozen",
            "Frozen manifest mismatch")
    paths = {"Source": "source_tree", "Source/QSTP": "native_tree",
             "Source/Tests": "test_tree", "CMakeLists.txt": "cmake_blob"}
    inputs["objects"] = {path: command("git", "rev-parse", "HEAD:" + path) for path in paths}
    for path, field in paths.items():
        require(inputs["objects"][path] == frozen["baseline"][field], f"Changed input {path}")
    inputs["qsc"] = command("git", "-C", "qsc-dependency", "rev-parse", "HEAD")
    require(inputs["qsc"] == QSC == frozen["baseline"]["qsc_revision"], "QSC mismatch")
    if mode != "bounds":
        inputs["openssl"] = command("git", "-C", "openssl-src", "rev-parse", "HEAD")
        require(inputs["openssl"] == OPENSSL, "OpenSSL source mismatch")
    jobs = {job["job_id"]: job for job in frozen["jobs"]}
    selected = {key: job["test_ids"] for key, job in jobs.items()}
    require(len(frozen["jobs"]) == 3 and canonical(selected) == SELECTION, "Case allocation mismatch")
    excluded = set(frozen["selection"]["excluded_leaf_ids"])
    require(len(excluded) == 58 and all(excluded.isdisjoint(ids) for ids in selected.values()),
            "Completed case selected")
    inputs["tool_version"] = "GCC {}, CMake {}, Ninja {}".format(
        command("gcc-13", "-dumpfullversion"), command("cmake", "--version").split()[2],
        command("ninja", "--version"))
    inputs["python"] = platform.python_version()
    inputs["profile_id"] = frozen["baseline"]["default_profile"]
    require(inputs["profile_id"] == 3, "Unexpected profile")
    if mode == "preflight":
        inputs["allocation"] = {key: len(ids) for key, ids in selected.items()}
        return []
    job = jobs["QSTP-" + mode.upper()]
    require(env["GITHUB_EVENT_NAME"] == "workflow_dispatch" and env["GITHUB_REF"] == "refs/heads/main"
            and frozen["dispatch_allowed"] is True and manifest["dispatch_allowed"] is True
            and frozen.get("authorized_run_number") == int(env["GITHUB_RUN_NUMBER"])
            and job["execution_status"] == "not_run" and job["run_id"] is None
            and not job["evidence_ids"] and job["resource_limits"]["attempts"] == 1,
            "No unused PA-03 authorization for this run")
    require(job["profile_id"] == 3 and job["tool_version"] == inputs["tool_version"], "Toolchain drift")
    require(job["artifact_paths"] == [f"evidence/{mode}/{name}" for name in (*FILES, "SHA256SUMS.txt")],
            "Evidence contract mismatch")
    for path, digest in frozen["preflight"]["runner_sha256"].items():
        require(hashlib.sha256(Path(path).read_bytes()).hexdigest() == digest, f"Changed runner {path}")
    inputs["job_id"] = job["job_id"]
    return job["test_ids"]


def build(mode, log):
    """Build selectors without the native test main or any automatic test target."""
    def step(*args, cwd=None):
        print("+", *args, file=log, flush=True)
        subprocess.run(args, cwd=cwd, check=True, stdout=log, stderr=subprocess.STDOUT)

    step("cmake", "-G", "Ninja", "-S", HERE, "-B", BUILD, "-DCMAKE_BUILD_TYPE=Release",
         "-DCMAKE_C_COMPILER=gcc-13")
    step("cmake", "--build", BUILD, "--verbose", "--parallel", "3", "--target", "pki-select")
    if mode != "bounds":
        step("cmake", "--build", BUILD, "--verbose", "--target", "provision-select")
        step("./Configure", "linux-x86_64", "no-shared", "no-tests", cwd="openssl-src")
        step("make", "-s", "-j3", "build_generated", cwd="openssl-src")
        step("make", "-s", "-j3", "apps/openssl", cwd="openssl-src")


def accepted(lines, expected):
    """Require a one-to-one match in the declared order and reject all other output."""
    observed = []
    for line in lines.splitlines():
        line = line.strip()
        if not line or line.startswith("[INFO] "):
            continue
        match = re.fullmatch(r"\[PASS\] (\d{2}\.\d{2}\.\d{3})  .+", line)
        if not match:
            return False
        observed.append(match[1])
    return observed == expected and len(set(observed)) == len(expected)


def parser_controls():
    """Use invented text only. Never invoke a selector during preparation."""
    sample = "[PASS] 99.99.991  synthetic\n"
    ids = ["99.99.991"]
    require(accepted(sample, ids) and not accepted("", ids) and not accepted(sample + sample, ids)
            and not accepted(sample.replace("PASS", "FAIL"), ids)
            and not accepted(sample + "[PASS] 99.99.992  outside\n", ids)
            and not accepted(sample + "[SKIP] omitted\n", ids), "Verdict parser control failed")


def execute(mode, work, log):
    """Call the two direct-entry programs at most once each in a released job."""
    def invoke(binary, *args):
        return subprocess.run([BUILD / binary, *args], cwd=work, stdout=log,
                              stderr=subprocess.STDOUT, check=False).returncode

    if mode == "bounds":
        return [invoke("pki-select", "bounds")]
    family = mode.split("-")[1]
    scratch = work / "provision"
    scratch.mkdir(mode=0o700)
    first = invoke("provision-select", family, "signer.der", "anchor.der", "key.der", scratch)
    second = invoke("pki-select", family, "root.qrr", "proof.qrp", "signer.der", "anchor.der", "key.der", "other.der")
    return [first, second]


def main(mode):
    """Keep credentials in temporary storage. Seal a five-file evidence bundle on exit."""
    require(mode in ("preflight", "bounds", "pki-ml", "pki-slh"), "Unknown selection")
    os.umask(0o077)
    out = Path("evidence") / mode
    out.mkdir(parents=True)
    inputs = {"selection": mode, "fixtures": {}}
    report = {"selection": mode, "product_invoked": False, "result": "failed"}
    verdicts = out / "verdicts.log"
    verdicts.touch()
    (out / "build.log").touch()
    try:
        expected = validate(mode, inputs)
        inputs["test_ids"] = expected
        if mode == "preflight":
            parser_controls()
            report["synthetic_verdict_controls"] = "passed"
        with (out / "build.log").open("w") as log:
            build(mode, log)
        with tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"]) as temp:
            work = Path(temp)
            if mode == "preflight":
                inputs["fixtures"]["ml"] = generate(work / "ml", "ml")
                inputs["fixtures"]["slh"] = generate(work / "slh", "slh")
                verdicts.write_text("[INFO] Preparation only. No product cases requested.\n")
            else:
                if mode != "bounds":
                    family = mode.split("-")[1]
                    work = work / family
                    inputs["fixtures"][family] = generate(work, family)
                with verdicts.open("wb") as log:
                    report["product_invoked"] = True
                    report["exit_codes"] = execute(mode, work, log)
                require(not any(report["exit_codes"]) and accepted(verdicts.read_text(), expected),
                        "Selector exit or verdict mismatch")
        report["result"] = "prepared" if mode == "preflight" else "passed"
        report["accepted_product_verdicts"] = len(expected)
    finally:
        save(out / "inputs.json", inputs)
        save(out / "summary.json", report)
        (out / "SHA256SUMS.txt").write_text("".join(
            hashlib.sha256((out / name).read_bytes()).hexdigest() + "  " + name + "\n" for name in FILES))
        print(json.dumps(report))


if __name__ == "__main__":
    main(sys.argv[1])
