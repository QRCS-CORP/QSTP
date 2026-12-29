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
import os
import secrets
import struct
import subprocess
import time
from pathlib import Path

OPENSSL = Path("openssl-src/apps/openssl").resolve()
FAMILIES = {"ml": ("ML-DSA-87", 8, 4627), "slh": ("SLH-DSA-SHAKE-256f", 14, 49856)}


def require(condition, reason):
    """Fail closed even when Python assertion optimization is enabled."""
    if not condition:
        raise ValueError(reason)


def generate(work, family):
    """Create ephemeral DER inputs and independently sign the two QSTP messages."""
    algorithm, scheme, sigbytes = FAMILIES[family]
    work.mkdir(mode=0o700)
    config = work / "openssl.cnf"
    config.write_text("[req]\ndistinguished_name=dn\n[dn]\n", encoding="ascii")

    def ssl(*args):
        """Capture OpenSSL output privately, returning only the requested data."""
        proc = subprocess.run([OPENSSL, *args], cwd=work, capture_output=True,
                              env={**os.environ, "OPENSSL_CONF": str(config)}, check=False)
        require(proc.returncode == 0, f"{algorithm} OpenSSL {args[0]} failed for {args[-1]}")
        return proc.stdout

    version = ssl("version").decode().strip()
    require(version.startswith("OpenSSL 3.5.5 "), "OpenSSL version mismatch")
    ssl("genpkey", "-algorithm", algorithm, "-out", "ca.key")
    ssl("req", "-x509", "-new", "-key", "ca.key", "-days", "2", "-set_serial", "1",
        "-subj", "/CN=QSTP PA02 Test CA", "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-addext", "subjectKeyIdentifier=hash",
        "-out", "ca.pem")
    ssl("genpkey", "-algorithm", algorithm, "-out", "signer.key")
    ssl("genpkey", "-algorithm", algorithm, "-out", "unrelated.key")
    ssl("req", "-new", "-key", "signer.key", "-subj", "/CN=QSTP PA02 Test Signer", "-out", "signer.csr")
    (work / "extensions").write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                                     "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n", encoding="ascii")
    ssl("x509", "-req", "-in", "signer.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-set_serial", "2",
        "-days", "1", "-extfile", "extensions", "-out", "signer.pem")
    ssl("verify", "-check_ss_sig", "-CAfile", "ca.pem", "-no-CApath", "-no-CAstore", "signer.pem")
    ssl("x509", "-in", "ca.pem", "-outform", "DER", "-out", "anchor.der")
    ssl("x509", "-in", "signer.pem", "-outform", "DER", "-out", "signer.der")
    ssl("pkcs8", "-topk8", "-nocrypt", "-in", "signer.key", "-outform", "DER", "-out", "key.der")
    ssl("pkcs8", "-topk8", "-nocrypt", "-in", "unrelated.key", "-outform", "DER", "-out", "other.der")
    for name in ("anchor.der", "signer.der", "key.der", "other.der"):
        require(0 < (work / name).stat().st_size <= 65536, f"Invalid {name} size")
    signer = ssl("x509", "-inform", "DER", "-in", "signer.der", "-noout", "-pubkey")
    require(signer == ssl("pkey", "-inform", "DER", "-in", "key.der", "-pubout"), "Signer mismatch")
    require(signer != ssl("pkey", "-inform", "DER", "-in", "other.der", "-pubout"), "Key collision")

    # The native profile stays 03 in both jobs. See qstp_root_certificate_hash and
    # qstp_root_certificate_serialize. No output from the implementation is an oracle.
    ssl("genpkey", "-algorithm", "ML-DSA-87", "-out", "native.key")
    ssl("pkey", "-in", "native.key", "-pubout", "-out", "native.pub")
    spki = ssl("pkey", "-in", "native.key", "-pubout", "-outform", "DER")
    require(spki[:-2592] == bytes.fromhex("30820a32300b060960864801650304031303820a2100"), "Native SPKI mismatch")
    now = int(time.time())
    body = (spki[-2592:] + b"QSTP PA02 Test Root".ljust(32, b"\0") + secrets.token_bytes(16)
            + struct.pack("<QQBB", now - 300, now + 86400, 3, 1))
    digest = hashlib.sha3_256(body).digest()
    (work / "digest").write_bytes(digest)
    ssl("pkeyutl", "-sign", "-rawin", "-inkey", "native.key", "-in", "digest", "-out", "native.sig")
    ssl("pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", "native.pub", "-in", "digest", "-sigfile", "native.sig")
    signed = (work / "native.sig").read_bytes()
    require(len(signed) == 4627 and len(body) == 2658, "Native root width mismatch")
    (work / "root.qrr").write_bytes(signed + digest + body)

    # The detached authorization signs the request. Its on-disk header also records the signature size.
    fingerprint = hashlib.sha3_256((work / "signer.der").read_bytes()).digest()
    domain = b"QSTPPKI1" + bytes([scheme])
    request = domain + digest + fingerprint
    (work / "request").write_bytes(request)
    ssl("pkeyutl", "-sign", "-rawin", "-inkey", "signer.key", "-in", "request", "-out", "proof.sig")
    ssl("pkeyutl", "-verify", "-rawin", "-certin", "-inkey", "signer.pem", "-in", "request", "-sigfile", "proof.sig")
    signature = (work / "proof.sig").read_bytes()
    require(len(signature) == sigbytes and len(request) == 73, "Detached signature width mismatch")
    (work / "proof.qrp").write_bytes(domain + struct.pack("<H", sigbytes) + fingerprint + signature)

    public = {}
    for name in ("root.qrr", "proof.qrp", "request", "signer.der", "anchor.der"):
        data = (work / name).read_bytes()
        public[name] = {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
    return {"openssl": version, "external_signer": algorithm, "scheme": scheme, "native_profile": 3,
            "checks": ["chain", "signer_key_match", "unrelated_key_distinct", "native_signature",
                       "detached_signature", "field_lengths"], "public_inputs": public}
