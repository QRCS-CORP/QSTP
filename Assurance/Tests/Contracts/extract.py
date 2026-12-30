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
from pathlib import Path
import sys


def checked(path, expected):
    """Read a source only if it matches the reviewed SHA-256."""
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError(f"Unexpected SHA-256 for {path}")
    return data


def section(data, start, end):
    """Extract inclusive, one-based source lines retaining line endings."""
    return b"".join(data.splitlines(keepends=True)[start - 1:end])


def prepare(destination):
    """Emit a standalone proof input in a fresh disposable directory."""
    source = Path("Source/QSTP")
    code = checked(source / "qstp.c", "5bd03336782129ddf42a4eca1f7eba1e23fe6aedeb80f795cd6bfb8074b366e8")
    header = checked(source / "qstp.h", "ce1a71d958defe5d136d52198e04f0663ed97fb0cf8a65f4ad3a215688bf215c")
    template = Path(__file__).with_name("QSTP_Ordinal.c").read_bytes()
    notice = code.decode("utf-8-sig").split("*/", 1)[0].encode() + b"*/\n"
    if not template.startswith(notice):
        raise ValueError("Unexpected public license notice")
    types = [(593, 596), (598, 598), (631, 635), (643, 647), (841, 909), (1024, 1037)]
    declarations = notice + b"\n".join(section(header, first, last) for first, last in types)
    decrypt = section(code, 985, 1053)
    validate = section(code, 1169, 1220)
    digest = {
        "qstp_decrypt_packet": hashlib.sha256(decrypt).hexdigest(),
        "qstp_header_validate": hashlib.sha256(validate).hexdigest(),
    }
    if digest != {
        "qstp_decrypt_packet": "f8cd4c01ef4294995503dda16deffb26cf76b283772d57d2b02aaadad1c262dc",
        "qstp_header_validate": "e9e4b4a5c96555366000e84a4a092225ec1a244992fbe7b41c8122fb145bf3b9",
    }:
        raise ValueError("Unexpected function extraction")
    bodies = notice + section(header, 1253, 1263) + decrypt + b"\n" + section(header, 1300, 1310) + validate
    destination.mkdir(parents=True, exist_ok=False)
    (destination / "QSTP_Ordinal.c").write_bytes(template)
    (destination / "qstp_ordinal_types.inc").write_bytes(declarations)
    (destination / "qstp_ordinal_functions.inc").write_bytes(bodies)
    (destination / "definitions.json").write_text(json.dumps(digest, indent=2) + "\n", encoding="ascii")


if __name__ == "__main__":
    prepare(Path(sys.argv[1]))
