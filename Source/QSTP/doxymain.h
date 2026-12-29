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

#ifndef QSTP_DOXYMAIN_H
#define QSTP_DOXYMAIN_H

/*!
 * \file doxymain.h
 * \brief Main page for the native QSTP protocol documentation.
 */

/*!
 * \mainpage Quantum Secure Tunneling Protocol (QSTP)
 *
 * \section introduction Introduction
 *
 * QSTP authenticates a server to a client and protects application records in both directions.
 * The application provides any required client authentication and access control.
 *
 * \subsection crypto_primitives Cryptographic profiles
 *
 * Both peers must use the same compiled profile. The checked-in family pairs Dilithium with Kyber.
 * The pinned QSC default selects ML-DSA-87 and ML-KEM-1024 (ID 0x03). The protocol retains its
 * original profile names. See qstp.h for the alternative families and their build constraints.
 *
 * The record layer uses RCS-256 and authenticates the serialized header as associated data.
 * Session derivation uses cSHAKE-256. The separate ratchet operation uses cSHAKE-512.
 *
 * \section key_exchange QSTP key exchange
 *
 * Provision the client with the trusted root and the expected server certificate. The client
 * validates the enrolled pair before connecting. The root authority can remain offline during
 * the exchange. Enrollment can also require a separate X.509 authorization proof for the root.
 *
 * - The client sends the server certificate serial number and compiled profile string.
 *   Each peer hashes the concatenated root and server certificate digests with SHA3-256.
 * - The server sends its ephemeral encapsulation key and a signed digest covering the response
 *   header, initial transcript digest and ephemeral public key.
 * - The client sends the encapsulation ciphertext. The shared secret stays local. Each peer
 *   derives directional traffic keys using the shared secret and final transcript digest.
 * - The server returns the 32-byte transcript digest for the client to compare with its own.
 *   The first authenticated inbound record confirms possession of the corresponding traffic key.
 *
 * If a privileged operation requires peer key confirmation, wait for an authenticated application
 * response before proceeding.
 *
 * \section capacity Native listener capacity
 *
 * The native listener reserves up to \c QSTP_CONNECTIONS_MAX connection slots, currently 100.
 * Memory use and achievable concurrency depend on the profile, worker stacks and host resources.
 *
 * \section library_dependencies Cryptographic dependencies
 *
 * Build the native library and <a href="https://github.com/QRCS-CORP/QSC">QSC</a> with matching
 * algorithm parameters, instruction sets and runtime options.
 *
 * \section license_sec License
 *
 * The public distribution uses the QRCS Public Research and Evaluation License (QRCS-PREL).
 * Commercial use requires a separate written agreement with QRCS.
 *
 * \author QRCS Corporation - John G. Underhill
 * \version 1.4.0.0a
 * \date 2025-02-10
 */

#endif
