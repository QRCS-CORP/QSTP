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

/*! \file qstptest.h
 * \brief Named suite entry points for the consolidated QSTP regression runner.
 *
 * Define QSTP_TEST_RUNNER in the test project to omit each suite's standalone
 * main. The normal main remains available to existing standalone builds.
 * Suites retain process-local state and are intended for one sequential call
 * each per process. No suite may run concurrently with another suite.
 */
#ifndef QSTPTEST_H
/*! \brief QSTP test runner interface include guard. */
#define QSTPTEST_H

#include <stdbool.h>
#if defined(QSTP_TEST_RUNNER)
#	include "consoleutils.h"
#else
#	include <stdio.h>
#endif

#ifdef __cplusplus
extern "C"
{
#endif

/*! \brief Print one qualification result in QSCTest format.
 * \param id: Borrowed, NUL-terminated stable identifier in NN.NN.NNN format.
 * \param description: Borrowed, NUL-terminated test description.
 * \param result: True for a passed test, false for a failed test.
 * \note Call sequentially from the test owner after its workers have joined.
 * Standalone consumers do not require a separate QSC console library.
 */
static inline void qstp_test_print_result(const char* id, const char* description, bool result)
{
#if defined(QSTP_TEST_RUNNER)
	const char* parts[4U] = { result ? "[PASS] " : "[FAIL] ", id, "  ", description };

	qsc_consoleutils_print_concatenated_line(parts, sizeof(parts) / sizeof(parts[0U]));
#else
	(void)printf("%s %s  %s\n", result ? "[PASS]" : "[FAIL]", id, description);
#endif
}

/*! \brief Run the certificate generation and error reporting suite.
 * \param argc: CLI-style argument count (two arguments including the existing disposable directory).
 * \param argv: Borrowed CLI-style argument array; strings remain valid throughout the call.
 * \return Zero when the suite passes; nonzero on failure.
 */
int qstp_test_errors_run(int argc, char** argv);

/*! \brief Run the transport framing and legacy lifecycle suite.
 * \return Zero when the suite passes; nonzero on failure.
 */
int qstp_test_transport_run(void);

/*! \brief Run the credential possession and offline PKI provisioning suite.
 * \param argc: CLI-style argument count (two arguments including an empty disposable directory, or five including signer DER, anchor DER, signer private-key DER and the directory).
 * \param argv: Borrowed CLI-style argument array; strings remain valid throughout the call.
 * \return Zero when the suite passes; nonzero on failure.
 */
int qstp_test_provisioning_run(int argc, char** argv);

/*! \brief Run the independent PKI root-authorization fixtures suite.
 * \param argc: CLI-style argument count (six or eight arguments including native root, detached proof, signer DER, anchor DER, trust policy and optional signing/wrong-key DERs).
 * \param argv: Borrowed CLI-style argument array; strings remain valid throughout the call.
 * \return Zero when the suite passes; nonzero on failure.
 */
int qstp_test_pki_run(int argc, char** argv);

#ifdef __cplusplus
}
#endif

#endif
