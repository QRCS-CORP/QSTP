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

/*! \file test_logger.c
 * \brief Inactive logger implementation for the public QSTP regression tests.
 * \details This translation unit replaces the production logger in the test
 * executable only. No logger entry point accesses the filesystem, produces
 * output, acquires resources, or modifies shared state. All calls are safe
 * from concurrent test workers.
 */

#include "logger.h"

#if !defined(QSTP_TEST_RUNNER)
#	error "The inactive logger is for QSTP regression tests only."
#endif

/*! \brief Release an inactive logger; no resources are held. */
void qstp_logger_dispose(void)
{
}

/*! \brief Query the inactive logger for a log file.
 * \return False; no file is accessed.
 */
bool qstp_logger_exists(void)
{
	return false;
}

/*! \brief Ignore a request to initialize the inactive logger.
 * \param path: Optional borrowed null-terminated path; not accessed or retained.
 */
void qstp_logger_initialize(const char* path)
{
	(void)path;
}

/*! \brief Reject logger acquisition in the regression test executable.
 * \param path: Optional borrowed null-terminated path; not accessed or retained.
 * \return False; no logger reference is acquired.
 */
bool qstp_logger_initialize_ex(const char* path)
{
	(void)path;

	return false;
}

/*! \brief Ignore a request to print the inactive log; no output is produced. */
void qstp_logger_print(void)
{
}

/*! \brief Ignore a request to read the inactive log.
 * \param output: Caller-owned output buffer; not accessed or modified.
 * \param otplen: Output buffer size in bytes; ignored.
 */
void qstp_logger_read(char* output, size_t otplen)
{
	(void)output;
	(void)otplen;
}

/*! \brief Ignore a request to reset the inactive log; no file is accessed. */
void qstp_logger_reset(void)
{
}

/*! \brief Query the size of the inactive log.
 * \return Zero bytes; no file is accessed.
 */
size_t qstp_logger_size(void)
{
	return 0U;
}

/*! \brief Reject a request to write to the inactive log.
 * \param message: Borrowed null-terminated message; not accessed or retained.
 * \return False; no message is written.
 */
bool qstp_logger_write(const char* message)
{
	(void)message;

	return false;
}
