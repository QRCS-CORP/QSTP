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

/*! \file provision_select.c
 * \brief Select only the existing offline provisioning cases for one PA-02 signer family.
 * \details Compile this file in place of provisioning_test.c to access its private helpers.
 * The process writes its test files beneath the caller's disposable scratch directory.
 */

#if !defined(QSTP_TEST_RUNNER)
#	error "Compile this selector with QSTP_TEST_RUNNER."
#endif

#include "provisioning_test.c"

/*! \brief Prepare the randomized public root consumed by the offline provisioning cases.
 * \return True if the self-signed root was created and written to a new root.qrr file.
 * \note Set m_directory first. This single-threaded setup owns the suite root state,
 * erases its private key before returning and never writes a native key to disk.
 */
static bool test_prepare_root(void)
{
	const char issuer[QSTP_CERTIFICATE_ISSUER_SIZE] = "Qualification root";
	char path[QSC_SYSTEM_MAX_PATH] = { 0 };
	bool res;

	res = test_path(path, "root.qrr", true) &&
		qstp_root_key_generate_ex(&m_rootkey, issuer, 180U) == qstp_error_none &&
		qstp_root_certificate_extract_ex(&m_root, &m_rootkey) == qstp_error_none;

	qsc_memutils_secure_erase(&m_rootkey, sizeof(m_rootkey));

	return res && qstp_root_certificate_to_file(&m_root, path);
}

/*! \brief Invoke the selected provisioning cases sequentially without a prompt.
 * \param argc Six arguments including the program name.
 * \param argv Borrowed NUL-terminated arguments specifying ml or slh, the signer DER,
 * anchor DER, signing key DER and an existing, private, empty scratch directory.
 * \return Zero on the exact passing case count, nonzero on setup, argument or test failure.
 * \note The caller owns the fixture files and must remove the scratch directory.
 * Run once per process. The suite uses static credentials and test counters.
 */
int main(int argc, char** argv)
{
	const char* chainpaths[2U];
	size_t expected;
	bool ml;

	printf("[INFO] QSTP PA-02 offline provisioning with a randomized test root\n");

	if (argc != 6 || (qsc_stringutils_strings_equal(argv[1U], "ml") == false &&
		qsc_stringutils_strings_equal(argv[1U], "slh") == false) ||
		qsc_folderutils_directory_exists(argv[5U]) == false)
	{
		qstp_test_print_result("02.01.900", "Expected ml|slh SIGNER ANCHOR KEY EMPTY_SCRATCH_DIRECTORY.", false);
		return 1;
	}

	ml = qsc_stringutils_strings_equal(argv[1U], "ml");
	expected = ml ? 4U : 3U;
	chainpaths[0U] = argv[2U];
	chainpaths[1U] = argv[3U];
	m_directory = argv[5U];

	if (test_prepare_root() == false)
	{
		qstp_test_print_result("02.01.901", "Unable to prepare the disposable public root.", false);
		return 1;
	}

	test_offline_request(argv[2U]);
	test_offline_attach(argv[4U], chainpaths);

	if (ml == true)
	{
		test_offline_invalid_der();
	}

	printf("[INFO] Summary %zu passed, %zu failed, %zu expected.\n", m_tests - m_failures, m_failures, expected);
	return m_tests == expected && m_failures == 0U ? 0 : 1;
}
