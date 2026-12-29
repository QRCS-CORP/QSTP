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

/*! \file pki_select.c
 * \brief Select the existing packet or detached-proof checks for a single PA-02 job.
 * \details Compile this file in place of pki_test.c to access its private helpers.
 * The fixture jobs use disposable credentials and never run the packet group.
 */

#if !defined(QSTP_TEST_RUNNER)
#	error "Compile this selector with QSTP_TEST_RUNNER."
#endif

#include "pki_test.c"
#include "stringutils.h"

/*! \brief Load a detached proof and the signer's certification path.
 * \param rootpath Borrowed path to the native public root.
 * \param proofpath Borrowed path to its independently signed proof.
 * \param chainpaths Two borrowed paths in signer and anchor order.
 * \param scheme Required signature family for this job.
 * \return True when the suite owns a configured policy for the expected fixture.
 * \note Paths are NUL-terminated and read-only. Call once in a single-threaded process.
 * The policy borrows the suite's static certificate and trust-store storage.
 */
static bool test_load_policy(const char* rootpath, const char* proofpath, const char* const* chainpaths, qstp_pki_scheme scheme)
{
	m_prooflen = qsc_fileutils_get_size(proofpath);

	if (m_prooflen <= QSTP_PKI_PROOF_HEADER_SIZE || m_prooflen > sizeof(m_proof) ||
		qstp_root_file_to_certificate(&m_root, rootpath) == false ||
		qsc_fileutils_copy_file_to_stream(proofpath, (char*)m_proof, m_prooflen) != m_prooflen ||
		m_proof[8U] != (uint8_t)scheme || test_load_certificate(chainpaths[0U], 0U) == false ||
		test_load_certificate(chainpaths[1U], 1U) == false)
	{
		qstp_test_print_result("02.02.900", "Invalid fixture file, size or signing family.", false);
		return false;
	}

	m_chain.certificates = m_certs;
	m_chain.count = 2U;
	qsc_x509_store_initialize(&m_store, &m_anchor, 1U);

	if (qsc_x509_store_add_anchor(&m_store, &m_certs[1U], true) != QSC_ASN1_STATUS_SUCCESS)
	{
		qstp_test_print_result("02.02.901", "Could not configure trust anchor.", false);
		return false;
	}

	m_policy.chain = &m_chain;
	m_policy.store = &m_store;
	m_policy.allow_classical = false;
	qsc_sha3_compute256(m_policy.signerid, m_certs[0U].der, m_certs[0U].derlen);

	return true;
}

/*! \brief Invoke only the second assertion of test_valid for the SLH-DSA job.
 * \note Requires initialized suite state. The ML-DSA job owns the native root check.
 * This function updates the single-threaded suite counters.
 */
static void test_authorized_path(void)
{
	test_report("02.02.002", "Authorized proof and complete certification path.", qstp_pki_root_verify(&m_root, m_proof, m_prooflen, &m_policy));
}

/*! \brief Run one frozen set of existing assertions, sequentially and without a prompt.
 * \param argc Two arguments for bounds or eight for a signer family, including the program name.
 * \param argv Borrowed NUL-terminated arguments. A family requires the native root, proof,
 * signer, anchor, matching key and unrelated key in that order. Files are read-only.
 * \return Zero when the selected count is exact and all checks passed, nonzero on any error.
 * \note One invocation per process. The included suite owns static fixture state and counters.
 */
int main(int argc, char** argv)
{
	const char* chainpaths[2U];
	size_t expected;
	bool ml;

	printf("[INFO] QSTP PA-02 packet and PKI selection\n");

	if (argc == 2 && qsc_stringutils_strings_equal(argv[1U], "bounds") == true)
	{
		expected = 3U;
		test_packet_bounds();
	}
	else if (argc == 8 && (qsc_stringutils_strings_equal(argv[1U], "ml") == true ||
		qsc_stringutils_strings_equal(argv[1U], "slh") == true))
	{
		ml = qsc_stringutils_strings_equal(argv[1U], "ml");
		expected = ml ? 26U : 25U;
		chainpaths[0U] = argv[4U];
		chainpaths[1U] = argv[5U];

		if (test_load_policy(argv[2U], argv[3U], chainpaths, ml ? qstp_pki_scheme_mldsa87 : qstp_pki_scheme_slhdsa_shake256f) == false)
		{
			return 1;
		}

		if (ml == true)
		{
			test_valid();
		}
		else
		{
			test_authorized_path();
		}

		test_modified_proof();
		test_proof_length();
		test_root_binding();
		test_signer_purpose();
		test_trust_policy();
		test_policy_modes(true);
		test_provider();
		test_default_verify(argv[3U], chainpaths, true);
		test_default_provider(chainpaths, true);
		test_software_sign(argv[6U], chainpaths);
		test_wrong_software_key(argv[7U], chainpaths);
	}
	else
	{
		printf("[FAIL] Expected bounds or ml|slh ROOT PROOF SIGNER ANCHOR KEY WRONGKEY\n");
		return 1;
	}

	printf("[INFO] Summary %zu passed, %zu failed, %zu expected.\n", m_tests - m_failures, m_failures, expected);
	return m_tests == expected && m_failures == 0U ? 0 : 1;
}
