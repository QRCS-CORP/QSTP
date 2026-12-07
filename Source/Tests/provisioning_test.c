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

/*! \file provisioning_test.c
 * \brief QSTP credential-pair and offline PKI provisioning regression tests.
 * \details Run with an existing empty scratch directory. Independent PQ X.509
 * signer, anchor and PKCS #8 DER fixtures optionally enable offline PKI tests.
 * All generated native keys are test-only.
 */

#include "qstptest.h"
#include "consoleutils.h"
#include "pki.h"
#include "root.h"
#include "server.h"
#include "fileutils.h"
#include "folderutils.h"
#include "memutils.h"
#include "stringutils.h"
#include "x509cert.h"
#include <stdio.h>

/*! \brief Native root private credential for this test run. */
static qstp_root_signature_key m_rootkey;
/*! \brief Independently generated unrelated root credential. */
static qstp_root_signature_key m_wrongrootkey;
/*! \brief Native root certificate under test. */
static qstp_root_certificate m_root;
/*! \brief Native server private credential for this test run. */
static qstp_server_signature_key m_serverkey;
/*! \brief Independently generated unrelated server private credential. */
static qstp_server_signature_key m_wrongserverkey;
/*! \brief Native server certificate under test. */
static qstp_server_certificate m_server;
/*! \brief Borrowed path to an isolated empty directory. */
static const char* m_directory;
/*! \brief Number of assertions executed. */
static size_t m_tests;
/*! \brief Number of assertions failed. */
static size_t m_failures;

/*! \brief Print the result and diagnostic for a named assertion.
 * \param id: Borrowed, NUL-terminated stable test identifier.
 * \param name: Descriptive expectation and failure diagnostic.
 * \param res: True on success.
 */
static void test_report(const char* id, const char* name, bool res)
{
	++m_tests;
	qstp_test_print_result(id, name, res);

	if (res == false)
	{
		++m_failures;
	}
}

/*! \brief Form a bounded path in the explicitly supplied scratch directory.
 * \param path: QSC_SYSTEM_MAX_PATH writable bytes.
 * \param name: Filename without path separators.
 * \param newfile: True to refuse replacing existing files.
 * \return True on complete path construction and required nonexistence.
 */
static bool test_path(char path[QSC_SYSTEM_MAX_PATH], const char* name, bool newfile)
{
	size_t dlen;
	size_t nlen;
	bool res;

	dlen = qsc_stringutils_string_size(m_directory);
	nlen = qsc_stringutils_string_size(name);
	res = false;

	if (dlen < QSC_SYSTEM_MAX_PATH - 2U && nlen < QSC_SYSTEM_MAX_PATH - dlen - 2U)
	{
		qsc_memutils_clear(path, QSC_SYSTEM_MAX_PATH);
		qsc_stringutils_copy_string(path, QSC_SYSTEM_MAX_PATH, m_directory);

		if (qsc_folderutils_directory_has_delimiter(path) == false)
		{
			qsc_folderutils_append_delimiter(path);
		}

		qsc_stringutils_concat_strings(path, QSC_SYSTEM_MAX_PATH, name);
		res = newfile == false || qsc_fileutils_exists(path) == false;
	}

	return res;
}

/*! \brief Generate two independent root and server key pairs and certify the server.
 * \return True only on successful certificate creation and verification.
 */
static bool test_generate_credentials(void)
{
	char rootissuer[QSTP_CERTIFICATE_ISSUER_SIZE] = "Qualification root";
	char serverissuer[QSTP_CERTIFICATE_ISSUER_SIZE] = "Qualification server";

	qstp_root_key_generate(&m_rootkey, rootissuer, 180U);
	qstp_root_key_generate(&m_wrongrootkey, rootissuer, 180U);
	qstp_server_key_generate(&m_serverkey, serverissuer, 365U);
	qstp_server_key_generate(&m_wrongserverkey, serverissuer, 365U);
	qstp_root_certificate_extract(&m_root, &m_rootkey);
	qstp_server_certificate_extract(&m_server, &m_serverkey);

	return qstp_pki_native_root_verify(&m_root) &&
		qstp_server_root_certificate_sign(&m_server, &m_root, m_rootkey.sigkey) == QSTP_CERTIFICATE_SIGNED_HASH_SIZE &&
		qstp_server_root_certificate_verify(&m_root, &m_server);
}

/*! \brief Verify a valid root certificate and reject an unrelated key pair. */
static void test_root_correspondence(void)
{
	test_report("02.01.001", "Root certificate matches its native private key.", qstp_root_certificate_key_match(&m_root, &m_rootkey) == qstp_error_none);
	test_report("02.01.002", "Unrelated root key record rejected.", qstp_root_certificate_key_match(&m_root, &m_wrongrootkey) == qstp_error_key_mismatch);
}

/*! \brief Reject a root record with correct metadata and a different private key. */
static void test_root_private_mismatch(void)
{
	qstp_root_signature_key key;

	qsc_memutils_copy(&key, &m_rootkey, sizeof(key));
	qsc_memutils_copy(key.sigkey, m_wrongrootkey.sigkey, sizeof(key.sigkey));
	test_report("02.01.003", "Root matching public fields but unrelated private key rejected.", qstp_root_certificate_key_match(&m_root, &key) == qstp_error_verify_failure);
	qsc_memutils_secure_erase(&key, sizeof(key));
}

/*! \brief Reject root metadata mismatches independently of private-key possession. */
static void test_root_metadata(void)
{
	qstp_root_certificate cert;

	qsc_memutils_copy(&cert, &m_root, sizeof(cert));
	cert.serial[0U] ^= 1U;
	test_report("02.01.004", "Root serial mismatch rejected.", qstp_root_certificate_key_match(&cert, &m_rootkey) == qstp_error_key_mismatch);
	cert.serial[0U] ^= 1U;
	cert.issuer[0U] ^= 1U;
	test_report("02.01.005", "Root issuer mismatch rejected.", qstp_root_certificate_key_match(&cert, &m_rootkey) == qstp_error_key_mismatch);
	cert.issuer[0U] ^= 1U;
	++cert.expiration.to;
	test_report("02.01.006", "Root expiry mismatch rejected.", qstp_root_certificate_key_match(&cert, &m_rootkey) == qstp_error_key_mismatch);
	--cert.expiration.to;
	cert.verkey[0U] ^= 1U;
	test_report("02.01.007", "Root public-key mismatch rejected.", qstp_root_certificate_key_match(&cert, &m_rootkey) == qstp_error_key_mismatch);
	test_report("02.01.008", "Null root and null key rejected.", qstp_root_certificate_key_match(NULL, &m_rootkey) == qstp_error_invalid_input &&
		qstp_root_certificate_key_match(&m_root, NULL) == qstp_error_invalid_input);
}

/*! \brief Verify an issued server pair and its legitimate clamped expiry. */
static void test_server_correspondence(void)
{
	test_report("02.01.009", "Server certificate matches its native private key.", qstp_server_certificate_key_match(&m_server, &m_serverkey) == qstp_error_none);
	test_report("02.01.010", "Root-shortened server certificate expiry accepted.",
		m_server.expiration.to < m_serverkey.expiration.to && qstp_server_certificate_key_match(&m_server, &m_serverkey) == qstp_error_none);
	test_report("02.01.011", "Unrelated server key record rejected.", qstp_server_certificate_key_match(&m_server, &m_wrongserverkey) == qstp_error_key_mismatch);
}

/*! \brief Reject a server record with correct metadata and a different private key. */
static void test_server_private_mismatch(void)
{
	qstp_server_signature_key key;

	qsc_memutils_copy(&key, &m_serverkey, sizeof(key));
	qsc_memutils_copy(key.sigkey, m_wrongserverkey.sigkey, sizeof(key.sigkey));
	test_report("02.01.012", "Server matching public fields but unrelated private key rejected.", qstp_server_certificate_key_match(&m_server, &key) == qstp_error_verify_failure);
	qsc_memutils_secure_erase(&key, sizeof(key));
}

/*! \brief Reject server metadata mismatches and invalid validity bounds. */
static void test_server_metadata(void)
{
	qstp_server_certificate cert;

	qsc_memutils_copy(&cert, &m_server, sizeof(cert));
	cert.serial[0U] ^= 1U;
	test_report("02.01.013", "Server serial mismatch rejected.", qstp_server_certificate_key_match(&cert, &m_serverkey) == qstp_error_key_mismatch);
	cert.serial[0U] ^= 1U;
	cert.issuer[0U] ^= 1U;
	test_report("02.01.014", "Server issuer mismatch rejected.", qstp_server_certificate_key_match(&cert, &m_serverkey) == qstp_error_key_mismatch);
	cert.issuer[0U] ^= 1U;
	cert.expiration.to = m_serverkey.expiration.to + 1U;
	test_report("02.01.015", "Server expiry beyond the key validity rejected.", qstp_server_certificate_key_match(&cert, &m_serverkey) == qstp_error_key_mismatch);
	cert.expiration.to = m_server.expiration.to;
	cert.verkey[0U] ^= 1U;
	test_report("02.01.016", "Server public-key mismatch rejected.", qstp_server_certificate_key_match(&cert, &m_serverkey) == qstp_error_key_mismatch);
	cert.verkey[0U] ^= 1U;
	cert.version = (qstp_version_sets)0U;
	test_report("02.01.017", "Server version mismatch rejected.", qstp_server_certificate_key_match(&cert, &m_serverkey) == qstp_error_key_mismatch);
	test_report("02.01.018", "Null server and null key rejected.", qstp_server_certificate_key_match(NULL, &m_serverkey) == qstp_error_invalid_input &&
		qstp_server_certificate_key_match(&m_server, NULL) == qstp_error_invalid_input);
}

/*! \brief Verify that server issuance rejects a different root's private key. */
static void test_wrong_root_signing(void)
{
	qstp_server_certificate cert;

	qsc_memutils_copy(&cert, &m_server, sizeof(cert));
	test_report("02.01.019", "Wrong root signing key returns zero and clears the invalid signature.",
		qstp_server_root_certificate_sign(&cert, &m_root, m_wrongrootkey.sigkey) == 0U &&
		qsc_memutils_zeroed(cert.csig, sizeof(cert.csig)));
}

/*! \brief Persist isolated test credentials, including a private-only mismatch.
 * \return True if all generated credential files were written.
 */
static bool test_write_credentials(void)
{
	qstp_root_signature_key rootkey;
	qstp_server_signature_key serverkey;
	char path[QSC_SYSTEM_MAX_PATH] = { 0 };
	bool res;

	res = test_path(path, "root.qrr", true) && qstp_root_certificate_to_file(&m_root, path) &&
		test_path(path, "root.qsk", true) && qstp_root_key_to_file(&m_rootkey, path) &&
		test_path(path, "server.qrc", true) && qstp_server_certificate_to_file(&m_server, path) &&
		test_path(path, "server.qsk", true) && qstp_server_key_to_file(&m_serverkey, path) &&
		test_path(path, "wrong-root.qsk", true) && qstp_root_key_to_file(&m_wrongrootkey, path) &&
		test_path(path, "wrong-server.qsk", true) && qstp_server_key_to_file(&m_wrongserverkey, path);

	qsc_memutils_copy(&rootkey, &m_rootkey, sizeof(rootkey));
	qsc_memutils_copy(rootkey.sigkey, m_wrongrootkey.sigkey, sizeof(rootkey.sigkey));
	qsc_memutils_copy(&serverkey, &m_serverkey, sizeof(serverkey));
	qsc_memutils_copy(serverkey.sigkey, m_wrongserverkey.sigkey, sizeof(serverkey.sigkey));
	res = res && test_path(path, "wrong-root-secret.qsk", true) && qstp_root_key_to_file(&rootkey, path) &&
		test_path(path, "wrong-server-secret.qsk", true) && qstp_server_key_to_file(&serverkey, path);
	qsc_memutils_secure_erase(&rootkey, sizeof(rootkey));
	qsc_memutils_secure_erase(&serverkey, sizeof(serverkey));

	return res;
}

/*! \brief Ensure a failed root issuance leaves the existing server file intact. */
static void test_reject_wrong_root_file(void)
{
	char path[QSC_SYSTEM_MAX_PATH] = { 0 };
	uint8_t before[QSTP_SERVER_CERTIFICATE_SIZE] = { 0U };
	uint8_t after[QSTP_SERVER_CERTIFICATE_SIZE] = { 0U };
	bool res;

	res = test_path(path, "server.qrc", false) &&
		qsc_fileutils_copy_file_to_stream(path, (char*)before, sizeof(before)) == sizeof(before) &&
		qstp_root_sign_certificate(path, &m_root, m_wrongrootkey.sigkey) == false &&
		qsc_fileutils_copy_file_to_stream(path, (char*)after, sizeof(after)) == sizeof(after) &&
		qsc_memutils_are_equal(before, after, sizeof(before));
	test_report("02.01.020", "Wrong root signing key cannot replace a server certificate file.", res);
}

/*! \brief Test canonical offline file creation against the in-memory request API.
 * \param signerpath: Independent signer certificate in DER format.
 */
static void test_offline_request(const char* signerpath)
{
	qsc_x509_certificate* signer;
	uint8_t expected[QSTP_PKI_REQUEST_SIZE] = { 0U };
	uint8_t actual[QSTP_PKI_REQUEST_SIZE] = { 0U };
	char rootpath[QSC_SYSTEM_MAX_PATH] = { 0 };
	char requestpath[QSC_SYSTEM_MAX_PATH] = { 0 };
	uint8_t* der;
	size_t derlen;
	bool res;

	res = false;
	derlen = qsc_fileutils_get_size(signerpath);
	signer = qsc_memutils_malloc(sizeof(*signer));

	if (signer != NULL && derlen != 0U && derlen <= QSTP_PKI_CERTIFICATE_MAX)
	{
		qsc_memutils_clear(signer, sizeof(*signer));
		der = qsc_memutils_malloc(derlen);

		if (der != NULL)
		{
			res = test_path(rootpath, "root.qrr", false) &&
				test_path(requestpath, "request.bin", true) &&
				qstp_pki_root_request_file(rootpath, signerpath, requestpath) &&
				qsc_fileutils_get_size(requestpath) == sizeof(actual) &&
				qsc_fileutils_copy_file_to_stream(requestpath, (char*)actual, sizeof(actual)) == sizeof(actual) &&
				qsc_fileutils_copy_file_to_stream(signerpath, (char*)der, derlen) == derlen &&
				qsc_x509_certificate_decode_der(der, derlen, signer) == QSC_ASN1_STATUS_SUCCESS &&
				qstp_pki_root_request(&m_root, signer, expected) &&
				qsc_memutils_are_equal(actual, expected, sizeof(expected));
			qsc_x509_certificate_clear(signer);
			qsc_memutils_alloc_free(der);
		}
	}

	if (signer != NULL)
	{
		qsc_memutils_alloc_free(signer);
	}

	test_report("02.01.021", "Offline request file equals canonical in-memory request.", res);
}

/*! \brief Test offline attach and proof verification, including malformed signature rejection.
 * \param keypath: Matching PKCS #8 DER signer key.
 * \param chainpaths: Ordered signer and anchor DER paths.
 */
static void test_offline_attach(const char* keypath, const char* const* chainpaths)
{
	uint8_t proof[QSTP_PKI_PROOF_MAX] = { 0U };
	char rootpath[QSC_SYSTEM_MAX_PATH] = { 0 };
	char proofpath[QSC_SYSTEM_MAX_PATH] = { 0 };
	char sigpath[QSC_SYSTEM_MAX_PATH] = { 0 };
	char attachedpath[QSC_SYSTEM_MAX_PATH] = { 0 };
	char invalidpath[QSC_SYSTEM_MAX_PATH] = { 0 };
	size_t prooflen;
	bool res;

	prooflen = 0U;
	res = test_path(rootpath, "root.qrr", false) && test_path(proofpath, "proof.qrp", true) &&
		test_path(sigpath, "detached.bin", true) && test_path(attachedpath, "attached.qrp", true) &&
		qstp_pki_sign_root_certificate_file(rootpath, keypath, proofpath, chainpaths, 2U);

	if (res == true)
	{
		prooflen = qsc_fileutils_get_size(proofpath);
		res = prooflen > QSTP_PKI_PROOF_HEADER_SIZE && prooflen <= sizeof(proof) &&
			qsc_fileutils_copy_file_to_stream(proofpath, (char*)proof, prooflen) == prooflen &&
			qsc_fileutils_copy_stream_to_file(sigpath, (const char*)proof + QSTP_PKI_PROOF_HEADER_SIZE, prooflen - QSTP_PKI_PROOF_HEADER_SIZE) &&
			qstp_pki_root_attach_file(rootpath, sigpath, attachedpath, chainpaths, 2U, true) &&
			qstp_pki_verify_root_certificate(&m_root, attachedpath, chainpaths, 2U);
	}

	test_report("02.01.022", "Offline signature attachment and independent proof validation.", res);

	if (res == true)
	{
		proof[QSTP_PKI_PROOF_HEADER_SIZE] ^= 1U;
		res = test_path(sigpath, "modified-signature.bin", true) &&
			test_path(invalidpath, "rejected.qrp", true) &&
			qsc_fileutils_copy_stream_to_file(sigpath, (const char*)proof + QSTP_PKI_PROOF_HEADER_SIZE, prooflen - QSTP_PKI_PROOF_HEADER_SIZE) &&
			qstp_pki_root_attach_file(rootpath, sigpath, invalidpath, chainpaths, 2U, true) == false &&
			qsc_fileutils_exists(invalidpath) == false;
	}

	test_report("02.01.023", "Tampered offline signature rejected without writing a proof.", res);
}

/*! \brief Confirm failed certificate decode neither crashes nor writes a request. */
static void test_offline_invalid_der(void)
{
	const uint8_t invalidder[] = { 0x30U, 0x01U, 0x00U };
	char rootpath[QSC_SYSTEM_MAX_PATH] = { 0 };
	char signerpath[QSC_SYSTEM_MAX_PATH] = { 0 };
	char requestpath[QSC_SYSTEM_MAX_PATH] = { 0 };
	bool res;

	res = test_path(rootpath, "root.qrr", false) && test_path(signerpath, "invalid.der", true) &&
		test_path(requestpath, "rejected.bin", true) &&
		qsc_fileutils_copy_stream_to_file(signerpath, (const char*)invalidder, sizeof(invalidder)) &&
		qstp_pki_root_request_file(rootpath, signerpath, requestpath) == false &&
		qsc_fileutils_exists(requestpath) == false;
	test_report("02.01.024", "Malformed signer DER rejected without writing a request.", res);
}

/*! \brief Run the distinct provisioning tests in a disposable scratch directory.
 * \param argc: Argument count.
 * \param argv: Signer DER, root CA DER, signer PKCS #8 DER, and scratch directory.
 * \return Zero on successful qualification, nonzero on any test or setup failure.
 */
int qstp_test_provisioning_run(int argc, char** argv)
{
	const char* chainpaths[2U];
	bool full;
	bool res;

	printf("[INFO] QSTP provisioning regression tests: native credential possession and offline PKI\n");
	printf("Use only test fixtures; generated private keys are not production credentials.\n");

	full = argc == 5;

	if ((argc != 2 && full == false) || qsc_folderutils_directory_exists(argv[argc - 1]) == false)
	{
		qstp_test_print_result("02.01.900", "Invalid provisioning arguments or scratch directory.", false);
		qsc_consoleutils_print_line("Usage: provisioning_test [signer.der anchor.der signer-key.der] empty-scratch-directory");
		return 1;
	}

	m_directory = argv[argc - 1];

	if (full)
	{
		chainpaths[0U] = argv[1U];
		chainpaths[1U] = argv[2U];
	}
	res = test_generate_credentials();

	if (res == true)
	{
		test_root_correspondence();
		test_root_private_mismatch();
		test_root_metadata();
		test_server_correspondence();
		test_server_private_mismatch();
		test_server_metadata();
		test_wrong_root_signing();

		if (test_write_credentials() == true)
		{
			test_reject_wrong_root_file();

			if (full)
			{
				test_offline_request(argv[1U]);
				test_offline_attach(argv[3U], chainpaths);
				test_offline_invalid_der();
			}
			else
			{
				qsc_consoleutils_print_line("[SKIP] Offline PKI provisioning (no fixtures).");
			}
		}
		else
		{
			qstp_test_print_result("02.01.901", "Unable to create isolated native credential fixture files.", false);
			++m_failures;
		}
	}
	else
	{
		qstp_test_print_result("02.01.902", "Generated native credential verification failed.", false);
		++m_failures;
	}

	qsc_memutils_secure_erase(&m_rootkey, sizeof(m_rootkey));
	qsc_memutils_secure_erase(&m_wrongrootkey, sizeof(m_wrongrootkey));
	qsc_memutils_secure_erase(&m_serverkey, sizeof(m_serverkey));
	qsc_memutils_secure_erase(&m_wrongserverkey, sizeof(m_wrongserverkey));
	printf("[INFO] Summary: %zu passed, %zu failed.\n", m_tests >= m_failures ? m_tests - m_failures : 0U, m_failures);

	return m_failures == 0U ? 0 : 1;
}

#if !defined(QSTP_TEST_RUNNER)
/*! \brief Execute this qualification suite as a standalone program.
 * \param argc: Command-line argument count.
 * \param argv: Borrowed command-line arguments; see the suite usage message.
 * \return Zero on success, nonzero on failure.
 */
int main(int argc, char** argv)
{
	return qstp_test_provisioning_run(argc, argv);
}
#endif
