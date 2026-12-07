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

/*! \file error_test.c
 * \brief QSTP error propagation and native credential-generation tests.
 * \details Run with an existing disposable directory path. For GNU-compatible
 * linkers, compile with QSTP_TEST_FAULT_INJECTION and link with
 * -Wl,--wrap=qsc_acp_generate,--wrap=qsc_dilithium_sign,--wrap=qsc_fileutils_copy_stream_to_file
 * (use qsc_sphincsplus_sign instead of qsc_dilithium_sign for a native SPHINCS+ build).
 * Compile without that macro for the portable non-injected tests.
 * Fault injection is isolated to this test executable; no production hooks.
 */

#include "qstptest.h"
#include "root.h"
#include "server.h"
#include "acp.h"
#include "fileutils.h"
#include "folderutils.h"
#include "memutils.h"
#include "stringutils.h"
#include <stdio.h>
#if defined(QSC_SYSTEM_OS_POSIX)
#	include <sys/stat.h>
#endif

/*! \brief Test root private credential. */
static qstp_root_signature_key m_rootkey;
/*! \brief Test native root certificate. */
static qstp_root_certificate m_root;
/*! \brief Test server private credential. */
static qstp_server_signature_key m_serverkey;
/*! \brief Test unsigned server certificate. */
static qstp_server_certificate m_server;
/*! \brief Borrowed disposable test directory path. */
static const char* m_directory;
/*! \brief Count of assertions. */
static size_t m_tests;
/*! \brief Count of failed assertions. */
static size_t m_failures;

#if defined(QSTP_TEST_FAULT_INJECTION)
/*! \brief Number of successful RNG calls before the next forced failure; negative disables injection. */
static int32_t m_rng_until_failure = -1;
/*! \brief True to fail the next attached-signature operation. */
static bool m_sign_failure;
/*! \brief True to fail the next credential file write. */
static bool m_write_failure;

/*! \brief Linker alias to the real file writer.
 * \param path: Borrowed destination path.
 * \param data: Borrowed length-byte input.
 * \param length: Input size.
 * \return Actual file-write result.
 */
extern bool __real_qsc_fileutils_copy_stream_to_file(const char* path, const char* data, size_t length);

/*! \brief Inject failure before a credential write.
 * \param path: Borrowed destination path.
 * \param data: Borrowed length-byte input.
 * \param length: Input size.
 * \return False if injected, otherwise actual write result.
 */
bool __wrap_qsc_fileutils_copy_stream_to_file(const char* path, const char* data, size_t length)
{
	if (m_write_failure == true)
	{
		m_write_failure = false;
		return false;
	}

	return __real_qsc_fileutils_copy_stream_to_file(path, data, length);
}

/*! \brief Linker alias to the real QSC random generator.
 * \param output: Caller-owned buffer of length bytes.
 * \param length: Byte count.
 * \return True on actual random-generation success.
 */
extern bool __real_qsc_acp_generate(uint8_t* output, size_t length);

/*! \brief Inject a partial-output RNG failure at the selected call.
 * \param output: Caller-owned buffer of length bytes.
 * \param length: Byte count.
 * \return False at the injected failure, otherwise actual RNG status.
 * \note Used only sequentially during provisioning tests.
 */
bool __wrap_qsc_acp_generate(uint8_t* output, size_t length)
{
	if (m_rng_until_failure == 0)
	{
		m_rng_until_failure = -1;
		qsc_memutils_set_value(output, length, 0xA5U);
		return false;
	}

	if (m_rng_until_failure > 0)
	{
		--m_rng_until_failure;
	}

	return __real_qsc_acp_generate(output, length);
}

#if defined(QSTP_CONFIG_SPHINCS_MCELIECE)
/*! \brief Linker alias to the real selected SPHINCS+ signature function. */
#	define TEST_REAL_SIGN __real_qsc_sphincsplus_sign
/*! \brief Linker alias to the injected SPHINCS+ signature function. */
#	define TEST_WRAP_SIGN __wrap_qsc_sphincsplus_sign
#else
/*! \brief Linker alias to the real selected ML-DSA signature function. */
#	define TEST_REAL_SIGN __real_qsc_dilithium_sign
/*! \brief Linker alias to the injected ML-DSA signature function. */
#	define TEST_WRAP_SIGN __wrap_qsc_dilithium_sign
#endif

/*! \brief Linker alias for the actual attached-signature operation.
 * \param output: Caller-owned signature plus message buffer.
 * \param outlen: Caller-owned output length.
 * \param message: Borrowed message.
 * \param msglen: Message byte count.
 * \param key: Borrowed native signing key.
 * \param rng: Synchronous random-generator callback.
 * \return Actual signature-generation status.
 */
extern bool TEST_REAL_SIGN(uint8_t* output, size_t* outlen, const uint8_t* message, size_t msglen,
	const uint8_t* key, bool (*rng)(uint8_t*, size_t));

/*! \brief Inject a failed signing operation with partial output.
 * \param output: Caller-owned signature plus message buffer.
 * \param outlen: Caller-owned output length.
 * \param message: Borrowed message.
 * \param msglen: Message byte count.
 * \param key: Borrowed native signing key.
 * \param rng: Synchronous random-generator callback.
 * \return False if injected; otherwise actual signature-generation status.
 */
bool TEST_WRAP_SIGN(uint8_t* output, size_t* outlen, const uint8_t* message, size_t msglen,
	const uint8_t* key, bool (*rng)(uint8_t*, size_t))
{
	if (m_sign_failure == true)
	{
		m_sign_failure = false;
		output[0U] = 0xA5U;
		*outlen = 1U;
		return false;
	}

	return TEST_REAL_SIGN(output, outlen, message, msglen, key, rng);
}
#endif

/*! \brief Print a named assertion with actual and expected status on failure.
 * \param id: Borrowed, NUL-terminated stable test identifier.
 * \param name: Descriptive assertion identifier.
 * \param condition: True if data and cleanup assertions succeeded.
 * \param actual: Returned status.
 * \param expected: Expected status.
 */
static void test_status(const char* id, const char* name, bool condition, qstp_errors actual, qstp_errors expected)
{
	bool res;

	res = condition == true && actual == expected;
	++m_tests;
	qstp_test_print_result(id, name, res);

	if (res == false)
	{
		++m_failures;
		printf("  Actual status %u; expected %u; data/cleanup condition %s.\n",
			(unsigned int)actual, (unsigned int)expected, condition ? "true" : "false");
	}
}

/*! \brief Print a named non-status assertion.
 * \param id: Borrowed, NUL-terminated stable test identifier.
 * \param name: Descriptive assertion identifier.
 * \param res: True on success.
 */
static void test_report(const char* id, const char* name, bool res)
{
	test_status(id, name, res, qstp_error_none, qstp_error_none);
}

/*! \brief Construct a test path inside the provided directory.
 * \param path: Output QSC_SYSTEM_MAX_PATH-byte buffer.
 * \param name: Borrowed file name.
 * \return True on a bounded path.
 */
static bool test_path(char path[QSC_SYSTEM_MAX_PATH], const char* name)
{
	if (qsc_stringutils_string_size(m_directory) + qsc_stringutils_string_size(name) + 2U > QSC_SYSTEM_MAX_PATH)
	{
		return false;
	}

	qsc_stringutils_copy_string(path, QSC_SYSTEM_MAX_PATH, m_directory);

	if (qsc_folderutils_directory_has_delimiter(path) == false)
	{
		qsc_folderutils_append_delimiter(path);
	}

	qsc_stringutils_concat_strings(path, QSC_SYSTEM_MAX_PATH, name);
	return true;
}

/*! \brief Generate and extract fresh credentials using the checked APIs. */
static void test_valid_credentials(void)
{
	char issuer[QSTP_CERTIFICATE_ISSUER_SIZE] = "QSTP error qualification";
	qstp_errors qerr;

	qerr = qstp_root_key_generate_ex(&m_rootkey, issuer, 30U);
	test_status("01.03.001", "Checked root key generation.", m_rootkey.version == QSTP_ACTIVE_VERSION, qerr, qstp_error_none);
	qerr = qstp_root_certificate_extract_ex(&m_root, &m_rootkey);
	test_status("01.03.002", "Checked root self-signature.", qstp_root_certificate_verify(&m_root), qerr, qstp_error_none);
	qerr = qstp_server_key_generate_ex(&m_serverkey, issuer, 60U);
	test_status("01.03.003", "Checked server key generation.", m_serverkey.version == QSTP_ACTIVE_VERSION, qerr, qstp_error_none);
	qerr = qstp_server_certificate_extract_ex(&m_server, &m_serverkey);
	test_status("01.03.004", "Checked unsigned server extraction.", qsc_memutils_zeroed(m_server.csig, sizeof(m_server.csig)), qerr, qstp_error_none);
}

/*! \brief Verify canonical text on valid credentials and exact profile matching. */
static void test_certificate_text_contract(void)
{
	qstp_root_certificate parsed = { 0 };
	qstp_server_certificate server = { 0 };
	size_t capacity;
	size_t length;
	char* text;
	bool res;

	capacity = qstp_root_certificate_encoded_size();
	text = qsc_memutils_malloc(capacity);
	res = false;

	if (text != NULL)
	{
		length = qstp_root_certificate_encode(text, capacity, &m_root);
		res = length != 0U && qsc_stringutils_string_contains(text, "Z\n") &&
			qstp_root_certificate_decode(&parsed, text, length) &&
			qstp_root_certificate_compare(&m_root, &parsed) && qstp_root_certificate_verify(&parsed);
		qsc_memutils_alloc_free(text);
	}

	test_report("01.03.005", "Root UTC text preserves signed fields.", res);
	capacity = qstp_server_certificate_encoded_size();
	text = qsc_memutils_malloc(capacity);
	res = false;

	if (text != NULL)
	{
		length = qstp_server_certificate_encode(text, capacity, &m_server);
		res = length != 0U && qstp_server_certificate_decode(&server, text, length) &&
			qstp_server_certificate_compare(&m_server, &server);
		qsc_memutils_alloc_free(text);
	}

	test_report("01.03.006", "Server UTC text round-trip.", res);
	test_report("01.03.007", "Exact canonical profile names.", qstp_configuration_from_string(QSTP_PROTOCOL_SET_STRING) == QSTP_CONFIGURATION_SET &&
		qstp_configuration_from_string("dilithium-s5_kyber-s5_rcs-256_sha3-256-extra") == qstp_configuration_set_none);
}

/*! \brief Check private key permissions on the single-threaded POSIX test process. */
#if defined(QSC_SYSTEM_OS_POSIX)
static void test_private_permissions(void)
{
	char path[QSC_SYSTEM_MAX_PATH] = { 0 };
	struct stat info;
	mode_t previous;
	bool res;

	previous = umask(0022);
	res = test_path(path, "root-mode.qsk") && qstp_root_key_to_file(&m_rootkey, path) &&
		stat(path, &info) == 0 && (info.st_mode & 0777) == 0600 && qstp_root_key_to_file(&m_rootkey, path) &&
		stat(path, &info) == 0 && (info.st_mode & 0777) == 0600;
	test_report("01.03.008", "Root signing key creation and replacement permissions.", res);
	res = test_path(path, "server-mode.qsk") && qstp_server_key_to_file(&m_serverkey, path) &&
		stat(path, &info) == 0 && (info.st_mode & 0777) == 0600 && qstp_server_key_to_file(&m_serverkey, path) &&
		stat(path, &info) == 0 && (info.st_mode & 0777) == 0600;
	(void)umask(previous);
	test_report("01.03.009", "Server signing key creation and replacement permissions.", res);
}
#endif

/*! \brief Reject invalid issuance input and erase unusable outputs. */
static void test_invalid_input(void)
{
	qstp_root_signature_key rkey;
	qstp_server_signature_key skey;
	qstp_root_certificate cert;
	char issuer[QSTP_CERTIFICATE_ISSUER_SIZE] = "QSTP qualification";
	qstp_errors qerr;

	qsc_memutils_set_value(&rkey, sizeof(rkey), 0xA5U);
	qerr = qstp_root_key_generate_ex(&rkey, issuer, 0U);
	test_status("01.03.010", "Invalid root duration clears output.", qsc_memutils_zeroed(&rkey, sizeof(rkey)), qerr, qstp_error_certificate_period);
	qsc_memutils_set_value(&skey, sizeof(skey), 0xA5U);
	qerr = qstp_server_key_generate_ex(&skey, issuer, UINT32_MAX);
	test_status("01.03.011", "Invalid server duration clears output.", qsc_memutils_zeroed(&skey, sizeof(skey)), qerr, qstp_error_certificate_period);
	qsc_memutils_set_value(&rkey, sizeof(rkey), 0xA5U);
	qerr = qstp_root_key_generate_ex(&rkey, NULL, 30U);
	test_status("01.03.012", "Null issuer clears generated root record.", qsc_memutils_zeroed(&rkey, sizeof(rkey)), qerr, qstp_error_invalid_input);
	qsc_memutils_set_value(&cert, sizeof(cert), 0xA5U);
	qerr = qstp_root_certificate_extract_ex(&cert, NULL);
	test_status("01.03.013", "Null key clears extracted certificate.", qsc_memutils_zeroed(&cert, sizeof(cert)), qerr, qstp_error_invalid_input);
	qstp_server_key_generate(&skey, issuer, 0U);
	test_report("01.03.014", "Legacy key generator clears unusable record.", qsc_memutils_zeroed(&skey, sizeof(skey)));
}

/*! \brief Check explicit key mismatch, validity and file error statuses. */
static void test_issuance_status(void)
{
	qstp_server_certificate cert;
	char fpath[QSC_SYSTEM_MAX_PATH] = { 0 };
	qstp_errors qerr;

	qsc_memutils_copy(&cert, &m_server, sizeof(cert));
	cert.serial[0U] ^= 1U;
	qerr = qstp_server_certificate_key_match(&cert, &m_serverkey);
	test_status("01.03.015", "Public metadata mismatch status.", true, qerr, qstp_error_key_mismatch);
	qsc_memutils_copy(&cert, &m_server, sizeof(cert));
	cert.expiration.from = m_root.expiration.to;
	qerr = qstp_server_root_certificate_sign_ex(&cert, &m_root, m_rootkey.sigkey);
	test_status("01.03.016", "Invalid issuance interval clears signature.", qsc_memutils_zeroed(cert.csig, sizeof(cert.csig)), qerr, qstp_error_certificate_period);
	qsc_memutils_copy(&cert, &m_server, sizeof(cert));
	qerr = qstp_server_root_certificate_sign_ex(&cert, &m_root, m_rootkey.sigkey);
	test_status("01.03.017", "Valid issuance clamps and verifies expiry.", cert.expiration.to == m_root.expiration.to &&
		qstp_server_root_certificate_verify(&m_root, &cert), qerr, qstp_error_none);
	if (test_path(fpath, "absent.qrc") == true)
	{
		qerr = qstp_root_sign_certificate_ex(fpath, &m_root, m_rootkey.sigkey);
		test_status("01.03.018", "Missing certificate file reports read failure.", true, qerr, qstp_error_file_read_failure);
	}
	else
	{
		test_report("01.03.018", "Missing certificate file reports read failure.", false);
	}

	test_report("01.03.019", "New and legacy error strings available.", qstp_error_to_string(qstp_error_random_failure) != NULL &&
		qstp_error_to_string(qstp_error_file_write_failure) != NULL &&
		qstp_error_to_string((qstp_errors)255U) == NULL);
}

#if defined(QSTP_TEST_FAULT_INJECTION)
/*! \brief Force serial-generation and signature-key-generation failures. */
static void test_rng_failure(void)
{
	qstp_root_signature_key rkey;
	qstp_server_signature_key skey;
	char issuer[QSTP_CERTIFICATE_ISSUER_SIZE] = "QSTP injected failure";
	qstp_errors qerr;

	qsc_memutils_set_value(&rkey, sizeof(rkey), 0xA5U);
	m_rng_until_failure = 0;
	qerr = qstp_root_key_generate_ex(&rkey, issuer, 30U);
	test_status("01.03.020", "Root serial RNG failure clears private record.", qsc_memutils_zeroed(&rkey, sizeof(rkey)), qerr, qstp_error_random_failure);
	m_rng_until_failure = 1;
	qerr = qstp_root_key_generate_ex(&rkey, issuer, 30U);
	test_status("01.03.021", "Root keypair RNG failure clears private record.", qsc_memutils_zeroed(&rkey, sizeof(rkey)), qerr, qstp_error_key_generation_failure);
	m_rng_until_failure = 0;
	qerr = qstp_server_key_generate_ex(&skey, issuer, 30U);
	test_status("01.03.022", "Server serial RNG failure clears private record.", qsc_memutils_zeroed(&skey, sizeof(skey)), qerr, qstp_error_random_failure);
	m_rng_until_failure = 1;
	qerr = qstp_server_key_generate_ex(&skey, issuer, 30U);
	test_status("01.03.023", "Server keypair RNG failure clears private record.", qsc_memutils_zeroed(&skey, sizeof(skey)), qerr, qstp_error_key_generation_failure);
	m_rng_until_failure = 0;
	qerr = qstp_root_certificate_key_match(&m_root, &m_rootkey);
	test_status("01.03.024", "Possession check RNG failure propagates.", true, qerr, qstp_error_random_failure);
}

/*! \brief Force signing failures in self-signing, key matching and file issuance. */
static void test_sign_failure(void)
{
	qstp_root_certificate root;
	qstp_server_certificate cert;
	char fpath[QSC_SYSTEM_MAX_PATH] = { 0 };
	uint8_t before[QSTP_SERVER_CERTIFICATE_SIZE] = { 0U };
	uint8_t after[QSTP_SERVER_CERTIFICATE_SIZE] = { 0U };
	qstp_errors qerr;

	m_sign_failure = true;
	qerr = qstp_root_certificate_extract_ex(&root, &m_rootkey);
	test_status("01.03.025", "Root self-sign failure clears certificate.", qsc_memutils_zeroed(&root, sizeof(root)), qerr, qstp_error_signature_failure);
	m_sign_failure = true;
	qerr = qstp_server_certificate_key_match(&m_server, &m_serverkey);
	test_status("01.03.026", "Possession signing failure propagates.", true, qerr, qstp_error_signature_failure);
	qsc_memutils_copy(&cert, &m_server, sizeof(cert));
	m_sign_failure = true;
	qerr = qstp_server_root_certificate_sign_ex(&cert, &m_root, m_rootkey.sigkey);
	test_status("01.03.027", "Server signing failure clears signature and issuer serial.",
		qsc_memutils_zeroed(cert.csig, sizeof(cert.csig)) && qsc_memutils_zeroed(cert.rootser, sizeof(cert.rootser)), qerr, qstp_error_signature_failure);

	if (test_path(fpath, "failure.qrc") == true && qstp_server_certificate_to_file(&m_server, fpath) == true &&
		qsc_fileutils_copy_file_to_stream(fpath, (char*)before, sizeof(before)) == sizeof(before))
	{
		m_sign_failure = true;
		qerr = qstp_root_sign_certificate_ex(fpath, &m_root, m_rootkey.sigkey);
		test_status("01.03.028", "Failed file issuance preserves existing certificate.",
			qsc_fileutils_copy_file_to_stream(fpath, (char*)after, sizeof(after)) == sizeof(after) &&
			qsc_memutils_are_equal(before, after, sizeof(before)), qerr, qstp_error_signature_failure);
		m_write_failure = true;
		qerr = qstp_root_sign_certificate_ex(fpath, &m_root, m_rootkey.sigkey);
		test_status("01.03.029", "Certificate file-write failure propagates.", true, qerr, qstp_error_file_write_failure);
	}
	else
	{
		test_report("01.03.028", "Failed file issuance preserves existing certificate.", false);
	}
}
#endif

/*! \brief Check wire compatibility of the extended local error codes. */
static void test_wire_status(void)
{
	qstp_network_packet pkt = { 0U };
	uint8_t msg[QSTP_PACKET_ERROR_SIZE] = { 0U };

	pkt.pmessage = msg;
	qstp_packet_error_message(&pkt, qstp_error_random_failure);
	test_report("01.03.030", "Legacy wire error value unchanged.", msg[0U] == (uint8_t)qstp_error_random_failure);
	qstp_packet_error_message(&pkt, qstp_error_file_write_failure);
	test_report("01.03.031", "New local error maps to generic legacy wire code.", msg[0U] == (uint8_t)qstp_messages_system_message);
}

/*! \brief Run all named tests sequentially.
 * \param argc: Argument count.
 * \param argv: Argument vector with existing disposable directory.
 * \return Zero on success, nonzero on any failed assertion or invalid invocation.
 */
int qstp_test_errors_run(int argc, char** argv)
{
	printf("[INFO] QSTP native certificate and error-reporting qualification\n");

	if (argc != 2 || qsc_folderutils_directory_exists(argv[1U]) == false)
	{
		printf("Usage: error_test <existing disposable test directory>\n");
		return 1;
	}

	m_directory = argv[1U];

	test_valid_credentials();
	test_certificate_text_contract();
#if defined(QSC_SYSTEM_OS_POSIX)
	test_private_permissions();
#endif
	test_invalid_input();
	test_issuance_status();
#if defined(QSTP_TEST_FAULT_INJECTION)
	test_rng_failure();
	test_sign_failure();
#endif
	test_wire_status();

	qsc_memutils_secure_erase(&m_rootkey, sizeof(m_rootkey));
	qsc_memutils_secure_erase(&m_serverkey, sizeof(m_serverkey));
	printf("[INFO] Summary: %zu passed, %zu failed.\n", m_tests - m_failures, m_failures);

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
	return qstp_test_errors_run(argc, argv);
}
#endif
