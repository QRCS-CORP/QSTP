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

#include "qstptest.h"
#include "pki.h"
#include "root.h"
#include "x509store.h"
#include "fileutils.h"
#include "memutils.h"
#include "sha3.h"
#include "x509cert.h"
#include "x509rev.h"
#include <stdio.h>

/*! \brief Public DER backing for the signer and configured anchor. */
static uint8_t m_der[2U][QSTP_PKI_CERTIFICATE_MAX];
/*! \brief Decoded certificates borrowing the DER backing. */
static qsc_x509_certificate m_certs[2U];
/*! \brief Independently configured anchor storage. */
static qsc_x509_trust_anchor m_anchor;
/*! \brief Test certification path. */
static qsc_x509_chain m_chain;
/*! \brief Test trust store. */
static qsc_x509_store m_store;
/*! \brief Test explicitly authorized signer policy. */
static qstp_pki_policy m_policy;
/*! \brief Native root obtained from fixture. */
static qstp_root_certificate m_root;
/*! \brief Known externally generated proof. */
static uint8_t m_proof[QSTP_PKI_PROOF_MAX];
/*! \brief Actual proof length. */
static size_t m_prooflen;
/*! \brief Number of failed tests. */
static size_t m_failures;
/*! \brief Number of executed tests. */
static size_t m_tests;

/*! \brief Report a distinct assertion and count failures.
 * \param id: Borrowed, NUL-terminated stable test identifier.
 * \param name: Descriptive assertion and failure diagnostic.
 * \param res: True for success.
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

/*! \brief Decode an exact bounded DER fixture.
 * \param path: Input filename.
 * \param index: Zero or one, selects owned backing and certificate.
 * \return True on complete decoding.
 */
static bool test_load_certificate(const char* path, size_t index)
{
	size_t len;

	len = qsc_fileutils_get_size(path);

	return len != 0U && len <= QSTP_PKI_CERTIFICATE_MAX &&
		qsc_fileutils_copy_file_to_stream(path, (char*)m_der[index], len) == len &&
		qsc_x509_certificate_decode_der(m_der[index], len, &m_certs[index]) == QSC_ASN1_STATUS_SUCCESS;
}

/*! \brief Demonstrate successful native and external verification. */
static void test_valid(void)
{
	test_report("02.02.001", "Native root integrity.", qstp_pki_native_root_verify(&m_root));
	test_report("02.02.002", "Authorized proof and complete certification path.", qstp_pki_root_verify(&m_root, m_proof, m_prooflen, &m_policy));
}

/*! \brief Reject mutated proof versions, scheme, signer fingerprint and signature. */
static void test_modified_proof(void)
{
	uint8_t proof[QSTP_PKI_PROOF_MAX] = { 0U };

	qsc_memutils_copy(proof, m_proof, m_prooflen);
	proof[0U] ^= 1U;
	test_report("02.02.003", "Reject altered proof version.", !qstp_pki_root_verify(&m_root, proof, m_prooflen, &m_policy));
	proof[0U] ^= 1U;
	proof[8U] ^= 0x80U;
	test_report("02.02.004", "Reject unsupported proof scheme.", !qstp_pki_root_verify(&m_root, proof, m_prooflen, &m_policy));
	proof[8U] ^= 0x80U;
	proof[11U] ^= 1U;
	test_report("02.02.005", "Reject different signer fingerprint.", !qstp_pki_root_verify(&m_root, proof, m_prooflen, &m_policy));
	proof[11U] ^= 1U;
	proof[m_prooflen - 1U] ^= 1U;
	test_report("02.02.006", "Reject corrupted external signature.", !qstp_pki_root_verify(&m_root, proof, m_prooflen, &m_policy));
}

/*! \brief Reject missing, shortened and extended proof inputs. */
static void test_proof_length(void)
{
	uint8_t proof[QSTP_PKI_PROOF_MAX + 1U] = { 0U };

	qsc_memutils_copy(proof, m_proof, m_prooflen);
	test_report("02.02.007", "Reject absent proof in PKI mode.", !qstp_pki_root_verify(&m_root, NULL, 0U, &m_policy));
	test_report("02.02.008", "Reject truncated proof.", !qstp_pki_root_verify(&m_root, proof, m_prooflen - 1U, &m_policy));
	test_report("02.02.009", "Reject trailing proof bytes.", !qstp_pki_root_verify(&m_root, proof, m_prooflen + 1U, &m_policy));
}

/*! \brief Reject tampered and unauthorized native roots. */
static void test_root_binding(void)
{
	qstp_root_certificate root = m_root;
	qstp_root_signature_key key = { 0 };
	char issuer[QSTP_CERTIFICATE_ISSUER_SIZE] = "Unrelated root";

	root.csig[0U] ^= 1U;
	test_report("02.02.010", "Reject corrupted native self-signature.", !qstp_pki_root_verify(&root, m_proof, m_prooflen, &m_policy));
	qstp_root_key_generate(&key, issuer, 30U);
	qstp_root_certificate_extract(&root, &key);
	test_report("02.02.011", "Reject proof replay against independently generated root.", qstp_pki_native_root_verify(&root) &&
		!qstp_pki_root_verify(&root, m_proof, m_prooflen, &m_policy));
	qsc_memutils_secure_erase(&key, sizeof(key));
}

/*! \brief Check the signer's decoded EKU policy at the request-generation boundary. */
static void test_signer_purpose(void)
{
	qsc_x509_certificate signer = m_certs[0U];
	uint8_t request[QSTP_PKI_REQUEST_SIZE] = { 0U };

	signer.extensions.extendedkeyusage.present = true;
	signer.extensions.extendedkeyusage.bits = QSC_X509_EXTENDED_KEY_USAGE_SERVER_AUTH;
	test_report("02.02.012", "Restricted TLS signer is ineligible for a QSTP root request.", !qstp_pki_root_request(&m_root, &signer, request));
	signer.extensions.extendedkeyusage.bits = QSC_X509_EXTENDED_KEY_USAGE_ANY;
	test_report("02.02.013", "Unrestricted EKU permits a pinned root signer.", qstp_pki_root_request(&m_root, &signer, request));
}

/*! \brief Reject an unapproved signer and absent anchor. */
static void test_trust_policy(void)
{
	qstp_pki_policy policy = m_policy;
	qsc_x509_store store = m_store;

	policy.signerid[0U] ^= 1U;
	test_report("02.02.014", "Reject signer outside authorized fingerprint policy.", !qstp_pki_root_verify(&m_root, m_proof, m_prooflen, &policy));
	policy = m_policy;
	store.count = 0U;
	policy.store = &store;
	test_report("02.02.015", "Reject path without configured anchor.", !qstp_pki_root_verify(&m_root, m_proof, m_prooflen, &policy));
}

/*! \brief Check explicit post-quantum policy and unavailable required revocation evidence.
 * \param pq: True for the all-post-quantum fixture.
 */
static void test_policy_modes(bool pq)
{
	qstp_pki_policy policy = m_policy;
	qsc_x509_revocation_options revocation = { 0 };

	policy.allow_classical = false;
	test_report("02.02.016", "Post-quantum-only policy matches expected fixture.", qstp_pki_root_verify(&m_root, m_proof, m_prooflen, &policy) == pq);
	policy = m_policy;
	qsc_x509_revocation_options_initialize(&revocation);
	revocation.mode = QSC_X509_REVOCATION_MODE_REQUIRE_VALID_CRL;
	policy.revocation = &revocation;
	test_report("02.02.017", "Reject unavailable required CRL evidence.", !qstp_pki_root_verify(&m_root, m_proof, m_prooflen, &policy));
}

/*! \brief Return an independently generated fixture signature for the exact request.
 * \param scheme: Requested signing scheme.
 * \param input: Canonical signing-request bytes.
 * \param inputlen: Request length.
 * \param signature: Writable signature bytes.
 * \param signaturelen: Input capacity and output actual length.
 * \param context: Pointer to a boolean indicating invocation.
 * \return True only for the known correct request and sufficient capacity.
 */
static bool test_sign_provider(qstp_pki_scheme scheme, const uint8_t* input, size_t inputlen, uint8_t* signature, size_t* signaturelen, void* context)
{
	uint8_t request[QSTP_PKI_REQUEST_SIZE] = { 0U };
	size_t len;

	*(bool*)context = true;
	len = m_prooflen - QSTP_PKI_PROOF_HEADER_SIZE;

	if (qstp_pki_root_request(&m_root, &m_certs[0U], request) && (uint8_t)scheme == m_proof[8U] &&
		inputlen == sizeof(request) && qsc_memutils_are_equal(request, input, inputlen) && *signaturelen >= len)
	{
		qsc_memutils_copy(signature, m_proof + QSTP_PKI_PROOF_HEADER_SIZE, len);
		*signaturelen = len;
		return true;
	}

	*signaturelen = 0U;
	return false;
}

/*! \brief Exercise provider invocation, output capacity and pre-sign authorization. */
static void test_provider(void)
{
	qstp_pki_policy policy = m_policy;
	uint8_t proof[QSTP_PKI_PROOF_MAX] = { 0U };
	size_t len;
	bool called;

	called = false;
	len = sizeof(proof);
	test_report("02.02.018", "External callback produces verified proof.", qstp_pki_root_sign(&m_root, &policy, test_sign_provider, &called, proof, &len) &&
		called && len == m_prooflen && qsc_memutils_are_equal(proof, m_proof, len));
	called = false;
	len = sizeof(proof);
	policy.signerid[0U] ^= 1U;
	test_report("02.02.019", "Unauthorized policy never invokes signer.", !qstp_pki_root_sign(&m_root, &policy, test_sign_provider, &called, proof, &len) &&
		!called && len == 0U);
	len = 1U;
	test_report("02.02.020", "Reject insufficient proof capacity.", !qstp_pki_root_attach(&m_root, m_proof + QSTP_PKI_PROOF_HEADER_SIZE,
		m_prooflen - QSTP_PKI_PROOF_HEADER_SIZE, &m_policy, proof, &len) && len == 0U);
}

/*! \brief Reject oversized encryption and sequence exhaustion without advancing state. */
static void test_packet_bounds(void)
{
	qstp_connection_state cns = { 0 };
	qstp_network_packet pkt = { 0 };
	uint8_t msg[1U] = { 0U };
	uint8_t out[1U + QSTP_MACTAG_SIZE] = { 0U };

	cns.exflag = qstp_flag_session_established;
	pkt.pmessage = out;
	test_report("02.02.027", "Reject oversized record before encryption.", qstp_encrypt_packet(&cns, &pkt, msg, QSTP_PACKET_MESSAGE_MAX) != qstp_error_none && cns.txseq == 0U);
	test_report("02.02.028", "Propagate rejected cipher state without advancing sequence.", qstp_encrypt_packet(&cns, &pkt, msg, sizeof(msg)) == qstp_error_channel_down &&
		cns.txseq == 0U && cns.exflag == qstp_flag_none && pkt.msglen == 0U);
	cns.exflag = qstp_flag_session_established;
	cns.txseq = UINT64_MAX;
	test_report("02.02.029", "Reject sequence wrap before encryption.", qstp_encrypt_packet(&cns, &pkt, msg, sizeof(msg)) != qstp_error_none && cns.txseq == UINT64_MAX);
}

/*! \brief Verify the primary API accepts only a post-quantum path.
 * \param proofpath: Known externally generated proof.
 * \param chainpaths: Authorized signer and anchor DER files.
 * \param pq: Whether the fixture uses an all-PQ path.
 */
static void test_default_verify(const char* proofpath, const char* const* chainpaths, bool pq)
{
	test_report("02.02.021", "Primary verification requires PQ authorization.",
		qstp_pki_verify_root_certificate(&m_root, proofpath, chainpaths, 2U) == pq);
}

/*! \brief Exercise the primary provider API without preparing a decoded trust policy.
 * \param chainpaths: Authorized signer and anchor DER files.
 * \param pq: Whether the fixture uses an all-PQ path.
 */
static void test_default_provider(const char* const* chainpaths, bool pq)
{
	uint8_t proof[QSTP_PKI_PROOF_MAX] = { 0U };
	size_t len;
	bool called;
	bool res;

	called = false;
	len = sizeof(proof);
	res = qstp_pki_sign_root_certificate_provider(&m_root, chainpaths, 2U, test_sign_provider, &called, proof, &len);

	if (pq == true)
	{
		test_report("02.02.022", "Primary provider signs and verifies PQ proof.", res && called && len == m_prooflen &&
			qsc_memutils_are_equal(proof, m_proof, len));
	}
	else
	{
		test_report("02.02.022", "Primary provider refuses classical signing before invocation.", !res && !called && len == 0U);
	}
}

/*! \brief Read a bounded private-key fixture.
 * \param path: Fixture PKCS #8 DER filename.
 * \param len: Exact length on success, zero on failure.
 * \return Allocated bytes; caller securely erases and frees them.
 */
static uint8_t* test_read_key(const char* path, size_t* len)
{
	uint8_t* key;
	size_t size;

	key = NULL;
	*len = 0U;
	size = qsc_fileutils_get_size(path);

	if (size != 0U && size <= QSTP_PKI_CERTIFICATE_MAX)
	{
		key = qsc_memutils_malloc(size);

		if (key != NULL)
		{
			if (qsc_fileutils_copy_file_to_stream(path, (char*)key, size) == size)
			{
				*len = size;
			}
			else
			{
				qsc_memutils_secure_erase(key, size);
				qsc_memutils_alloc_free(key);
				key = NULL;
			}
		}
	}

	return key;
}

/*! \brief Qualify software signing with a real matching PKCS #8 key.
 * \param keypath: Correct signer private-key fixture.
 * \param chainpaths: Independently configured signer and anchor.
 */
static void test_software_sign(const char* keypath, const char* const* chainpaths)
{
	uint8_t proof[QSTP_PKI_PROOF_MAX] = { 0U };
	uint8_t* key;
	size_t keylen;
	size_t len;

	key = test_read_key(keypath, &keylen);
	len = sizeof(proof);

	test_report("02.02.023", "Software API produces independently verified PQ proof.", key != NULL &&
		qstp_pki_sign_root_certificate(&m_root, key, keylen, chainpaths, 2U, proof, &len) &&
		qstp_pki_root_verify(&m_root, proof, len, &m_policy));

	if (key != NULL)
	{
		len = 1U;
		test_report("02.02.024", "Software signing rejects insufficient proof capacity.",
			!qstp_pki_sign_root_certificate(&m_root, key, keylen, chainpaths, 2U, proof, &len) && len == 0U);

		len = sizeof(proof);
		test_report("02.02.025", "Software signing rejects truncated PKCS #8 key.",
			!qstp_pki_sign_root_certificate(&m_root, key, keylen - 1U, chainpaths, 2U, proof, &len) && len == 0U);

		qsc_memutils_secure_erase(key, keylen);
		qsc_memutils_alloc_free(key);
	}
}

/*! \brief Reject a different signing key of the same PQ parameter set.
 * \param keypath: Independently generated nonmatching signer key.
 * \param chainpaths: Independently configured signer and anchor.
 */
static void test_wrong_software_key(const char* keypath, const char* const* chainpaths)
{
	uint8_t proof[QSTP_PKI_PROOF_MAX] = { 0U };
	uint8_t* key;
	size_t keylen;
	size_t len;

	key = test_read_key(keypath, &keylen);
	len = sizeof(proof);

	test_report("02.02.026", "Software signing rejects nonmatching private key.", key != NULL &&
		!qstp_pki_sign_root_certificate(&m_root, key, keylen, chainpaths, 2U, proof, &len) && len == 0U);

	if (key != NULL)
	{
		qsc_memutils_secure_erase(key, keylen);
		qsc_memutils_alloc_free(key);
	}
}

/*! \brief Run fixture tests sequentially.
 * \param argc: Argument count.
 * \param argv: Native root, proof, signer DER, anchor DER, and classical or pq mode; optionally matching and nonmatching PKCS #8 key paths.
 * \return Zero for all tests passing; nonzero for fixture or test failure.
 */
int qstp_test_pki_run(int argc, char** argv)
{
	const char* chainpaths[2U];
	bool pq;

	printf("[INFO] QSTP PKI root authorization tests (offline fixtures)\n");

	if (argc != 6 && argc != 8)
	{
		printf("Usage: pki_test root.qrr proof.qrp signer.der anchor.der classical|pq [key.der wrong-key.der]\n");
		return 1;
	}

	pq = argv[5U][0U] == 'p';
	chainpaths[0U] = argv[3U];
	chainpaths[1U] = argv[4U];
	m_prooflen = qsc_fileutils_get_size(argv[2U]);

	if (!qstp_root_file_to_certificate(&m_root, argv[1U]) || m_prooflen <= QSTP_PKI_PROOF_HEADER_SIZE ||
		m_prooflen > sizeof(m_proof) || qsc_fileutils_copy_file_to_stream(argv[2U], (char*)m_proof, m_prooflen) != m_prooflen ||
		!test_load_certificate(argv[3U], 0U) || !test_load_certificate(argv[4U], 1U))
	{
		qstp_test_print_result("02.02.900", "Invalid fixture file or size.", false);
		return 1;
	}

	m_chain.certificates = m_certs;
	m_chain.count = 2U;
	qsc_x509_store_initialize(&m_store, &m_anchor, 1U);

	if (qsc_x509_store_add_anchor(&m_store, &m_certs[1U], true) != QSC_ASN1_STATUS_SUCCESS)
	{
		qstp_test_print_result("02.02.901", "Could not configure trust anchor.", false);
		return 1;
	}

	m_policy.chain = &m_chain;
	m_policy.store = &m_store;
	m_policy.allow_classical = !pq;
	qsc_sha3_compute256(m_policy.signerid, m_certs[0U].der, m_certs[0U].derlen);

	test_valid();
	test_modified_proof();
	test_proof_length();
	test_root_binding();
	test_signer_purpose();
	test_trust_policy();
	test_policy_modes(pq);
	test_provider();
	test_default_verify(argv[2U], chainpaths, pq);
	test_default_provider(chainpaths, pq);

	if (argc == 8)
	{
		test_software_sign(argv[6U], chainpaths);
		test_wrong_software_key(argv[7U], chainpaths);
	}

	test_packet_bounds();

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
	return qstp_test_pki_run(argc, argv);
}
#endif
