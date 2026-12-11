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

#include "pki.h"
#include "acp.h"
#include "dilithium.h"
#include "sphincsplus.h"
#include "x509spki.h"
#include "x509key.h"
#include "fileutils.h"
#include "intutils.h"
#include "memutils.h"
#include "sha3.h"
#include "stringutils.h"
#include "timestamp.h"
#include "x509cert.h"
#include "x509sig.h"
#include "x509sigver.h"
#include "x509store.h"
#include "x509time.h"
#include <time.h>

/*! \brief Domain and version marker for the signing request and proof. */
static const uint8_t PKI_DOMAIN[8U] = { 'Q', 'S', 'T', 'P', 'P', 'K', 'I', '1' };

/*! \brief Size of QSC verification scratch, including signed and recovered certificate data. */
#define PKI_VERIFY_BUFFER_SIZE (QSC_X509_SIGNATURE_MAX + (2U * QSTP_PKI_CERTIFICATE_MAX))

/*! \struct pki_file_policy
 * \brief Private owner of decoded certification path, original DER and store.
 */
typedef struct pki_file_policy
{
	qstp_pki_policy policy;						/*!< Borrowed-pointer policy for verification. */
	qsc_x509_chain chain;						/*!< Ordered decoded path. */
	qsc_x509_store store;						/*!< Trust store descriptor. */
	qsc_x509_trust_anchor* anchor;				/*!< Heap-owned anchor storage. */
	qsc_x509_certificate* certificates;			/*!< Heap-owned decoded certificates. */
	uint8_t* der[QSTP_PKI_CHAIN_MAX];			/*!< Heap-owned DER backing for each decoded certificate. */
} pki_file_policy;

/*! \brief Map the signer's public key to a supported v1 signature scheme.
 * \param signer: Parsed signer certificate.
 * \return The supported scheme, or none.
 */
static qstp_pki_scheme pki_signer_scheme(const qsc_x509_certificate* signer)
{
	const qsc_x509_algorithm_identifier* alg;
	qstp_pki_scheme res;

	res = qstp_pki_scheme_none;

	if (signer != NULL)
	{
		alg = &signer->subjectpublickeyinfo.algorithm;

		if (alg->publickey == QSC_X509_PUBLIC_KEY_ALGORITHM_EC)
		{
			if (alg->curve == QSC_X509_NAMED_CURVE_PRIME256V1)
			{
				res = qstp_pki_scheme_ecdsa_p256;
			}
			else if (alg->curve == QSC_X509_NAMED_CURVE_SECP384R1)
			{
				res = qstp_pki_scheme_ecdsa_p384;
			}
			else if (alg->curve == QSC_X509_NAMED_CURVE_SECP521R1)
			{
				res = qstp_pki_scheme_ecdsa_p521;
			}
		}
		else if (alg->publickey == QSC_X509_PUBLIC_KEY_ALGORITHM_ED25519)
		{
			res = qstp_pki_scheme_ed25519;
		}
		else if (alg->publickey == QSC_X509_PUBLIC_KEY_ALGORITHM_ED448)
		{
			res = qstp_pki_scheme_ed448;
		}
		else if (alg->publickey == QSC_X509_PUBLIC_KEY_ALGORITHM_ML_DSA)
		{
			if (alg->pqcparameter == QSC_X509_PQC_PARAMETER_SET_ML_DSA_44)
			{
				res = qstp_pki_scheme_mldsa44;
			}
			else if (alg->pqcparameter == QSC_X509_PQC_PARAMETER_SET_ML_DSA_65)
			{
				res = qstp_pki_scheme_mldsa65;
			}
			else if (alg->pqcparameter == QSC_X509_PQC_PARAMETER_SET_ML_DSA_87)
			{
				res = qstp_pki_scheme_mldsa87;
			}
		}
		else if (alg->publickey == QSC_X509_PUBLIC_KEY_ALGORITHM_SLH_DSA)
		{
			switch (alg->pqcparameter)
			{
				case QSC_X509_PQC_PARAMETER_SET_SLH_DSA_SHAKE_128S:
				{
					res = qstp_pki_scheme_slhdsa_shake128s;
					break;
				}
				case QSC_X509_PQC_PARAMETER_SET_SLH_DSA_SHAKE_128F:
				{
					res = qstp_pki_scheme_slhdsa_shake128f;
					break;
				}
				case QSC_X509_PQC_PARAMETER_SET_SLH_DSA_SHAKE_192S:
				{
					res = qstp_pki_scheme_slhdsa_shake192s;
					break;
				}
				case QSC_X509_PQC_PARAMETER_SET_SLH_DSA_SHAKE_192F:
				{
					res = qstp_pki_scheme_slhdsa_shake192f;
					break;
				}
				case QSC_X509_PQC_PARAMETER_SET_SLH_DSA_SHAKE_256S:
				{
					res = qstp_pki_scheme_slhdsa_shake256s;
					break;
				}
				case QSC_X509_PQC_PARAMETER_SET_SLH_DSA_SHAKE_256F:
				{
					res = qstp_pki_scheme_slhdsa_shake256f;
					break;
				}
				default:
				{
					break;
				}
			}
		}
	}

	return res;
}

/*! \brief Translate the stable v1 scheme identifier to the QSC verifier algorithm.
 * \param scheme: External proof scheme.
 * \return QSC signature algorithm, or none.
 */
static qsc_x509_signature_algorithm pki_signature_algorithm(qstp_pki_scheme scheme)
{
	qsc_x509_signature_algorithm res;

	switch (scheme)
	{
		case qstp_pki_scheme_ecdsa_p256:
		{
			res = QSC_X509_SIGNATURE_ALGORITHM_ECDSA_SHA256;
			break;
		}
		case qstp_pki_scheme_ecdsa_p384:
		{
			res = QSC_X509_SIGNATURE_ALGORITHM_ECDSA_SHA384;
			break;
		}
		case qstp_pki_scheme_ecdsa_p521:
		{
			res = QSC_X509_SIGNATURE_ALGORITHM_ECDSA_SHA512;
			break;
		}
		case qstp_pki_scheme_ed25519:
		{
			res = QSC_X509_SIGNATURE_ALGORITHM_ED25519;
			break;
		}
		case qstp_pki_scheme_ed448:
		{
			res = QSC_X509_SIGNATURE_ALGORITHM_ED448;
			break;
		}
		case qstp_pki_scheme_mldsa44:
		{
			res = QSC_X509_SIGNATURE_ALGORITHM_ML_DSA_44;
			break;
		}
		case qstp_pki_scheme_mldsa65:
		{
			res = QSC_X509_SIGNATURE_ALGORITHM_ML_DSA_65;
			break;
		}
		case qstp_pki_scheme_mldsa87:
		{
			res = QSC_X509_SIGNATURE_ALGORITHM_ML_DSA_87;
			break;
		}
		case qstp_pki_scheme_slhdsa_shake128s:
		{
			res = QSC_X509_SIGNATURE_ALGORITHM_SLH_DSA_SHAKE_128S;
			break;
		}
		case qstp_pki_scheme_slhdsa_shake128f:
		{
			res = QSC_X509_SIGNATURE_ALGORITHM_SLH_DSA_SHAKE_128F;
			break;
		}
		case qstp_pki_scheme_slhdsa_shake192s:
		{
			res = QSC_X509_SIGNATURE_ALGORITHM_SLH_DSA_SHAKE_192S;
			break;
		}
		case qstp_pki_scheme_slhdsa_shake192f:
		{
			res = QSC_X509_SIGNATURE_ALGORITHM_SLH_DSA_SHAKE_192F;
			break;
		}
		case qstp_pki_scheme_slhdsa_shake256s:
		{
			res = QSC_X509_SIGNATURE_ALGORITHM_SLH_DSA_SHAKE_256S;
			break;
		}
		case qstp_pki_scheme_slhdsa_shake256f:
		{
			res = QSC_X509_SIGNATURE_ALGORITHM_SLH_DSA_SHAKE_256F;
			break;
		}
		default:
		{
			res = QSC_X509_SIGNATURE_ALGORITHM_NONE;
			break;
		}
	}

	return res;
}

/*! \brief Check the supported path signature algorithm policy.
 * \param alg: Decoded certificate signature algorithm.
 * \param requirepq: Require a post-quantum signature.
 * \return True if allowed.
 */
static bool pki_algorithm_allowed(qsc_x509_signature_algorithm alg, bool requirepq)
{
	bool res;

	res = qsc_x509_signature_algorithm_is_ml_dsa(alg) || qsc_x509_signature_algorithm_is_slh_dsa(alg);

	if (requirepq == false)
	{
		res = res || alg == QSC_X509_SIGNATURE_ALGORITHM_ECDSA_SHA256 ||
			alg == QSC_X509_SIGNATURE_ALGORITHM_ECDSA_SHA384 || alg == QSC_X509_SIGNATURE_ALGORITHM_ECDSA_SHA512 ||
			alg == QSC_X509_SIGNATURE_ALGORITHM_ED25519 || alg == QSC_X509_SIGNATURE_ALGORITHM_ED448;
	}

	return res;
}

/*! \brief Get the current UTC calendar time using the platform's thread-safe conversion.
 * \param now: Writable X.509 calendar time.
 * \return True on successful conversion.
 */
static bool pki_utc_now(qsc_asn1_time* now)
{
	struct tm tmv = { 0 };
	time_t epoch;
	bool res;

	epoch = time(NULL);
	res = false;

	if (epoch != (time_t)-1)
	{
#if defined(QSC_SYSTEM_OS_WINDOWS)
		res = gmtime_s(&tmv, &epoch) == 0;
#else
		res = gmtime_r(&epoch, &tmv) != NULL;
#endif
		if (res == true)
		{
			now->year = (uint16_t)(tmv.tm_year + 1900);
			now->month = (uint8_t)(tmv.tm_mon + 1);
			now->day = (uint8_t)tmv.tm_mday;
			now->hour = (uint8_t)tmv.tm_hour;
			now->minute = (uint8_t)tmv.tm_min;
			now->second = (uint8_t)tmv.tm_sec;
			now->generalized = now->year >= 2050U;
		}
	}

	return res;
}

/*! \brief Check a bounded decoded certificate has its original DER backing.
 * \param cert: Borrowed decoded certificate.
 * \return True if its backing length is in range.
 */
static bool pki_der_valid(const qsc_x509_certificate* cert)
{
	return cert != NULL && cert->der != NULL && cert->derlen != 0U && cert->derlen <= QSTP_PKI_CERTIFICATE_MAX;
}

/*! \brief Require a dedicated non-CA signer with explicit digitalSignature usage.
 * \param signer: Borrowed parsed certificate.
 * \return True for a non-CA signing key with absent or unrestricted extended usage.
 */
static bool pki_signer_valid(const qsc_x509_certificate* signer)
{
	return pki_der_valid(signer) && signer->extensions.keyusage.present &&
		(signer->extensions.keyusage.bits & QSC_X509_KEY_USAGE_DIGITAL_SIGNATURE) != 0U &&
		(!signer->extensions.extendedkeyusage.present ||
		(signer->extensions.extendedkeyusage.bits & QSC_X509_EXTENDED_KEY_USAGE_ANY) != 0U) &&
		qsc_x509_certificate_is_ca(signer) == false &&
		pki_signer_scheme(signer) != qstp_pki_scheme_none;
}

/*! \brief Validate the independently configured signer and X.509 certification path.
 * \param policy: Borrowed policy with ordered path and separate anchor store.
 * \param state: Initialized QSC verification scratch state.
 * \return True only for an authorized signer and valid path.
 */
static bool pki_policy_verify(const qstp_pki_policy* policy, qsc_x509_verify_state* state)
{
	qsc_x509_verify_options options;
	qsc_asn1_time now = { 0 };
	uint8_t id[QSTP_PKI_IDENTIFIER_SIZE] = { 0U };
	const qsc_x509_certificate* last;
	bool anchor;
	bool res;

	res = false;
	anchor = false;

	if (policy != NULL && policy->chain != NULL && policy->store != NULL &&
		policy->chain->certificates != NULL && policy->chain->count >= 2U &&
		policy->chain->count <= QSTP_PKI_CHAIN_MAX && policy->store->anchors != NULL &&
		policy->store->count != 0U && policy->store->count <= policy->store->capacity &&
		policy->store->count <= QSTP_PKI_CHAIN_MAX &&
		(policy->revocation == NULL || policy->revocation->mode == QSC_X509_REVOCATION_MODE_REQUIRE_VALID_CRL) &&
		pki_signer_valid(&policy->chain->certificates[0U]) && pki_utc_now(&now))
	{
		qsc_sha3_compute256(id, policy->chain->certificates[0U].der, policy->chain->certificates[0U].derlen);
		res = qsc_memutils_are_equal(id, policy->signerid, sizeof(id)) &&
			pki_algorithm_allowed(pki_signature_algorithm(pki_signer_scheme(&policy->chain->certificates[0U])), !policy->allow_classical);

		for (size_t i = 0U; i < policy->chain->count && res; ++i)
		{
			res = pki_der_valid(&policy->chain->certificates[i]) &&
				pki_algorithm_allowed(policy->chain->certificates[i].signaturealgorithm.signature, !policy->allow_classical);
		}

		last = &policy->chain->certificates[policy->chain->count - 1U];

		if (res && qsc_x509_certificate_is_ca(last))
		{
			for (size_t i = 0U; i < policy->store->count && anchor == false; ++i)
			{
				const qsc_x509_certificate* trusted;

				trusted = &policy->store->anchors[i].certificate;
				anchor = pki_der_valid(trusted) && trusted->derlen == last->derlen &&
					qsc_memutils_are_equal(trusted->der, last->der, last->derlen);
			}

			qsc_x509_verify_options_initialize(&options);
			options.purpose = QSC_X509_VERIFY_PURPOSE_GENERIC;
			options.rejectunsupportedcriticalextensions = true;
			options.revocation = policy->revocation;
			res = anchor && qsc_x509_chain_verify_ex(policy->chain, policy->store, &now, qsc_x509_qsc_signature_verify, state, &options) == QSC_X509_VERIFY_STATUS_SUCCESS;
		}
		else
		{
			res = false;
		}
	}

	return res;
}

/*! \brief Load a file with a bounded length.
 * \param path: File to read.
 * \param maximum: Maximum allowed bytes.
 * \param len: Receives actual length, zero on failure.
 * \return Allocated data; release with qsc_memutils_alloc_free. Erase private data before release.
 */
static uint8_t* pki_file_read(const char* path, size_t maximum, size_t* len)
{
	uint8_t* data;
	size_t size;

	data = NULL;
	*len = 0U;

	if (path != NULL && qsc_fileutils_exists(path))
	{
		size = qsc_fileutils_get_size(path);

		if (size != 0U && size <= maximum)
		{
			data = qsc_memutils_malloc(size);

			if (data != NULL)
			{
				if (qsc_fileutils_copy_file_to_stream(path, (char*)data, size) == size)
				{
					*len = size;
				}
				else
				{
					qsc_memutils_secure_erase(data, size);
					qsc_memutils_alloc_free(data);
					data = NULL;
				}
			}
		}
	}

	return data;
}

/*! \brief Release all owned public certificate buffers and structures.
 * \param owner: Initialized or zeroed private file-policy owner.
 */
static void pki_file_policy_dispose(pki_file_policy* owner)
{
	for (size_t i = 0U; i < QSTP_PKI_CHAIN_MAX; ++i)
	{
		if (owner->der[i] != NULL)
		{
			qsc_memutils_alloc_free(owner->der[i]);
		}
	}

	if (owner->certificates != NULL)
	{
		qsc_memutils_alloc_free(owner->certificates);
	}

	if (owner->anchor != NULL)
	{
		qsc_memutils_alloc_free(owner->anchor);
	}

	qsc_memutils_clear(owner, sizeof(*owner));
}

/*! \brief Load independently configured DER paths, retaining their backing bytes.
 * \param owner: Zeroed private owner; caller disposes on all return paths.
 * \param paths: Ordered signer, intermediate(s), trusted anchor filenames.
 * \param count: Number of filenames.
 * \param requirepq: Require a post-quantum path.
 * \return True on successful decode and trust-policy initialization.
 */
static bool pki_file_policy_load(pki_file_policy* owner, const char* const* paths, size_t count, bool requirepq)
{
	size_t len;
	bool res;

	res = false;

	if (paths != NULL && count >= 2U && count <= QSTP_PKI_CHAIN_MAX)
	{
		owner->certificates = qsc_memutils_malloc(count * sizeof(qsc_x509_certificate));
		owner->anchor = qsc_memutils_malloc(sizeof(qsc_x509_trust_anchor));

		if (owner->certificates != NULL && owner->anchor != NULL)
		{
			qsc_memutils_clear(owner->certificates, count * sizeof(qsc_x509_certificate));
			qsc_memutils_clear(owner->anchor, sizeof(qsc_x509_trust_anchor));
			res = true;

			for (size_t i = 0U; i < count && res; ++i)
			{
				owner->der[i] = pki_file_read(paths[i], QSTP_PKI_CERTIFICATE_MAX, &len);
				res = owner->der[i] != NULL &&
					qsc_x509_certificate_decode_der(owner->der[i], len, &owner->certificates[i]) == QSC_ASN1_STATUS_SUCCESS;
			}

			if (res)
			{
				owner->chain.certificates = owner->certificates;
				owner->chain.count = count;
				qsc_x509_store_initialize(&owner->store, owner->anchor, 1U);
				res = qsc_x509_store_add_anchor(&owner->store, &owner->certificates[count - 1U],
					qsc_x509_certificate_is_self_issued(&owner->certificates[count - 1U])) == QSC_ASN1_STATUS_SUCCESS;

				if (res)
				{
					owner->policy.chain = &owner->chain;
					owner->policy.store = &owner->store;
					owner->policy.allow_classical = !requirepq;
					qsc_sha3_compute256(owner->policy.signerid, owner->certificates[0U].der, owner->certificates[0U].derlen);
				}
			}
		}
	}

	return res;
}

/*! \brief Validate a file-producing PKI call's distinct output name.
 * \param output: Borrowed destination path.
 * \param first: Borrowed native root input path.
 * \param second: Borrowed signer certificate, signature or private-key path.
 * \param chainpaths: Optional borrowed array of certificate paths when chaincount is nonzero.
 * \param chaincount: Zero for request generation, otherwise 2 through QSTP_PKI_CHAIN_MAX.
 * \return True on non-NULL, distinct path strings and valid chain inputs.
 * \note Textual check only. The caller must ensure no filesystem aliases identify
 * the same file and retain stable input paths throughout the synchronous operation.
 */
static bool pki_file_output_distinct(const char* output, const char* first, const char* second, const char* const* chainpaths, size_t chaincount)
{
	bool res;

	res = output != NULL && first != NULL && second != NULL &&
		qsc_stringutils_strings_equal(output, first) == false && qsc_stringutils_strings_equal(output, second) == false &&
		(chaincount == 0U || (chainpaths != NULL && chaincount >= 2U && chaincount <= QSTP_PKI_CHAIN_MAX));

	if (res == true)
	{
		for (size_t i = 0U; i < chaincount; ++i)
		{
			if (chainpaths[i] == NULL || qsc_stringutils_strings_equal(output, chainpaths[i]) == true)
			{
				res = false;
				break;
			}
		}
	}

	return res;
}

/*! \brief Sign the canonical request using the decoded ML-DSA or SLH-DSA private key.
 * \param scheme: Requested scheme, derived from the authorized signer certificate.
 * \param input: Borrowed canonical request.
 * \param inputlen: Request length.
 * \param signature: Caller-owned detached signature output.
 * \param signaturelen: In: capacity; out: actual detached signature length.
 * \param context: Borrowed decoded PKCS #8 key, valid during the call.
 * \return True only on matching post-quantum scheme and successful signing.
 */
static bool pki_software_sign(qstp_pki_scheme scheme, const uint8_t* input, size_t inputlen, uint8_t* signature, size_t* signaturelen, void* context)
{
	const qsc_x509_private_key* key;
	uint8_t signedmsg[QSC_DILITHIUM87_SIGNATURE_SIZE + QSTP_PKI_REQUEST_SIZE] = { 0U };
	size_t capacity;
	size_t len;
	size_t siglen;
	bool res;

	key = (const qsc_x509_private_key*)context;
	capacity = *signaturelen;
	*signaturelen = 0U;
	len = 0U;
	siglen = 0U;
	res = false;

	if (key != NULL && inputlen == QSTP_PKI_REQUEST_SIZE && key->algorithm.publickey == QSC_X509_PUBLIC_KEY_ALGORITHM_ML_DSA)
	{
		if (scheme == qstp_pki_scheme_mldsa44 && key->algorithm.pqcparameter == QSC_X509_PQC_PARAMETER_SET_ML_DSA_44 &&
			key->privatekeylen == QSC_DILITHIUM44_PRIVATEKEY_SIZE && capacity >= QSC_DILITHIUM44_SIGNATURE_SIZE)
		{
			siglen = QSC_DILITHIUM44_SIGNATURE_SIZE;
			res = qsc_dilithium44_sign(signedmsg, &len, input, inputlen, key->privatekey, qsc_acp_generate);
		}
		else if (scheme == qstp_pki_scheme_mldsa65 && key->algorithm.pqcparameter == QSC_X509_PQC_PARAMETER_SET_ML_DSA_65 &&
			key->privatekeylen == QSC_DILITHIUM65_PRIVATEKEY_SIZE && capacity >= QSC_DILITHIUM65_SIGNATURE_SIZE)
		{
			siglen = QSC_DILITHIUM65_SIGNATURE_SIZE;
			res = qsc_dilithium65_sign(signedmsg, &len, input, inputlen, key->privatekey, qsc_acp_generate);
		}
		else if (scheme == qstp_pki_scheme_mldsa87 && key->algorithm.pqcparameter == QSC_X509_PQC_PARAMETER_SET_ML_DSA_87 &&
			key->privatekeylen == QSC_DILITHIUM87_PRIVATEKEY_SIZE && capacity >= QSC_DILITHIUM87_SIGNATURE_SIZE)
		{
			siglen = QSC_DILITHIUM87_SIGNATURE_SIZE;
			res = qsc_dilithium87_sign(signedmsg, &len, input, inputlen, key->privatekey, qsc_acp_generate);
		}

		res = res && len == siglen + inputlen;

		if (res == true)
		{
			qsc_memutils_copy(signature, signedmsg, siglen);
			*signaturelen = siglen;
		}
	}
	else if (key != NULL && inputlen == QSTP_PKI_REQUEST_SIZE && key->algorithm.publickey == QSC_X509_PUBLIC_KEY_ALGORITHM_SLH_DSA && key->algorithm.signature == pki_signature_algorithm(scheme))
	{
		siglen = qsc_x509_signature_expected_size(key->algorithm.signature, QSC_X509_NAMED_CURVE_NONE);

		if (siglen != 0U && capacity >= siglen && key->privatekeylen == qsc_x509_private_key_expected_private_size(&key->algorithm))
		{
			switch (scheme)
			{
				case qstp_pki_scheme_slhdsa_shake128s:
				{
					res = qsc_sphincsplus_shake128s_sign_detached(signature, &len, input, inputlen, NULL, 0U, key->privatekey, qsc_acp_generate);
					break;
				}
				case qstp_pki_scheme_slhdsa_shake128f:
				{
					res = qsc_sphincsplus_shake128f_sign_detached(signature, &len, input, inputlen, NULL, 0U, key->privatekey, qsc_acp_generate);
					break;
				}
				case qstp_pki_scheme_slhdsa_shake192s:
				{
					res = qsc_sphincsplus_shake192s_sign_detached(signature, &len, input, inputlen, NULL, 0U, key->privatekey, qsc_acp_generate);
					break;
				}
				case qstp_pki_scheme_slhdsa_shake192f:
				{
					res = qsc_sphincsplus_shake192f_sign_detached(signature, &len, input, inputlen, NULL, 0U, key->privatekey, qsc_acp_generate);
					break;
				}
				case qstp_pki_scheme_slhdsa_shake256s:
				{
					res = qsc_sphincsplus_shake256s_sign_detached(signature, &len, input, inputlen, NULL, 0U, key->privatekey, qsc_acp_generate);
					break;
				}
				case qstp_pki_scheme_slhdsa_shake256f:
				{
					res = qsc_sphincsplus_shake256f_sign_detached(signature, &len, input, inputlen, NULL, 0U, key->privatekey, qsc_acp_generate);
					break;
				}
				default:
				{
					break;
				}
			}

			if (res && len == siglen)
			{
				*signaturelen = len;
			}
			else
			{
				res = false;
			}
		}
	}

	return res;
}

bool qstp_pki_native_root_verify(const qstp_root_certificate* root)
{
#if defined(QSTP_EXTERNAL_SIGNED_ROOT)
	(void)root;
	return false;
#else
	uint64_t now;

	now = qsc_timestamp_datetime_utc();

	return root != NULL && root->algorithm == QSTP_CONFIGURATION_SET &&
		root->version == qstp_version_set_one_zero && root->expiration.from < root->expiration.to &&
		root->expiration.from <= now && now < root->expiration.to &&
		qstp_root_certificate_verify(root);
#endif
}

bool qstp_pki_root_request(const qstp_root_certificate* root, const qsc_x509_certificate* signer, uint8_t output[QSTP_PKI_REQUEST_SIZE])
{
	bool res;

	res = false;

	if (output != NULL && pki_signer_valid(signer) && qstp_pki_native_root_verify(root))
	{
		qsc_memutils_copy(output, PKI_DOMAIN, sizeof(PKI_DOMAIN));
		output[8U] = (uint8_t)pki_signer_scheme(signer);
		qstp_root_certificate_hash(output + 9U, root);
		qsc_sha3_compute256(output + 41U, signer->der, signer->derlen);
		res = true;
	}

	return res;
}

bool qstp_pki_root_verify(const qstp_root_certificate* root, const uint8_t* proof, size_t prooflen, const qstp_pki_policy* policy)
{
	qsc_x509_verify_state state = { 0 };
	uint8_t request[QSTP_PKI_REQUEST_SIZE] = { 0U };
	uint8_t* scratch;
	size_t siglen;
	bool res;

	res = false;

	if (proof != NULL && prooflen > QSTP_PKI_PROOF_HEADER_SIZE && prooflen <= QSTP_PKI_PROOF_MAX &&
		policy != NULL && policy->chain != NULL && policy->chain->certificates != NULL && policy->chain->count >= 2U &&
		qsc_memutils_are_equal(proof, PKI_DOMAIN, sizeof(PKI_DOMAIN)))
	{
		siglen = qsc_intutils_le8to16(proof + 9U);

		if (siglen == prooflen - QSTP_PKI_PROOF_HEADER_SIZE &&
			qstp_pki_root_request(root, &policy->chain->certificates[0U], request) &&
			proof[8U] == request[8U] && qsc_memutils_are_equal(proof + 11U, request + 41U, QSTP_PKI_IDENTIFIER_SIZE))
		{
			scratch = qsc_memutils_malloc(PKI_VERIFY_BUFFER_SIZE);

			if (scratch != NULL)
			{
				qsc_x509_qsc_verify_state_initialize(&state, scratch, PKI_VERIFY_BUFFER_SIZE);

				if (pki_policy_verify(policy, &state))
				{
					res = qsc_x509_qsc_verify_signed_data(request, sizeof(request), proof + QSTP_PKI_PROOF_HEADER_SIZE,
						siglen, 0U, pki_signature_algorithm((qstp_pki_scheme)proof[8U]),
						&policy->chain->certificates[0U].subjectpublickeyinfo, &state);
				}

				qsc_memutils_alloc_free(scratch);
			}
		}
	}

	return res;
}

bool qstp_pki_root_attach(const qstp_root_certificate* root, const uint8_t* signature, size_t signaturelen, const qstp_pki_policy* policy, uint8_t* proof, size_t* prooflen)
{
	uint8_t request[QSTP_PKI_REQUEST_SIZE] = { 0U };
	size_t capacity;
	size_t len;
	bool res;

	res = false;

	if (prooflen != NULL)
	{
		capacity = *prooflen;
		*prooflen = 0U;

		if (proof != NULL && signature != NULL && signaturelen != 0U && signaturelen <= QSC_X509_SIGNATURE_MAX &&
			policy != NULL && policy->chain != NULL && policy->chain->certificates != NULL && policy->chain->count >= 2U &&
			capacity >= QSTP_PKI_PROOF_HEADER_SIZE + signaturelen &&
			qstp_pki_root_request(root, &policy->chain->certificates[0U], request))
		{
			len = QSTP_PKI_PROOF_HEADER_SIZE + signaturelen;
			qsc_memutils_copy(proof, PKI_DOMAIN, sizeof(PKI_DOMAIN));
			proof[8U] = request[8U];
			qsc_intutils_le16to8(proof + 9U, (uint16_t)signaturelen);
			qsc_memutils_copy(proof + 11U, request + 41U, QSTP_PKI_IDENTIFIER_SIZE);
			qsc_memutils_copy(proof + QSTP_PKI_PROOF_HEADER_SIZE, signature, signaturelen);

			if (qstp_pki_root_verify(root, proof, len, policy))
			{
				*prooflen = len;
				res = true;
			}
			else
			{
				qsc_memutils_clear(proof, len);
			}
		}
	}

	return res;
}

bool qstp_pki_root_sign(const qstp_root_certificate* root, const qstp_pki_policy* policy, qstp_pki_sign_callback sign, void* context, uint8_t* proof, size_t* prooflen)
{
	qsc_x509_verify_state state = { 0 };
	uint8_t request[QSTP_PKI_REQUEST_SIZE] = { 0U };
	uint8_t signature[QSC_X509_SIGNATURE_MAX] = { 0U };
	uint8_t* scratch;
	size_t len;
	size_t capacity;
	bool res;

	res = false;

	if (prooflen != NULL)
	{
		capacity = *prooflen;
		*prooflen = 0U;

		if (proof != NULL && sign != NULL && policy != NULL && policy->chain != NULL &&
			policy->chain->certificates != NULL && policy->chain->count >= 2U &&
			qstp_pki_root_request(root, &policy->chain->certificates[0U], request))
		{
			scratch = qsc_memutils_malloc(PKI_VERIFY_BUFFER_SIZE);

			if (scratch != NULL)
			{
				qsc_x509_qsc_verify_state_initialize(&state, scratch, PKI_VERIFY_BUFFER_SIZE);

				if (pki_policy_verify(policy, &state))
				{
					len = sizeof(signature);

					if (sign((qstp_pki_scheme)request[8U], request, sizeof(request), signature, &len, context) &&
						len != 0U && len <= sizeof(signature))
					{
						*prooflen = capacity;
						res = qstp_pki_root_attach(root, signature, len, policy, proof, prooflen);
					}
				}

				qsc_memutils_alloc_free(scratch);
			}
		}
	}

	return res;
}

bool qstp_pki_root_verify_file(const qstp_root_certificate* root, const char* proofpath, const char* const* chainpaths, size_t chaincount, bool requirepq)
{
	pki_file_policy owner = { 0 };
	uint8_t* proof;
	size_t len;
	bool res;

	res = false;
	proof = pki_file_read(proofpath, QSTP_PKI_PROOF_MAX, &len);

	if (proof != NULL)
	{
		if (pki_file_policy_load(&owner, chainpaths, chaincount, requirepq))
		{
			res = qstp_pki_root_verify(root, proof, len, &owner.policy);
		}

		pki_file_policy_dispose(&owner);
		qsc_memutils_alloc_free(proof);
	}

	return res;
}

bool qstp_pki_root_request_file(const char* rootpath, const char* signerpath, const char* requestpath)
{
	qstp_root_certificate root = { 0 };
	qsc_x509_certificate* cert;
	uint8_t request[QSTP_PKI_REQUEST_SIZE] = { 0U };
	uint8_t* der;
	size_t len;
	bool res;

	res = false;

	if (pki_file_output_distinct(requestpath, rootpath, signerpath, NULL, 0U) == true && qstp_root_file_to_certificate(&root, rootpath))
	{
		der = pki_file_read(signerpath, QSTP_PKI_CERTIFICATE_MAX, &len);

		if (der != NULL)
		{
			cert = qsc_memutils_malloc(sizeof(qsc_x509_certificate));

			if (cert != NULL)
			{
				qsc_memutils_clear(cert, sizeof(*cert));
				res = qsc_x509_certificate_decode_der(der, len, cert) == QSC_ASN1_STATUS_SUCCESS &&
					qstp_pki_root_request(&root, cert, request) &&
					qsc_fileutils_copy_stream_to_file(requestpath, (const char*)request, sizeof(request));
				qsc_x509_certificate_clear(cert);
				qsc_memutils_alloc_free(cert);
			}

			qsc_memutils_alloc_free(der);
		}
	}

	return res;
}

bool qstp_pki_root_attach_file(const char* rootpath, const char* signaturepath, const char* proofpath, const char* const* chainpaths, size_t chaincount, bool requirepq)
{
	pki_file_policy owner = { 0 };
	qstp_root_certificate root = { 0 };
	uint8_t proof[QSTP_PKI_PROOF_MAX] = { 0U };
	uint8_t* signature;
	size_t siglen;
	size_t plen;
	bool res;

	res = false;

	if (pki_file_output_distinct(proofpath, rootpath, signaturepath, chainpaths, chaincount) == true && qstp_root_file_to_certificate(&root, rootpath))
	{
		signature = pki_file_read(signaturepath, QSC_X509_SIGNATURE_MAX, &siglen);

		if (signature != NULL)
		{
			if (pki_file_policy_load(&owner, chainpaths, chaincount, requirepq))
			{
				plen = sizeof(proof);
				res = qstp_pki_root_attach(&root, signature, siglen, &owner.policy, proof, &plen) &&
					qsc_fileutils_copy_stream_to_file(proofpath, (const char*)proof, plen);
			}

			pki_file_policy_dispose(&owner);
			qsc_memutils_alloc_free(signature);
		}
	}

	return res;
}

bool qstp_pki_sign_root_certificate_provider(const qstp_root_certificate* root, const char* const* chainpaths, size_t chaincount, qstp_pki_sign_callback sign, void* context, uint8_t* proof, size_t* prooflen)
{
	pki_file_policy owner = { 0 };
	bool res;

	res = false;

	if (prooflen != NULL)
	{
		if (pki_file_policy_load(&owner, chainpaths, chaincount, true))
		{
			res = qstp_pki_root_sign(root, &owner.policy, sign, context, proof, prooflen);
		}
		else
		{
			*prooflen = 0U;
		}

		pki_file_policy_dispose(&owner);
	}

	return res;
}

bool qstp_pki_sign_root_certificate(const qstp_root_certificate* root, const uint8_t* keyder, size_t keylen, const char* const* chainpaths, size_t chaincount, uint8_t* proof, size_t* prooflen)
{
	pki_file_policy owner = { 0 };
	qsc_x509_private_key* key;
	size_t capacity;
	bool res;

	res = false;

	if (prooflen != NULL)
	{
		capacity = *prooflen;
		*prooflen = 0U;

		if (keyder != NULL && keylen != 0U && keylen <= QSTP_PKI_CERTIFICATE_MAX &&
			pki_file_policy_load(&owner, chainpaths, chaincount, true))
		{
			key = qsc_memutils_malloc(sizeof(qsc_x509_private_key));

			if (key != NULL)
			{
				if (qsc_x509_private_key_decode_pkcs8_der(keyder, keylen, key) == QSC_ASN1_STATUS_SUCCESS &&
					(key->algorithm.publickey == QSC_X509_PUBLIC_KEY_ALGORITHM_ML_DSA ||
						key->algorithm.publickey == QSC_X509_PUBLIC_KEY_ALGORITHM_SLH_DSA) &&
					(key->publickey_present == false || qsc_x509_certificate_key_match(&owner.certificates[0U], key)))
				{
					*prooflen = capacity;
					res = qstp_pki_root_sign(root, &owner.policy, pki_software_sign, key, proof, prooflen);
				}

				qsc_memutils_secure_erase(key, sizeof(*key));
				qsc_memutils_alloc_free(key);
			}
		}

		pki_file_policy_dispose(&owner);
	}

	return res;
}

bool qstp_pki_sign_root_certificate_file(const char* rootpath, const char* keypath, const char* proofpath, const char* const* chainpaths, size_t chaincount)
{
	qstp_root_certificate root = { 0 };
	uint8_t proof[QSTP_PKI_PROOF_MAX] = { 0U };
	uint8_t* key;
	size_t keylen;
	size_t prooflen;
	bool res;

	res = false;

	if (pki_file_output_distinct(proofpath, rootpath, keypath, chainpaths, chaincount) == true &&
		qstp_root_file_to_certificate(&root, rootpath))
	{
		key = pki_file_read(keypath, QSTP_PKI_CERTIFICATE_MAX, &keylen);

		if (key != NULL)
		{
			prooflen = sizeof(proof);
			res = qstp_pki_sign_root_certificate(&root, key, keylen, chainpaths, chaincount, proof, &prooflen);

			qsc_memutils_secure_erase(key, keylen);
			qsc_memutils_alloc_free(key);

			if (res == true)
			{
				res = qsc_fileutils_copy_stream_to_file(proofpath, (const char*)proof, prooflen);
			}
		}
	}

	return res;
}

bool qstp_pki_verify_root_certificate(const qstp_root_certificate* root, const char* proofpath, const char* const* chainpaths, size_t chaincount)
{
	return qstp_pki_root_verify_file(root, proofpath, chainpaths, chaincount, true);
}
