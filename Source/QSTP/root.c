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

#include "root.h"
#include "acp.h"
#include "async.h"
#include "consoleutils.h"
#include "fileutils.h"
#include "folderutils.h"
#include "memutils.h"
#include "socketclient.h"
#include "stringutils.h"
#include "timestamp.h"

/** \cond */
#define ROOT_REVOKE_MESSAGE_SIZE (QSTP_ASYMMETRIC_SIGNATURE_SIZE + QSTP_CERTIFICATE_SERIAL_SIZE)
#define ROOT_REVOKE_PACKET_SIZE (QSTP_PACKET_HEADER_SIZE + ROOT_REVOKE_MESSAGE_SIZE)
/** \endcond */

/* root functions */

bool qstp_root_certificate_export(const qstp_root_certificate* root, const char* fpath)
{
	char cpath[QSTP_STORAGE_PATH_MAX] = { 0 };
	char stem[QSTP_CERTIFICATE_ISSUER_SIZE + 1U] = { 0 };
	size_t length;
	size_t name;
	size_t base;

	if (root == NULL || fpath == NULL || !qsc_folderutils_directory_exists(fpath))
	{
		return false;
	}

	name = 0U;
	base = 0U;

	while (name < sizeof(root->issuer) && root->issuer[name] != '\0')
	{
		const char ch = root->issuer[name];

		if ((uint8_t)ch < 0x20U || (uint8_t)ch > 0x7EU || qsc_stringutils_find_char("<>:\"/\\|?*", ch) != QSC_STRINGUTILS_TOKEN_NOT_FOUND)
		{
			return false;
		}

		if (base == name && ch != '.')
		{
			stem[base] = ch;
			++base;
		}

		++name;
	}

	if (name == 0U || name == sizeof(root->issuer) || root->issuer[name - 1U] == '.' || root->issuer[name - 1U] == ' ' ||
		(base != 0U && stem[base - 1U] == ' '))
	{
		return false;
	}

	qsc_stringutils_to_uppercase(stem);

	if (qsc_stringutils_strings_equal(stem, "CON") || qsc_stringutils_strings_equal(stem, "NUL") ||
		qsc_stringutils_strings_equal(stem, "AUX") || qsc_stringutils_strings_equal(stem, "PRN") ||
		qsc_stringutils_strings_equal(stem, "CONIN$") || qsc_stringutils_strings_equal(stem, "CONOUT$") || qsc_stringutils_strings_equal(stem, "CLOCK$") ||
		(base == 4U && (qsc_stringutils_compare_strings(stem, "COM", 3U) || qsc_stringutils_compare_strings(stem, "LPT", 3U)) && stem[3U] >= '0' && stem[3U] <= '9'))
	{
		return false;
	}

	length = qsc_stringutils_string_size(fpath);

	if (length == 0U || length >= sizeof(cpath) || name + 1U + (qsc_folderutils_directory_has_delimiter(fpath) ? 0U : 1U) > sizeof(cpath) - length)
	{
		return false;
	}

	qsc_memutils_copy(cpath, fpath, length);

	if (!qsc_folderutils_directory_has_delimiter(cpath))
	{
		qsc_folderutils_append_delimiter(cpath);
		++length;
	}

	qsc_memutils_copy(cpath + length, root->issuer, name);
	return qstp_root_certificate_to_file(root, cpath);
}

/*! \brief Generate a native root key, returning a precise local status.
 * \param kset: Caller-owned output; cleared on failure.
 * \param issuer: Borrowed QSTP_CERTIFICATE_ISSUER_SIZE-byte issuer field.
 * \param exp: Validity in days.
 * \return QSTP status; no partial private key survives failure.
 * \note Synchronous; the caller must exclusively own the output and inputs must not overlap it.
 */
qstp_errors qstp_root_key_generate_ex(qstp_root_signature_key* kset, const char issuer[QSTP_CERTIFICATE_ISSUER_SIZE], uint32_t exp)
{
	uint64_t ctime;
	uint64_t period;
	qstp_errors qerr;

	qerr = qstp_error_invalid_input;

	if (kset != NULL)
	{
		qsc_memutils_secure_erase(kset, sizeof(*kset));

		if (issuer != NULL && issuer[0U] != '\0')
		{
			period = (uint64_t)exp * 24U * 60U * 60U;
			ctime = qsc_timestamp_datetime_utc();

			if (period >= QSTP_CERTIFICATE_MINIMUM_PERIOD && period <= QSTP_CERTIFICATE_MAXIMUM_PERIOD &&
				ctime != 0U && ctime <= UINT64_MAX - period)
			{
				if (qsc_acp_generate(kset->serial, QSTP_CERTIFICATE_SERIAL_SIZE) == true)
				{
					if (qstp_signature_generate_keypair(kset->verkey, kset->sigkey, qsc_acp_generate) == true)
					{
						qsc_memutils_copy(kset->issuer, issuer, QSTP_CERTIFICATE_ISSUER_SIZE);
						kset->expiration.from = ctime;
						kset->expiration.to = ctime + period;
						kset->algorithm = QSTP_CONFIGURATION_SET;
						kset->version = (uint8_t)QSTP_ACTIVE_VERSION;
						qerr = qstp_error_none;
					}
					else
					{
						qerr = qstp_error_key_generation_failure;
					}
				}
				else
				{
					qerr = qstp_error_random_failure;
				}
			}
			else
			{
				qerr = qstp_error_certificate_period;
			}
		}

		if (qerr != qstp_error_none)
		{
			qsc_memutils_secure_erase(kset, sizeof(*kset));
		}
	}

	return qerr;
}

void qstp_root_key_generate(qstp_root_signature_key* kset, const char issuer[QSTP_CERTIFICATE_ISSUER_SIZE], uint32_t exp)
{
	(void)qstp_root_key_generate_ex(kset, issuer, exp);
}

#if defined(QSTP_EXTERNAL_SIGNED_ROOT)
/*! \brief Create the legacy, same-suite external root signature.
 * \param root: Root certificate to be populated.
 * \param authority: Fixed-width external-authority identifier.
 * \param keyid: Fixed-width authority key identifier.
 * \param scheme: Legacy signature scheme, matching the compiled suite.
 * \param sigkey: Borrowed external private signing key.
 * \param scheme_sign: Synchronous attached-signature callback.
 * \return True only on callback success with exactly the required signed-hash length.
 */
bool qstp_root_certificate_external_sign(qstp_root_certificate* root, char authority[QSTP_CERTIFICATE_ISSUER_SIZE],
	uint8_t keyid[QSTP_CERTIFICATE_SERIAL_SIZE], qstp_signature_schemes scheme, uint8_t* sigkey,
	bool (*scheme_sign)(uint8_t*, size_t*, const uint8_t*, size_t, const uint8_t*, bool (*rng_generate)(uint8_t*, size_t)))
{
	uint8_t hash[QSTP_CERTIFICATE_HASH_SIZE] = { 0U };
	size_t slen;
	bool res;

	res = false;

	if (root != NULL && authority != NULL && keyid != NULL && sigkey != NULL && scheme_sign != NULL && scheme == QSTP_ACTIVE_SIGNATURE_SCHEME)
	{
		slen = 0U;
		qsc_memutils_copy(root->authority, authority, QSTP_CERTIFICATE_ISSUER_SIZE);
		qsc_memutils_copy(root->keyid, keyid, QSTP_CERTIFICATE_SERIAL_SIZE);
		root->scheme = scheme;
		qstp_root_certificate_hash(hash, root);
		res = scheme_sign(root->csig, &slen, hash, sizeof(hash), sigkey, qsc_acp_generate) &&
			slen == QSTP_CERTIFICATE_SIGNED_HASH_SIZE;

		if (res == false)
		{
			qsc_memutils_clear(root->csig, sizeof(root->csig));
		}
	}

	return res;
}
#endif

void qstp_root_certificate_print(const qstp_root_certificate* root)
{
	QSTP_ASSERT(root != NULL);

	char* penk;
	size_t elen;
	size_t slen;

	elen = qstp_root_certificate_encoded_size();
	penk = qsc_memutils_malloc(elen);

	if (penk != NULL)
	{
		qsc_memutils_clear(penk, elen);
		slen = qstp_root_certificate_encode(penk, elen, root);

		if (slen <= elen)
		{
			qsc_consoleutils_print_safe(penk);
			qsc_consoleutils_print_line("");
		}

		qsc_memutils_alloc_free(penk);
	}
}

void qstp_root_server_certificate_print(const qstp_server_certificate* cert)
{
	QSTP_ASSERT(cert != NULL);

	char* penk;
	size_t elen;
	size_t slen;

	elen = qstp_server_certificate_encoded_size();
	penk = qsc_memutils_malloc(elen);

	if (penk != NULL)
	{
		qsc_memutils_clear(penk, elen);
		slen = qstp_server_certificate_encode(penk, elen, cert);

		if (slen <= elen)
		{
			qsc_consoleutils_print_safe(penk);
			qsc_consoleutils_print_line("");
		}

		qsc_memutils_alloc_free(penk);
	}
}

/*! \brief Issue a server certificate file with checked failure status.
 * \param fpath: Borrowed server certificate path.
 * \param root: Borrowed root certificate.
 * \param rootkey: Borrowed native root signing key.
 * \return QSTP status; a failed signing operation does not write the file.
 */
qstp_errors qstp_root_sign_certificate_ex(const char* fpath, const qstp_root_certificate* root, const uint8_t* rootkey)
{
	qstp_server_certificate cert = { 0U };
	qstp_errors qerr;

	qerr = qstp_error_invalid_input;

	if (fpath != NULL && root != NULL && rootkey != NULL &&
		qsc_stringutils_string_contains(fpath, QSTP_SERVER_CERTIFICATE_EXTENSION_NAME) == true)
	{
		qerr = qstp_error_file_read_failure;

		if (qstp_server_file_to_certificate(&cert, fpath) == true)
		{
			qerr = qstp_server_root_certificate_sign_ex(&cert, root, rootkey);

			if (qerr == qstp_error_none && qstp_server_certificate_to_file(&cert, fpath) == false)
			{
				qerr = qstp_error_file_write_failure;
			}
		}
	}

	return qerr;
}

bool qstp_root_sign_certificate(const char* fpath, const qstp_root_certificate* root, const uint8_t* rootkey)
{
	return qstp_root_sign_certificate_ex(fpath, root, rootkey) == qstp_error_none;
}

#if defined(QSTP_DEBUG_MODE)
bool qstp_root_certificate_signing_test()
{
	qstp_root_signature_key kset = { 0U };
	qstp_root_certificate root = { 0U };
	char issuer[QSTP_CERTIFICATE_ISSUER_SIZE] = { 0 };
	bool res;

	res = false;

#if defined(QSTP_EXTERNAL_SIGNED_ROOT)

	qstp_root_signature_key ksetex = { 0U };
	char auth[QSTP_CERTIFICATE_ISSUER_SIZE] = { "domain-xyz" };
	uint8_t keyid[QSTP_CERTIFICATE_SERIAL_SIZE] = { 0U };

	qsc_acp_generate(keyid, sizeof(keyid));

	qstp_root_get_issuer(issuer);
	/* create the master key */
	qstp_root_key_generate(&kset, issuer, 365);
	/* extract the root certificate */
	qstp_root_certificate_extract(&root, &kset);
	/* create the external master key */
	qstp_root_key_generate(&ksetex, issuer, 365);
	/* sign the root certificate */
	qstp_root_certificate_external_sign(&root, auth, keyid, QSTP_ACTIVE_SIGNATURE_SCHEME, ksetex.sigkey, qstp_signature_sign);
	/* verify the signature */
	res = qstp_root_certificate_verify(&root, ksetex.verkey);

	if (res == true)
	{
		qstp_root_certificate_print(&root);
	}

#else

	qstp_root_get_issuer(issuer);
	/* create the master key */
	qstp_root_key_generate(&kset, issuer, 365);
	/* extract the root certificate */
	qstp_root_certificate_extract(&root, &kset);
	/* verify the signature */
	res = qstp_root_certificate_verify(&root);

#endif

	return res;
}
#endif
