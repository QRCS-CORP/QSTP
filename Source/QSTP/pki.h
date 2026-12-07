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

#ifndef QSTP_PKI_H
#define QSTP_PKI_H

#include "qstp.h"
#include "x509verify.h"

/*!
 * \file pki.h
 * \brief Optional PKI authorization of native QSTP roots.
 * \details The detached proof never alters the native certificate or handshake.
 * The caller selects native or PKI-required trust and supplies authorized
 * certificates and anchors independently of the proof. No fallback is performed.
 * All calls are synchronous; caller-owned buffers and policy objects must remain
 * valid for the call. Concurrent calls with independent state are supported;
 * shared provider or revocation callbacks require caller synchronization.
 */

/*! \brief SHA3-256 certificate identifier size in bytes. */
#define QSTP_PKI_IDENTIFIER_SIZE 32U
/*! \brief Fixed v1 signing request size: domain (8), scheme (1), root and signer hashes (64). */
#define QSTP_PKI_REQUEST_SIZE 73U
/*! \brief Detached proof header size: domain (8), scheme (1), signature length LE16 (2), signer hash (32). */
#define QSTP_PKI_PROOF_HEADER_SIZE 43U
/*! \brief Maximum detached proof length, including the raw X.509 signature. */
#define QSTP_PKI_PROOF_MAX (QSTP_PKI_PROOF_HEADER_SIZE + QSC_X509_SIGNATURE_MAX)
/*! \brief Maximum DER certificate size accepted by the connector. */
#define QSTP_PKI_CERTIFICATE_MAX 65536U
/*! \brief Maximum ordered path length, including authorized signer and trust anchor. */
#define QSTP_PKI_CHAIN_MAX 8U

/*! \enum qstp_pki_scheme
 * \brief Stable v1 detached-signature scheme identifiers.
 */
typedef enum qstp_pki_scheme
{
	qstp_pki_scheme_none = 0U,			/*!< Invalid or unsupported signature scheme. */
	qstp_pki_scheme_ecdsa_p256 = 1U,		/*!< ECDSA P-256 with SHA-256, DER signature. */
	qstp_pki_scheme_ecdsa_p384 = 2U,		/*!< ECDSA P-384 with SHA-384, DER signature. */
	qstp_pki_scheme_ecdsa_p521 = 3U,		/*!< ECDSA P-521 with SHA-512, DER signature. */
	qstp_pki_scheme_ed25519 = 4U,		/*!< Ed25519 detached signature. */
	qstp_pki_scheme_ed448 = 5U,			/*!< Ed448 detached signature. */
	qstp_pki_scheme_mldsa44 = 6U,		/*!< Pure ML-DSA-44 detached signature. */
	qstp_pki_scheme_mldsa65 = 7U,		/*!< Pure ML-DSA-65 detached signature. */
	qstp_pki_scheme_mldsa87 = 8U,			/*!< Pure ML-DSA-87 detached signature. */
	qstp_pki_scheme_slhdsa_shake128s = 9U,	/*!< Pure SLH-DSA-SHAKE-128s detached signature. */
	qstp_pki_scheme_slhdsa_shake128f = 10U,	/*!< Pure SLH-DSA-SHAKE-128f detached signature. */
	qstp_pki_scheme_slhdsa_shake192s = 11U,	/*!< Pure SLH-DSA-SHAKE-192s detached signature. */
	qstp_pki_scheme_slhdsa_shake192f = 12U,	/*!< Pure SLH-DSA-SHAKE-192f detached signature. */
	qstp_pki_scheme_slhdsa_shake256s = 13U,	/*!< Pure SLH-DSA-SHAKE-256s detached signature. */
	qstp_pki_scheme_slhdsa_shake256f = 14U	/*!< Pure SLH-DSA-SHAKE-256f detached signature. */
} qstp_pki_scheme;

/*! \struct qstp_pki_policy
 * \brief Caller-owned PKI authorization policy.
 */
typedef struct qstp_pki_policy
{
	const qsc_x509_chain* chain;				/*!< Ordered signer, intermediates and anchor; decoded DER remains valid. */
	const qsc_x509_store* store;				/*!< Independently provisioned trust anchors. */
	const qsc_x509_revocation_options* revocation; /*!< NULL explicitly selects offline validation; otherwise require valid CRLs. */
	uint8_t signerid[QSTP_PKI_IDENTIFIER_SIZE]; /*!< SHA3-256 of the independently authorized signer's complete DER certificate. */
	bool allow_classical;				/*!< Explicit compatibility opt-in; false requires an all-post-quantum path and proof. */
} qstp_pki_policy;

/*! \typedef qstp_pki_sign_callback
 * \brief Sign the exact v1 request, using a software, external or hardware provider.
 * \param scheme: Signature scheme; sign the supplied bytes, not a second QSTP-specific hash.
 * \param input: Borrowed canonical request.
 * \param inputlen: Exact request length in bytes.
 * \param signature: Caller-owned output buffer.
 * \param signaturelen: In: available capacity; out: actual detached signature length.
 * \param context: Caller-owned provider state, valid throughout this synchronous call.
 * \return True only on successful signing. The connector verifies the result independently.
 */
typedef bool (*qstp_pki_sign_callback)(qstp_pki_scheme scheme, const uint8_t* input, size_t inputlen, uint8_t* signature, size_t* signaturelen, void* context);

/*! \brief Sign a native QSTP root using a post-quantum PKCS #8 DER signing key.
 * \details The connector loads and validates the configured certificate chain,
 * selects the ML-DSA or SLH-DSA parameter set from the authorized signer certificate, signs
 * the canonical request and verifies the returned proof. This is the ordinary
 * software-signing API; no certificate decoding or provider callback is needed.
 * \param root: Borrowed native root.
 * \param keyder: Borrowed unencrypted PKCS #8 DER private key; caller protects and erases it.
 * \param keylen: Exact private-key encoding length.
 * \param chainpaths: Independently configured signer, intermediates and anchor DER paths.
 * \param chaincount: Number of configured paths, 2 through QSTP_PKI_CHAIN_MAX.
 * \param proof: Caller-owned output buffer, separate from all inputs.
 * \param prooflen: In: capacity; out: exact proof length, zero on failure.
 * \return True only when signing and complete PKI verification succeed.
 * \note This API requires a post-quantum path. Offline validation only. 
 */
QSTP_EXPORT_API bool qstp_pki_sign_root_certificate(const qstp_root_certificate* root, const uint8_t* keyder, size_t keylen,
	const char* const* chainpaths, size_t chaincount, uint8_t* proof, size_t* prooflen);

/*! \brief Sign a root through a software, hardware or remote provider under the default PQ policy.
 * \param root: Borrowed native root.
 * \param chainpaths: Independently configured signer, intermediates and anchor DER paths.
 * \param chaincount: Number of configured paths, 2 through QSTP_PKI_CHAIN_MAX.
 * \param sign: Synchronous detached-signature callback.
 * \param context: Borrowed provider context; caller synchronizes shared state.
 * \param proof: Caller-owned proof output.
 * \param prooflen: In: capacity; out: exact proof length, zero on failure.
 * \return True only after the callback signature and full certification path validate.
 * \note Offline validation only; use qstp_pki_root_sign for advanced trust policies.
 */
QSTP_EXPORT_API bool qstp_pki_sign_root_certificate_provider(const qstp_root_certificate* root, const char* const* chainpaths,
	size_t chaincount, qstp_pki_sign_callback sign, void* context, uint8_t* proof, size_t* prooflen);

/*! \brief Sign and persist the authorization proof with the default PQ policy.
 * \param rootpath: Native root certificate filename.
 * \param keypath: Unencrypted PKCS #8 DER private-key filename; storage protection is the caller's responsibility.
 * \param proofpath: Separate output proof filename; must not identify any input file.
 * \param chainpaths: Independently configured signer, intermediates and anchor DER paths.
 * \param chaincount: Number of configured paths, 2 through QSTP_PKI_CHAIN_MAX.
 * \return True only on successful signing, verification and proof write; identical input and output path strings are rejected.
 * \note The caller must ensure distinct files, including filesystem aliases.
 */
QSTP_EXPORT_API bool qstp_pki_sign_root_certificate_file(const char* rootpath, const char* keypath, const char* proofpath,
	const char* const* chainpaths, size_t chaincount);

/*! \brief Verify a root's detached PKI proof under the default post-quantum policy.
 * \param root: Borrowed native root.
 * \param proofpath: Detached authorization proof filename.
 * \param chainpaths: Independently configured signer, intermediates and anchor DER paths.
 * \param chaincount: Number of configured paths, 2 through QSTP_PKI_CHAIN_MAX.
 * \return True only for a current authorized root and valid all-PQ path and proof.
 * \note Offline validation only; advanced verification permits explicit classical compatibility.
 */
QSTP_EXPORT_API bool qstp_pki_verify_root_certificate(const qstp_root_certificate* root, const char* proofpath,
	const char* const* chainpaths, size_t chaincount);

/*! \brief Validate the native root integrity, validity and compiled profile.
 * \param root: Borrowed native root, previously obtained through trusted enrollment.
 * \return True for a valid self-signed native root. Does not establish root provenance.
 */
QSTP_EXPORT_API bool qstp_pki_native_root_verify(const qstp_root_certificate* root);

/*! \brief Create the canonical offline signing request.
 * \param root: Borrowed native root; its self-signature must validate.
 * \param signer: Borrowed decoded signer certificate with its original DER backing.
 * \param output: Writable buffer of QSTP_PKI_REQUEST_SIZE bytes.
 * \return True on success; false on invalid root, signer or unsupported scheme.
 */
QSTP_EXPORT_API bool qstp_pki_root_request(const qstp_root_certificate* root, const qsc_x509_certificate* signer, uint8_t output[QSTP_PKI_REQUEST_SIZE]);

/*! \brief Validate a native root and an enterprise authorization proof.
 * \param root: Borrowed native root.
 * \param proof: Borrowed v1 detached proof.
 * \param prooflen: Exact proof size in bytes.
 * \param policy: Borrowed independently configured trust policy.
 * \return True only if native, path, signer authorization and proof validation succeed.
 */
QSTP_EXPORT_API bool qstp_pki_root_verify(const qstp_root_certificate* root, const uint8_t* proof, size_t prooflen, const qstp_pki_policy* policy);

/*! \brief Verify an offline signature and construct its detached proof.
 * \param root: Borrowed native root.
 * \param signature: Borrowed detached signature in X.509 representation.
 * \param signaturelen: Exact signature size in bytes.
 * \param policy: Borrowed independently configured trust policy.
 * \param proof: Writable proof buffer; must not overlap signature.
 * \param prooflen: In: buffer capacity; out: exact proof length (zero on failure).
 * \return True only if the signature and full certificate policy validate.
 */
QSTP_EXPORT_API bool qstp_pki_root_attach(const qstp_root_certificate* root, const uint8_t* signature, size_t signaturelen, const qstp_pki_policy* policy, uint8_t* proof, size_t* prooflen);

/*! \brief Sign and verify a native root with an authorized external provider.
 * \param root: Borrowed native root.
 * \param policy: Borrowed independently configured trust policy.
 * \param sign: Synchronous signing callback.
 * \param context: Borrowed provider state.
 * \param proof: Writable proof buffer.
 * \param prooflen: In: buffer capacity; out: actual proof length (zero on failure).
 * \return True only when policy and verification of the returned signature succeed.
 */
QSTP_EXPORT_API bool qstp_pki_root_sign(const qstp_root_certificate* root, const qstp_pki_policy* policy, qstp_pki_sign_callback sign, void* context, uint8_t* proof, size_t* prooflen);

/*! \brief Verify a proof file using an explicitly configured offline DER chain.
 * \param root: Borrowed native root.
 * \param proofpath: Detached proof filename.
 * \param chainpaths: Ordered paths to the authorized signer, intermediates and trusted anchor.
 * The first and last paths must be obtained through trusted administration, not the peer.
 * \param chaincount: Number of paths, 2 through QSTP_PKI_CHAIN_MAX.
 * \param requirepq: Require post-quantum signatures throughout the chain.
 * \return True on successful validation; no online revocation lookup is performed.
 */
QSTP_EXPORT_API bool qstp_pki_root_verify_file(const qstp_root_certificate* root, const char* proofpath, const char* const* chainpaths, size_t chaincount, bool requirepq);

/*! \brief Export a native root's canonical signing request for offline signing.
 * \param rootpath: Native root certificate filename.
 * \param signerpath: Authorized signing identity DER filename.
 * \param requestpath: Destination request filename, separate from both inputs.
 * \return True on successful request generation and write; identical input and output path strings are rejected.
 * \note The caller must ensure distinct files, including filesystem aliases.
 */
QSTP_EXPORT_API bool qstp_pki_root_request_file(const char* rootpath, const char* signerpath, const char* requestpath);

/*! \brief Validate and save an offline signature as a detached authorization proof.
 * \param rootpath: Native root certificate filename.
 * \param signaturepath: Detached signature filename.
 * \param proofpath: Destination proof file, separate from every input; written only after validation.
 * \param chainpaths: Ordered configured DER path from signer to trusted anchor.
 * \param chaincount: Number of paths, 2 through QSTP_PKI_CHAIN_MAX.
 * \param requirepq: Require post-quantum signatures throughout the chain.
 * \return True on successful offline verification and write; identical input and output path strings are rejected.
 * \note The caller must ensure distinct files, including filesystem aliases.
 */
QSTP_EXPORT_API bool qstp_pki_root_attach_file(const char* rootpath, const char* signaturepath, const char* proofpath, const char* const* chainpaths, size_t chaincount, bool requirepq);

#endif
