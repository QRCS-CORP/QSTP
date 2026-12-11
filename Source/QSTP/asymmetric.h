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

/*! \def QSTP_ASYMMETRIC_H
 * \brief Include guard for the fixed asymmetric parameter alias declarations.
 */
#ifndef QSTP_ASYMMETRIC_H
#define QSTP_ASYMMETRIC_H

/*! \file asymmetric.h
 * \brief Fixed QSC asymmetric parameter aliases for the QSTP protocol.
 * \details Internal compile-time selection; this header does not establish a wire
 * profile. The enclosing protocol configuration must validate the selected pairing,
 * sizes, signature contract and shared-secret length. No runtime dispatch is used.
 * Operations retain the exact caller-owned buffer, RNG and failure contracts of
 * the corresponding QSC declaration. Use disjoint buffers as required by QSC;
 * thread safety depends on the primitive and RNG callback contracts.
 */

#include "qstpcommon.h"

/*! \def QSTP_KEM_KYBER512
 * \brief Select the KYBER512 KEM parameter set.
 */
#define QSTP_KEM_KYBER512 512U

/*! \def QSTP_KEM_KYBER768
 * \brief Select the KYBER768 KEM parameter set.
 */
#define QSTP_KEM_KYBER768 768U

/*! \def QSTP_KEM_KYBER1024
 * \brief Select the KYBER1024 KEM parameter set.
 */
#define QSTP_KEM_KYBER1024 1024U

/*! \def QSTP_KEM_KYBER1280
 * \brief Select the nonstandard extended Kyber-1280 KEM parameter set.
 */
#define QSTP_KEM_KYBER1280 1280U

/*! \def QSTP_KEM_HQC128
 * \brief Select the HQC128 KEM parameter set.
 */
#define QSTP_KEM_HQC128 128U

/*! \def QSTP_KEM_HQC192
 * \brief Select the HQC192 KEM parameter set.
 */
#define QSTP_KEM_HQC192 192U

/*! \def QSTP_KEM_HQC256
 * \brief Select the HQC256 KEM parameter set.
 */
#define QSTP_KEM_HQC256 256U

/*! \def QSTP_KEM_FRODO640
 * \brief Select the FRODO640 KEM parameter set.
 */
#define QSTP_KEM_FRODO640 640U

/*! \def QSTP_KEM_FRODO976
 * \brief Select the FRODO976 KEM parameter set.
 */
#define QSTP_KEM_FRODO976 976U

/*! \def QSTP_KEM_FRODO1344
 * \brief Select the FRODO1344 KEM parameter set.
 */
#define QSTP_KEM_FRODO1344 1344U

/*! \def QSTP_DSA_DILITHIUM44
 * \brief Select the DILITHIUM44 signature parameter set (category 2).
 */
#define QSTP_DSA_DILITHIUM44 44U

/*! \def QSTP_DSA_DILITHIUM65
 * \brief Select the DILITHIUM65 signature parameter set (category 3).
 */
#define QSTP_DSA_DILITHIUM65 65U

/*! \def QSTP_DSA_DILITHIUM87
 * \brief Select the DILITHIUM87 signature parameter set (category 5).
 */
#define QSTP_DSA_DILITHIUM87 87U

/*! \def QSTP_DSA_SPHINCSPLUS128S
 * \brief Select the SPHINCSPLUS128S signature parameter set (category 1).
 */
#define QSTP_DSA_SPHINCSPLUS128S 1280U

/*! \def QSTP_DSA_SPHINCSPLUS128F
 * \brief Select the SPHINCSPLUS128F signature parameter set (category 1).
 */
#define QSTP_DSA_SPHINCSPLUS128F 1281U

/*! \def QSTP_DSA_SPHINCSPLUS192S
 * \brief Select the SPHINCSPLUS192S signature parameter set (category 3).
 */
#define QSTP_DSA_SPHINCSPLUS192S 1920U

/*! \def QSTP_DSA_SPHINCSPLUS192F
 * \brief Select the SPHINCSPLUS192F signature parameter set (category 3).
 */
#define QSTP_DSA_SPHINCSPLUS192F 1921U

/*! \def QSTP_DSA_SPHINCSPLUS256S
 * \brief Select the SPHINCSPLUS256S signature parameter set (category 5).
 */
#define QSTP_DSA_SPHINCSPLUS256S 2560U

/*! \def QSTP_DSA_SPHINCSPLUS256F
 * \brief Select the SPHINCSPLUS256F signature parameter set (category 5).
 */
#define QSTP_DSA_SPHINCSPLUS256F 2561U

/*! \def QSTP_KEM_PARAMETER_SET
 * \brief The enclosing configuration's fixed KEM selector, defined before inclusion.
 */
/*! \def QSTP_DSA_PARAMETER_SET
 * \brief The enclosing configuration's fixed signature selector, defined before inclusion.
 */
#if !defined(QSTP_KEM_PARAMETER_SET) || !defined(QSTP_DSA_PARAMETER_SET)
#	error Select both QSTP asymmetric parameter sets before including asymmetric.h.
#endif

#if QSTP_KEM_PARAMETER_SET == QSTP_KEM_KYBER512
#	include "kyber512.h"

/*! \def qstp_cipher_generate_keypair
 * \brief Generate the selected KEM key pair.
 */
#	define qstp_cipher_generate_keypair qsc_kyber512_generate_keypair
/*! \def qstp_cipher_encapsulate
 * \brief Encapsulate to the selected KEM public key.
 */
#	define qstp_cipher_encapsulate qsc_kyber512_encapsulate
/*! \def qstp_cipher_decapsulate
 * \brief Decapsulate using the selected KEM private key.
 */
#	define qstp_cipher_decapsulate qsc_kyber512_decapsulate
/*! \def QSTP_ASYMMETRIC_CIPHER_TEXT_SIZE
 * \brief Selected KEM ciphertext byte count.
 */
#	define QSTP_ASYMMETRIC_CIPHER_TEXT_SIZE QSC_KYBER512_CIPHERTEXT_SIZE
/*! \def QSTP_ASYMMETRIC_PRIVATE_KEY_SIZE
 * \brief Selected KEM private key byte count.
 */
#	define QSTP_ASYMMETRIC_PRIVATE_KEY_SIZE QSC_KYBER512_PRIVATEKEY_SIZE
/*! \def QSTP_ASYMMETRIC_PUBLIC_KEY_SIZE
 * \brief Selected KEM public key byte count.
 */
#	define QSTP_ASYMMETRIC_PUBLIC_KEY_SIZE QSC_KYBER512_PUBLICKEY_SIZE
/*! \def QSTP_ASYMMETRIC_SHARED_SECRET_SIZE
 * \brief Selected KEM shared-secret byte count.
 */
#	define QSTP_ASYMMETRIC_SHARED_SECRET_SIZE QSC_KYBER512_SHAREDSECRET_SIZE

#elif QSTP_KEM_PARAMETER_SET == QSTP_KEM_KYBER768
#	include "kyber768.h"

/*! \def qstp_cipher_generate_keypair
 * \brief Generate the selected KEM key pair.
 */
#	define qstp_cipher_generate_keypair qsc_kyber768_generate_keypair
/*! \def qstp_cipher_encapsulate
 * \brief Encapsulate to the selected KEM public key.
 */
#	define qstp_cipher_encapsulate qsc_kyber768_encapsulate
/*! \def qstp_cipher_decapsulate
 * \brief Decapsulate using the selected KEM private key.
 */
#	define qstp_cipher_decapsulate qsc_kyber768_decapsulate
/*! \def QSTP_ASYMMETRIC_CIPHER_TEXT_SIZE
 * \brief Selected KEM ciphertext byte count.
 */
#	define QSTP_ASYMMETRIC_CIPHER_TEXT_SIZE QSC_KYBER768_CIPHERTEXT_SIZE
/*! \def QSTP_ASYMMETRIC_PRIVATE_KEY_SIZE
 * \brief Selected KEM private key byte count.
 */
#	define QSTP_ASYMMETRIC_PRIVATE_KEY_SIZE QSC_KYBER768_PRIVATEKEY_SIZE
/*! \def QSTP_ASYMMETRIC_PUBLIC_KEY_SIZE
 * \brief Selected KEM public key byte count.
 */
#	define QSTP_ASYMMETRIC_PUBLIC_KEY_SIZE QSC_KYBER768_PUBLICKEY_SIZE
/*! \def QSTP_ASYMMETRIC_SHARED_SECRET_SIZE
 * \brief Selected KEM shared-secret byte count.
 */
#	define QSTP_ASYMMETRIC_SHARED_SECRET_SIZE QSC_KYBER768_SHAREDSECRET_SIZE

#elif QSTP_KEM_PARAMETER_SET == QSTP_KEM_KYBER1024
#	include "kyber1024.h"

/*! \def qstp_cipher_generate_keypair
 * \brief Generate the selected KEM key pair.
 */
#	define qstp_cipher_generate_keypair qsc_kyber1024_generate_keypair
/*! \def qstp_cipher_encapsulate
 * \brief Encapsulate to the selected KEM public key.
 */
#	define qstp_cipher_encapsulate qsc_kyber1024_encapsulate
/*! \def qstp_cipher_decapsulate
 * \brief Decapsulate using the selected KEM private key.
 */
#	define qstp_cipher_decapsulate qsc_kyber1024_decapsulate
/*! \def QSTP_ASYMMETRIC_CIPHER_TEXT_SIZE
 * \brief Selected KEM ciphertext byte count.
 */
#	define QSTP_ASYMMETRIC_CIPHER_TEXT_SIZE QSC_KYBER1024_CIPHERTEXT_SIZE
/*! \def QSTP_ASYMMETRIC_PRIVATE_KEY_SIZE
 * \brief Selected KEM private key byte count.
 */
#	define QSTP_ASYMMETRIC_PRIVATE_KEY_SIZE QSC_KYBER1024_PRIVATEKEY_SIZE
/*! \def QSTP_ASYMMETRIC_PUBLIC_KEY_SIZE
 * \brief Selected KEM public key byte count.
 */
#	define QSTP_ASYMMETRIC_PUBLIC_KEY_SIZE QSC_KYBER1024_PUBLICKEY_SIZE
/*! \def QSTP_ASYMMETRIC_SHARED_SECRET_SIZE
 * \brief Selected KEM shared-secret byte count.
 */
#	define QSTP_ASYMMETRIC_SHARED_SECRET_SIZE QSC_KYBER1024_SHAREDSECRET_SIZE

#elif QSTP_KEM_PARAMETER_SET == QSTP_KEM_KYBER1280
#	include "kyber1280.h"

/*! \def qstp_cipher_generate_keypair
 * \brief Generate the selected KEM key pair.
 */
#	define qstp_cipher_generate_keypair qsc_kyber1280_generate_keypair
/*! \def qstp_cipher_encapsulate
 * \brief Encapsulate to the selected KEM public key.
 */
#	define qstp_cipher_encapsulate qsc_kyber1280_encapsulate
/*! \def qstp_cipher_decapsulate
 * \brief Decapsulate using the selected KEM private key.
 */
#	define qstp_cipher_decapsulate qsc_kyber1280_decapsulate
/*! \def QSTP_ASYMMETRIC_CIPHER_TEXT_SIZE
 * \brief Selected KEM ciphertext byte count.
 */
#	define QSTP_ASYMMETRIC_CIPHER_TEXT_SIZE QSC_KYBER1280_CIPHERTEXT_SIZE
/*! \def QSTP_ASYMMETRIC_PRIVATE_KEY_SIZE
 * \brief Selected KEM private key byte count.
 */
#	define QSTP_ASYMMETRIC_PRIVATE_KEY_SIZE QSC_KYBER1280_PRIVATEKEY_SIZE
/*! \def QSTP_ASYMMETRIC_PUBLIC_KEY_SIZE
 * \brief Selected KEM public key byte count.
 */
#	define QSTP_ASYMMETRIC_PUBLIC_KEY_SIZE QSC_KYBER1280_PUBLICKEY_SIZE
/*! \def QSTP_ASYMMETRIC_SHARED_SECRET_SIZE
 * \brief Selected KEM shared-secret byte count.
 */
#	define QSTP_ASYMMETRIC_SHARED_SECRET_SIZE QSC_KYBER1280_SHAREDSECRET_SIZE

#elif QSTP_KEM_PARAMETER_SET == QSTP_KEM_HQC128
#	include "hqc_multi.h"

/*! \def qstp_cipher_generate_keypair
 * \brief Generate the selected KEM key pair.
 */
#	define qstp_cipher_generate_keypair qsc_hqc1_generate_keypair
/*! \def qstp_cipher_encapsulate
 * \brief Encapsulate to the selected KEM public key.
 */
#	define qstp_cipher_encapsulate qsc_hqc1_encapsulate
/*! \def qstp_cipher_decapsulate
 * \brief Decapsulate using the selected KEM private key.
 */
#	define qstp_cipher_decapsulate qsc_hqc1_decapsulate
/*! \def QSTP_ASYMMETRIC_CIPHER_TEXT_SIZE
 * \brief Selected KEM ciphertext byte count.
 */
#	define QSTP_ASYMMETRIC_CIPHER_TEXT_SIZE QSC_HQC1_CIPHERTEXT_SIZE
/*! \def QSTP_ASYMMETRIC_PRIVATE_KEY_SIZE
 * \brief Selected KEM private key byte count.
 */
#	define QSTP_ASYMMETRIC_PRIVATE_KEY_SIZE QSC_HQC_PRIVATEKEY_SEED_SIZE
/*! \def QSTP_ASYMMETRIC_PUBLIC_KEY_SIZE
 * \brief Selected KEM public key byte count.
 */
#	define QSTP_ASYMMETRIC_PUBLIC_KEY_SIZE QSC_HQC1_PUBLICKEY_SIZE
/*! \def QSTP_ASYMMETRIC_SHARED_SECRET_SIZE
 * \brief Selected KEM shared-secret byte count.
 */
#	define QSTP_ASYMMETRIC_SHARED_SECRET_SIZE QSC_HQC_SHAREDSECRET_BYTES

#elif QSTP_KEM_PARAMETER_SET == QSTP_KEM_HQC192
#	include "hqc_multi.h"

/*! \def qstp_cipher_generate_keypair
 * \brief Generate the selected KEM key pair.
 */
#	define qstp_cipher_generate_keypair qsc_hqc3_generate_keypair
/*! \def qstp_cipher_encapsulate
 * \brief Encapsulate to the selected KEM public key.
 */
#	define qstp_cipher_encapsulate qsc_hqc3_encapsulate
/*! \def qstp_cipher_decapsulate
 * \brief Decapsulate using the selected KEM private key.
 */
#	define qstp_cipher_decapsulate qsc_hqc3_decapsulate
/*! \def QSTP_ASYMMETRIC_CIPHER_TEXT_SIZE
 * \brief Selected KEM ciphertext byte count.
 */
#	define QSTP_ASYMMETRIC_CIPHER_TEXT_SIZE QSC_HQC3_CIPHERTEXT_SIZE
/*! \def QSTP_ASYMMETRIC_PRIVATE_KEY_SIZE
 * \brief Selected KEM private key byte count.
 */
#	define QSTP_ASYMMETRIC_PRIVATE_KEY_SIZE QSC_HQC_PRIVATEKEY_SEED_SIZE
/*! \def QSTP_ASYMMETRIC_PUBLIC_KEY_SIZE
 * \brief Selected KEM public key byte count.
 */
#	define QSTP_ASYMMETRIC_PUBLIC_KEY_SIZE QSC_HQC3_PUBLICKEY_SIZE
/*! \def QSTP_ASYMMETRIC_SHARED_SECRET_SIZE
 * \brief Selected KEM shared-secret byte count.
 */
#	define QSTP_ASYMMETRIC_SHARED_SECRET_SIZE QSC_HQC_SHAREDSECRET_BYTES

#elif QSTP_KEM_PARAMETER_SET == QSTP_KEM_HQC256
#	include "hqc_multi.h"

/*! \def qstp_cipher_generate_keypair
 * \brief Generate the selected KEM key pair.
 */
#	define qstp_cipher_generate_keypair qsc_hqc5_generate_keypair
/*! \def qstp_cipher_encapsulate
 * \brief Encapsulate to the selected KEM public key.
 */
#	define qstp_cipher_encapsulate qsc_hqc5_encapsulate
/*! \def qstp_cipher_decapsulate
 * \brief Decapsulate using the selected KEM private key.
 */
#	define qstp_cipher_decapsulate qsc_hqc5_decapsulate
/*! \def QSTP_ASYMMETRIC_CIPHER_TEXT_SIZE
 * \brief Selected KEM ciphertext byte count.
 */
#	define QSTP_ASYMMETRIC_CIPHER_TEXT_SIZE QSC_HQC5_CIPHERTEXT_SIZE
/*! \def QSTP_ASYMMETRIC_PRIVATE_KEY_SIZE
 * \brief Selected KEM private key byte count.
 */
#	define QSTP_ASYMMETRIC_PRIVATE_KEY_SIZE QSC_HQC_PRIVATEKEY_SEED_SIZE
/*! \def QSTP_ASYMMETRIC_PUBLIC_KEY_SIZE
 * \brief Selected KEM public key byte count.
 */
#	define QSTP_ASYMMETRIC_PUBLIC_KEY_SIZE QSC_HQC5_PUBLICKEY_SIZE
/*! \def QSTP_ASYMMETRIC_SHARED_SECRET_SIZE
 * \brief Selected KEM shared-secret byte count.
 */
#	define QSTP_ASYMMETRIC_SHARED_SECRET_SIZE QSC_HQC_SHAREDSECRET_BYTES

#elif QSTP_KEM_PARAMETER_SET == QSTP_KEM_FRODO640
#	include "frodo_multi.h"

/*! \def qstp_cipher_generate_keypair
 * \brief Generate the selected KEM key pair.
 */
#	define qstp_cipher_generate_keypair qsc_frodo640_generate_keypair
/*! \def qstp_cipher_encapsulate
 * \brief Encapsulate to the selected KEM public key.
 */
#	define qstp_cipher_encapsulate qsc_frodo640_encapsulate
/*! \def qstp_cipher_decapsulate
 * \brief Decapsulate using the selected KEM private key.
 */
#	define qstp_cipher_decapsulate qsc_frodo640_decapsulate
/*! \def QSTP_ASYMMETRIC_CIPHER_TEXT_SIZE
 * \brief Selected KEM ciphertext byte count.
 */
#	define QSTP_ASYMMETRIC_CIPHER_TEXT_SIZE QSC_FRODO640_CIPHERTEXT_SIZE
/*! \def QSTP_ASYMMETRIC_PRIVATE_KEY_SIZE
 * \brief Selected KEM private key byte count.
 */
#	define QSTP_ASYMMETRIC_PRIVATE_KEY_SIZE QSC_FRODO640_PRIVATEKEY_SIZE
/*! \def QSTP_ASYMMETRIC_PUBLIC_KEY_SIZE
 * \brief Selected KEM public key byte count.
 */
#	define QSTP_ASYMMETRIC_PUBLIC_KEY_SIZE QSC_FRODO640_PUBLICKEY_SIZE
/*! \def QSTP_ASYMMETRIC_SHARED_SECRET_SIZE
 * \brief Selected KEM shared-secret byte count.
 */
#	define QSTP_ASYMMETRIC_SHARED_SECRET_SIZE QSC_FRODO640_SHAREDSECRET_SIZE

#elif QSTP_KEM_PARAMETER_SET == QSTP_KEM_FRODO976
#	include "frodo_multi.h"

/*! \def qstp_cipher_generate_keypair
 * \brief Generate the selected KEM key pair.
 */
#	define qstp_cipher_generate_keypair qsc_frodo976_generate_keypair
/*! \def qstp_cipher_encapsulate
 * \brief Encapsulate to the selected KEM public key.
 */
#	define qstp_cipher_encapsulate qsc_frodo976_encapsulate
/*! \def qstp_cipher_decapsulate
 * \brief Decapsulate using the selected KEM private key.
 */
#	define qstp_cipher_decapsulate qsc_frodo976_decapsulate
/*! \def QSTP_ASYMMETRIC_CIPHER_TEXT_SIZE
 * \brief Selected KEM ciphertext byte count.
 */
#	define QSTP_ASYMMETRIC_CIPHER_TEXT_SIZE QSC_FRODO976_CIPHERTEXT_SIZE
/*! \def QSTP_ASYMMETRIC_PRIVATE_KEY_SIZE
 * \brief Selected KEM private key byte count.
 */
#	define QSTP_ASYMMETRIC_PRIVATE_KEY_SIZE QSC_FRODO976_PRIVATEKEY_SIZE
/*! \def QSTP_ASYMMETRIC_PUBLIC_KEY_SIZE
 * \brief Selected KEM public key byte count.
 */
#	define QSTP_ASYMMETRIC_PUBLIC_KEY_SIZE QSC_FRODO976_PUBLICKEY_SIZE
/*! \def QSTP_ASYMMETRIC_SHARED_SECRET_SIZE
 * \brief Selected KEM shared-secret byte count.
 */
#	define QSTP_ASYMMETRIC_SHARED_SECRET_SIZE QSC_FRODO976_SHAREDSECRET_SIZE

#elif QSTP_KEM_PARAMETER_SET == QSTP_KEM_FRODO1344
#	include "frodo_multi.h"

/*! \def qstp_cipher_generate_keypair
 * \brief Generate the selected KEM key pair.
 */
#	define qstp_cipher_generate_keypair qsc_frodo1344_generate_keypair
/*! \def qstp_cipher_encapsulate
 * \brief Encapsulate to the selected KEM public key.
 */
#	define qstp_cipher_encapsulate qsc_frodo1344_encapsulate
/*! \def qstp_cipher_decapsulate
 * \brief Decapsulate using the selected KEM private key.
 */
#	define qstp_cipher_decapsulate qsc_frodo1344_decapsulate
/*! \def QSTP_ASYMMETRIC_CIPHER_TEXT_SIZE
 * \brief Selected KEM ciphertext byte count.
 */
#	define QSTP_ASYMMETRIC_CIPHER_TEXT_SIZE QSC_FRODO1344_CIPHERTEXT_SIZE
/*! \def QSTP_ASYMMETRIC_PRIVATE_KEY_SIZE
 * \brief Selected KEM private key byte count.
 */
#	define QSTP_ASYMMETRIC_PRIVATE_KEY_SIZE QSC_FRODO1344_PRIVATEKEY_SIZE
/*! \def QSTP_ASYMMETRIC_PUBLIC_KEY_SIZE
 * \brief Selected KEM public key byte count.
 */
#	define QSTP_ASYMMETRIC_PUBLIC_KEY_SIZE QSC_FRODO1344_PUBLICKEY_SIZE
/*! \def QSTP_ASYMMETRIC_SHARED_SECRET_SIZE
 * \brief Selected KEM shared-secret byte count.
 */
#	define QSTP_ASYMMETRIC_SHARED_SECRET_SIZE QSC_FRODO1344_SHAREDSECRET_SIZE

#else
#	error Unsupported QSTP KEM parameter set.
#endif

#if QSTP_DSA_PARAMETER_SET == QSTP_DSA_DILITHIUM44
#	include "dilithium.h"

/*! \def qstp_signature_generate_keypair
 * \brief Generate the selected signature key pair.
 */
#	define qstp_signature_generate_keypair qsc_dilithium44_generate_keypair
/*! \def qstp_signature_sign
 * \brief Sign using the QSC attached-message contract.
 */
#	define qstp_signature_sign qsc_dilithium44_sign
/*! \def qstp_signature_verify
 * \brief Verify and recover using the QSC attached-message contract.
 */
#	define qstp_signature_verify qsc_dilithium44_verify
/*! \def QSTP_ASYMMETRIC_SIGNING_KEY_SIZE
 * \brief Selected signing key byte count.
 */
#	define QSTP_ASYMMETRIC_SIGNING_KEY_SIZE QSC_DILITHIUM44_PRIVATEKEY_SIZE
/*! \def QSTP_ASYMMETRIC_VERIFICATION_KEY_SIZE
 * \brief Selected verification key byte count.
 */
#	define QSTP_ASYMMETRIC_VERIFICATION_KEY_SIZE QSC_DILITHIUM44_PUBLICKEY_SIZE
/*! \def QSTP_ASYMMETRIC_SIGNATURE_SIZE
 * \brief Selected signature byte count, excluding the message.
 */
#	define QSTP_ASYMMETRIC_SIGNATURE_SIZE QSC_DILITHIUM44_SIGNATURE_SIZE

#elif QSTP_DSA_PARAMETER_SET == QSTP_DSA_DILITHIUM65
#	include "dilithium.h"

/*! \def qstp_signature_generate_keypair
 * \brief Generate the selected signature key pair.
 */
#	define qstp_signature_generate_keypair qsc_dilithium65_generate_keypair
/*! \def qstp_signature_sign
 * \brief Sign using the QSC attached-message contract.
 */
#	define qstp_signature_sign qsc_dilithium65_sign
/*! \def qstp_signature_verify
 * \brief Verify and recover using the QSC attached-message contract.
 */
#	define qstp_signature_verify qsc_dilithium65_verify
/*! \def QSTP_ASYMMETRIC_SIGNING_KEY_SIZE
 * \brief Selected signing key byte count.
 */
#	define QSTP_ASYMMETRIC_SIGNING_KEY_SIZE QSC_DILITHIUM65_PRIVATEKEY_SIZE
/*! \def QSTP_ASYMMETRIC_VERIFICATION_KEY_SIZE
 * \brief Selected verification key byte count.
 */
#	define QSTP_ASYMMETRIC_VERIFICATION_KEY_SIZE QSC_DILITHIUM65_PUBLICKEY_SIZE
/*! \def QSTP_ASYMMETRIC_SIGNATURE_SIZE
 * \brief Selected signature byte count, excluding the message.
 */
#	define QSTP_ASYMMETRIC_SIGNATURE_SIZE QSC_DILITHIUM65_SIGNATURE_SIZE

#elif QSTP_DSA_PARAMETER_SET == QSTP_DSA_DILITHIUM87
#	include "dilithium.h"

/*! \def qstp_signature_generate_keypair
 * \brief Generate the selected signature key pair.
 */
#	define qstp_signature_generate_keypair qsc_dilithium87_generate_keypair
/*! \def qstp_signature_sign
 * \brief Sign using the QSC attached-message contract.
 */
#	define qstp_signature_sign qsc_dilithium87_sign
/*! \def qstp_signature_verify
 * \brief Verify and recover using the QSC attached-message contract.
 */
#	define qstp_signature_verify qsc_dilithium87_verify
/*! \def QSTP_ASYMMETRIC_SIGNING_KEY_SIZE
 * \brief Selected signing key byte count.
 */
#	define QSTP_ASYMMETRIC_SIGNING_KEY_SIZE QSC_DILITHIUM87_PRIVATEKEY_SIZE
/*! \def QSTP_ASYMMETRIC_VERIFICATION_KEY_SIZE
 * \brief Selected verification key byte count.
 */
#	define QSTP_ASYMMETRIC_VERIFICATION_KEY_SIZE QSC_DILITHIUM87_PUBLICKEY_SIZE
/*! \def QSTP_ASYMMETRIC_SIGNATURE_SIZE
 * \brief Selected signature byte count, excluding the message.
 */
#	define QSTP_ASYMMETRIC_SIGNATURE_SIZE QSC_DILITHIUM87_SIGNATURE_SIZE

#elif QSTP_DSA_PARAMETER_SET == QSTP_DSA_SPHINCSPLUS128S
#	include "sphincsplus.h"

/*! \def qstp_signature_generate_keypair
 * \brief Generate the selected signature key pair.
 */
#	define qstp_signature_generate_keypair qsc_sphincsplus_shake128s_generate_keypair
/*! \def qstp_signature_sign_detached
 * \brief Sign using the detached QSC signature and explicit context contract.
 */
#	define qstp_signature_sign_detached qsc_sphincsplus_shake128s_sign_detached
/*! \def qstp_signature_verify_detached
 * \brief Verify a detached QSC signature against a separate message and context.
 */
#	define qstp_signature_verify_detached qsc_sphincsplus_shake128s_verify_detached
/*! \def QSTP_ASYMMETRIC_SIGNING_KEY_SIZE
 * \brief Selected signing key byte count.
 */
#	define QSTP_ASYMMETRIC_SIGNING_KEY_SIZE QSC_SPHINCSPLUS_SHAKE128S_PRIVATEKEY_SIZE
/*! \def QSTP_ASYMMETRIC_VERIFICATION_KEY_SIZE
 * \brief Selected verification key byte count.
 */
#	define QSTP_ASYMMETRIC_VERIFICATION_KEY_SIZE QSC_SPHINCSPLUS_SHAKE128S_PUBLICKEY_SIZE
/*! \def QSTP_ASYMMETRIC_SIGNATURE_SIZE
 * \brief Selected signature byte count, excluding the message.
 */
#	define QSTP_ASYMMETRIC_SIGNATURE_SIZE QSC_SPHINCSPLUS_SHAKE128S_SIGNATURE_SIZE

#elif QSTP_DSA_PARAMETER_SET == QSTP_DSA_SPHINCSPLUS128F
#	include "sphincsplus.h"

/*! \def qstp_signature_generate_keypair
 * \brief Generate the selected signature key pair.
 */
#	define qstp_signature_generate_keypair qsc_sphincsplus_shake128f_generate_keypair
/*! \def qstp_signature_sign_detached
 * \brief Sign using the detached QSC signature and explicit context contract.
 */
#	define qstp_signature_sign_detached qsc_sphincsplus_shake128f_sign_detached
/*! \def qstp_signature_verify_detached
 * \brief Verify a detached QSC signature against a separate message and context.
 */
#	define qstp_signature_verify_detached qsc_sphincsplus_shake128f_verify_detached
/*! \def QSTP_ASYMMETRIC_SIGNING_KEY_SIZE
 * \brief Selected signing key byte count.
 */
#	define QSTP_ASYMMETRIC_SIGNING_KEY_SIZE QSC_SPHINCSPLUS_SHAKE128F_PRIVATEKEY_SIZE
/*! \def QSTP_ASYMMETRIC_VERIFICATION_KEY_SIZE
 * \brief Selected verification key byte count.
 */
#	define QSTP_ASYMMETRIC_VERIFICATION_KEY_SIZE QSC_SPHINCSPLUS_SHAKE128F_PUBLICKEY_SIZE
/*! \def QSTP_ASYMMETRIC_SIGNATURE_SIZE
 * \brief Selected signature byte count, excluding the message.
 */
#	define QSTP_ASYMMETRIC_SIGNATURE_SIZE QSC_SPHINCSPLUS_SHAKE128F_SIGNATURE_SIZE

#elif QSTP_DSA_PARAMETER_SET == QSTP_DSA_SPHINCSPLUS192S
#	include "sphincsplus.h"

/*! \def qstp_signature_generate_keypair
 * \brief Generate the selected signature key pair.
 */
#	define qstp_signature_generate_keypair qsc_sphincsplus_shake192s_generate_keypair
/*! \def qstp_signature_sign_detached
 * \brief Sign using the detached QSC signature and explicit context contract.
 */
#	define qstp_signature_sign_detached qsc_sphincsplus_shake192s_sign_detached
/*! \def qstp_signature_verify_detached
 * \brief Verify a detached QSC signature against a separate message and context.
 */
#	define qstp_signature_verify_detached qsc_sphincsplus_shake192s_verify_detached
/*! \def QSTP_ASYMMETRIC_SIGNING_KEY_SIZE
 * \brief Selected signing key byte count.
 */
#	define QSTP_ASYMMETRIC_SIGNING_KEY_SIZE QSC_SPHINCSPLUS_SHAKE192S_PRIVATEKEY_SIZE
/*! \def QSTP_ASYMMETRIC_VERIFICATION_KEY_SIZE
 * \brief Selected verification key byte count.
 */
#	define QSTP_ASYMMETRIC_VERIFICATION_KEY_SIZE QSC_SPHINCSPLUS_SHAKE192S_PUBLICKEY_SIZE
/*! \def QSTP_ASYMMETRIC_SIGNATURE_SIZE
 * \brief Selected signature byte count, excluding the message.
 */
#	define QSTP_ASYMMETRIC_SIGNATURE_SIZE QSC_SPHINCSPLUS_SHAKE192S_SIGNATURE_SIZE

#elif QSTP_DSA_PARAMETER_SET == QSTP_DSA_SPHINCSPLUS192F
#	include "sphincsplus.h"

/*! \def qstp_signature_generate_keypair
 * \brief Generate the selected signature key pair.
 */
#	define qstp_signature_generate_keypair qsc_sphincsplus_shake192f_generate_keypair
/*! \def qstp_signature_sign_detached
 * \brief Sign using the detached QSC signature and explicit context contract.
 */
#	define qstp_signature_sign_detached qsc_sphincsplus_shake192f_sign_detached
/*! \def qstp_signature_verify_detached
 * \brief Verify a detached QSC signature against a separate message and context.
 */
#	define qstp_signature_verify_detached qsc_sphincsplus_shake192f_verify_detached
/*! \def QSTP_ASYMMETRIC_SIGNING_KEY_SIZE
 * \brief Selected signing key byte count.
 */
#	define QSTP_ASYMMETRIC_SIGNING_KEY_SIZE QSC_SPHINCSPLUS_SHAKE192F_PRIVATEKEY_SIZE
/*! \def QSTP_ASYMMETRIC_VERIFICATION_KEY_SIZE
 * \brief Selected verification key byte count.
 */
#	define QSTP_ASYMMETRIC_VERIFICATION_KEY_SIZE QSC_SPHINCSPLUS_SHAKE192F_PUBLICKEY_SIZE
/*! \def QSTP_ASYMMETRIC_SIGNATURE_SIZE
 * \brief Selected signature byte count, excluding the message.
 */
#	define QSTP_ASYMMETRIC_SIGNATURE_SIZE QSC_SPHINCSPLUS_SHAKE192F_SIGNATURE_SIZE

#elif QSTP_DSA_PARAMETER_SET == QSTP_DSA_SPHINCSPLUS256S
#	include "sphincsplus.h"

/*! \def qstp_signature_generate_keypair
 * \brief Generate the selected signature key pair.
 */
#	define qstp_signature_generate_keypair qsc_sphincsplus_shake256s_generate_keypair
/*! \def qstp_signature_sign_detached
 * \brief Sign using the detached QSC signature and explicit context contract.
 */
#	define qstp_signature_sign_detached qsc_sphincsplus_shake256s_sign_detached
/*! \def qstp_signature_verify_detached
 * \brief Verify a detached QSC signature against a separate message and context.
 */
#	define qstp_signature_verify_detached qsc_sphincsplus_shake256s_verify_detached
/*! \def QSTP_ASYMMETRIC_SIGNING_KEY_SIZE
 * \brief Selected signing key byte count.
 */
#	define QSTP_ASYMMETRIC_SIGNING_KEY_SIZE QSC_SPHINCSPLUS_SHAKE256S_PRIVATEKEY_SIZE
/*! \def QSTP_ASYMMETRIC_VERIFICATION_KEY_SIZE
 * \brief Selected verification key byte count.
 */
#	define QSTP_ASYMMETRIC_VERIFICATION_KEY_SIZE QSC_SPHINCSPLUS_SHAKE256S_PUBLICKEY_SIZE
/*! \def QSTP_ASYMMETRIC_SIGNATURE_SIZE
 * \brief Selected signature byte count, excluding the message.
 */
#	define QSTP_ASYMMETRIC_SIGNATURE_SIZE QSC_SPHINCSPLUS_SHAKE256S_SIGNATURE_SIZE

#elif QSTP_DSA_PARAMETER_SET == QSTP_DSA_SPHINCSPLUS256F
#	include "sphincsplus.h"

/*! \def qstp_signature_generate_keypair
 * \brief Generate the selected signature key pair.
 */
#	define qstp_signature_generate_keypair qsc_sphincsplus_shake256f_generate_keypair
/*! \def qstp_signature_sign_detached
 * \brief Sign using the detached QSC signature and explicit context contract.
 */
#	define qstp_signature_sign_detached qsc_sphincsplus_shake256f_sign_detached
/*! \def qstp_signature_verify_detached
 * \brief Verify a detached QSC signature against a separate message and context.
 */
#	define qstp_signature_verify_detached qsc_sphincsplus_shake256f_verify_detached
/*! \def QSTP_ASYMMETRIC_SIGNING_KEY_SIZE
 * \brief Selected signing key byte count.
 */
#	define QSTP_ASYMMETRIC_SIGNING_KEY_SIZE QSC_SPHINCSPLUS_SHAKE256F_PRIVATEKEY_SIZE
/*! \def QSTP_ASYMMETRIC_VERIFICATION_KEY_SIZE
 * \brief Selected verification key byte count.
 */
#	define QSTP_ASYMMETRIC_VERIFICATION_KEY_SIZE QSC_SPHINCSPLUS_SHAKE256F_PUBLICKEY_SIZE
/*! \def QSTP_ASYMMETRIC_SIGNATURE_SIZE
 * \brief Selected signature byte count, excluding the message.
 */
#	define QSTP_ASYMMETRIC_SIGNATURE_SIZE QSC_SPHINCSPLUS_SHAKE256F_SIGNATURE_SIZE

#else
#	error Unsupported QSTP signature parameter set.
#endif

#endif
