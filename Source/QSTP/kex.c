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

#include "kex.h"
#include "acp.h"
#include "async.h"
#include "encoding.h"
#include "intutils.h"
#include "memutils.h"
#include "rcs.h"
#include "sha3.h"
#include "socketserver.h"
#include "stringutils.h"
#include "timestamp.h"

/*! \brief Connection request payload bytes. */
#define KEX_CONNECT_REQUEST_MESSAGE_SIZE (QSTP_CERTIFICATE_SERIAL_SIZE + QSTP_PROTOCOL_SET_SIZE)
/*! \brief Complete connection request bytes. */
#define KEX_CONNECT_REQUEST_PACKET_SIZE (QSTP_PACKET_HEADER_SIZE + KEX_CONNECT_REQUEST_MESSAGE_SIZE)
/*! \brief Connection response payload bytes. */
#define KEX_CONNECT_RESPONSE_MESSAGE_SIZE (QSTP_ASYMMETRIC_PUBLIC_KEY_SIZE + QSTP_CERTIFICATE_HASH_SIZE + QSTP_ASYMMETRIC_SIGNATURE_SIZE)
/*! \brief Complete connection response bytes. */
#define KEX_CONNECT_RESPONSE_PACKET_SIZE (QSTP_PACKET_HEADER_SIZE + KEX_CONNECT_RESPONSE_MESSAGE_SIZE)
/*! \brief Exchange request payload bytes. */
#define KEX_EXCHANGE_REQUEST_MESSAGE_SIZE (QSTP_ASYMMETRIC_CIPHER_TEXT_SIZE)
/*! \brief Complete exchange request bytes. */
#define KEX_EXCHANGE_REQUEST_PACKET_SIZE (QSTP_PACKET_HEADER_SIZE + KEX_EXCHANGE_REQUEST_MESSAGE_SIZE)
/*! \brief Exchange response payload bytes. */
#define KEX_EXCHANGE_RESPONSE_MESSAGE_SIZE (QSTP_CERTIFICATE_HASH_SIZE)
/*! \brief Complete exchange response bytes. */
#define KEX_EXCHANGE_RESPONSE_PACKET_SIZE (QSTP_PACKET_HEADER_SIZE + KEX_EXCHANGE_RESPONSE_MESSAGE_SIZE)

/** \cond */
/*! \brief Existing session key derivation domain label. */
static const uint8_t QSTP_SESSION_KDF_NAME[] = { 'Q', 'S', 'T', 'P', '-', '1', '.', '4', '-', 'S', 'E', 'S', 'S', 'I', 'O', 'N' };
/** \endcond */

/*! \brief Send a best-effort unauthenticated handshake error.
 * \param sock: Borrowed connected socket; caller retains ownership.
 * \param error: Local protocol error mapped to an existing wire error.
 */
static void kex_send_network_error(const qsc_socket* sock, qstp_errors error)
{
	QSTP_ASSERT(sock != NULL);

	if (qsc_socket_is_connected(sock) == true)
	{
		qstp_network_packet resp = { 0 };
		uint8_t spct[QSTP_PACKET_HEADER_SIZE + QSTP_PACKET_ERROR_SIZE] = { 0U };

		resp.pmessage = spct + QSTP_PACKET_HEADER_SIZE;
		qstp_packet_error_message(&resp, error);
		qstp_packet_header_serialize(&resp, spct);
		(void)qsc_socket_send_all(sock, spct, sizeof(spct), qsc_socket_send_flag_none);
	}
}

static void kex_client_reset(qstp_kex_client_state* kcs)
{
	QSTP_ASSERT(kcs != NULL);

	if (kcs != NULL)
	{
		qsc_memutils_secure_erase(kcs->serial, QSTP_CERTIFICATE_SERIAL_SIZE);
		qsc_memutils_secure_erase(kcs->schash, QSTP_CERTIFICATE_HASH_SIZE);
		qsc_memutils_secure_erase(kcs->verkey, QSTP_ASYMMETRIC_VERIFICATION_KEY_SIZE);
		kcs->expiration = 0U;
	}
}

static bool kex_server_serial_verify(const uint8_t* keyid, const uint8_t* message)
{
	bool res;

	res = (qsc_intutils_verify(keyid, message, QSTP_CERTIFICATE_SERIAL_SIZE) == 0);

	return res;
}

static void kex_dispose_private_key(qstp_kex_server_state* kss)
{
	QSTP_ASSERT(kss != NULL);

	if (kss != NULL)
	{
		if (kss->prikey != NULL)
		{
			qsc_memutils_secure_erase(kss->prikey, QSTP_ASYMMETRIC_PRIVATE_KEY_SIZE);
			qsc_memutils_alloc_free(kss->prikey);
			kss->prikey = NULL;
		}
	}
}

static void kex_dispose_public_key(qstp_kex_server_state* kss)
{
	QSTP_ASSERT(kss != NULL);

	if (kss != NULL)
	{
		if (kss->pubkey != NULL)
		{
			qsc_memutils_secure_erase(kss->pubkey, QSTP_ASYMMETRIC_PUBLIC_KEY_SIZE);
			qsc_memutils_alloc_free(kss->pubkey);
			kss->pubkey = NULL;
		}
	}
}

static bool kex_initialize_cipher_keys(qstp_kex_server_state* kss)
{
	bool res;

	QSTP_ASSERT(kss != NULL);

	res = false;

	if (kss != NULL)
	{
		kex_dispose_private_key(kss);
		kex_dispose_public_key(kss);
		kss->prikey = qsc_memutils_malloc(QSTP_ASYMMETRIC_PRIVATE_KEY_SIZE);

		if (kss->prikey != NULL)
		{
			qsc_memutils_clear(kss->prikey, QSTP_ASYMMETRIC_PRIVATE_KEY_SIZE);
			kss->pubkey = qsc_memutils_malloc(QSTP_ASYMMETRIC_PUBLIC_KEY_SIZE);

			if (kss->pubkey != NULL)
			{
				qsc_memutils_clear(kss->pubkey, QSTP_ASYMMETRIC_PUBLIC_KEY_SIZE);
				res = true;
			}
			else
			{
				kex_dispose_private_key(kss);
			}
		}
	}

	return res;
}

static void kex_server_reset(qstp_kex_server_state* kss)
{
	QSTP_ASSERT(kss != NULL);

	if (kss != NULL)
	{
		kex_dispose_private_key(kss);
		kex_dispose_public_key(kss);
		qsc_memutils_secure_erase(kss->schash, QSTP_CERTIFICATE_HASH_SIZE);
		qsc_memutils_secure_erase(kss->serial, QSTP_CERTIFICATE_SERIAL_SIZE);
		qsc_memutils_secure_erase(kss->sigkey, QSTP_ASYMMETRIC_SIGNING_KEY_SIZE);
		qsc_memutils_secure_erase(kss->verkey, QSTP_ASYMMETRIC_VERIFICATION_KEY_SIZE);
		kss->expiration = 0U;
	}
}

/*
Legend:
<-, ->		-Assignment operators
:=, !=, ?=	-Equality operators; equals, not equals, evaluate
C			-The client host, initiates the exchange
S			-The server host, listens for a connection
AG			-The asymmetric cipher key generator function
-AEsk		-The asymmetric decapsulation function and secret key
AEpk		-The asymmetric encapsulation function and public key
ASsk		-Sign data with the secret signature key
AVpk		-Verify a signature the public verification key
cfg			-The protocol configuration string
cond,		-A conditional statement
cprrx		-A receive channels symmetric cipher instance
cprtx		-A transmit channels symmetric cipher instance
cpt			-The symmetric ciphers cipher-text
cpta		-The asymmetric ciphers cipher-text
-Ek			-The symmetric decryption function and key
Ek			-The symmetric encryption function and key
H			-The hash function (SHA3)
k,mk		-A symmetric cipher or MAC key
KDF			-The key expansion function (SHAKE)
kid			-The public keys unique identity array
Mmk			-The MAC function and key (KMAC)
pk,sk		-Asymmetric public and secret keys
pvk			-Public signature verification key
sch			-A hash of the configuration string and and asymmetric verification-keys
sec			-The shared secret derived from asymmetric encapsulation and decapsulation
spkh		-The signed hash of the asymmetric public encapsulation-key
*/

/*
The client sends a connection request with its configuration string, and asymmetric public signature key serial number.
The serial number is a multi-part 16-byte address and certificate identification array, 
used to match the intended target to the corresponding key. 
The configuration string defines the cryptographic protocol set being used, this must match both implementations configuration settings.
The client stores a hash of the configuration string, the serial number, and of the servers public asymmetric signature verification-key, 
which is used as a session cookie during the exchange.
sch <- H(cfg || serial || pvk)
The client sends the key identity string, and the configuration string to the server.
C{ serial, cfg } -> S
*/
static qstp_errors kex_client_connect_request(qstp_kex_client_state* kcs, qstp_connection_state* cns, qstp_network_packet* packetout)
{
	QSTP_ASSERT(kcs != NULL);
	QSTP_ASSERT(cns != NULL);
	QSTP_ASSERT(packetout != NULL);

	qstp_errors qerr;
	uint64_t tm;

	if (kcs != NULL && packetout != NULL)
	{
		tm = qsc_timestamp_datetime_utc();

		if (tm <= kcs->expiration)
		{
			/* copy the serial number and configuration string to the message */
			qsc_memutils_copy(packetout->pmessage, kcs->serial, QSTP_CERTIFICATE_SERIAL_SIZE);
			qsc_memutils_copy(packetout->pmessage + QSTP_CERTIFICATE_SERIAL_SIZE, QSTP_PROTOCOL_SET_STRING, QSTP_PROTOCOL_SET_SIZE - 1U);
			/* assemble the connection-request packet */
			qstp_header_create(packetout, qstp_flag_connect_request, cns->txseq, KEX_CONNECT_REQUEST_MESSAGE_SIZE);

			qerr = qstp_error_none;
			cns->exflag = qstp_flag_connect_request;
		}
		else
		{
			qerr = qstp_error_key_expired;
			cns->exflag = qstp_flag_none;
		}
	}
	else
	{
		qerr = qstp_error_invalid_input;
	}

	return qerr;
}

/*
Exchange Request:
The client verifies the signature of the hash, then generates its own hash of the asymmetric cipher public key, 
and compares it with the one contained in the message. 
If the hash matches, the client uses the public-key to encapsulate a shared secret.
cond <- AVpk(H(hdr | schash | pubk)) = (true ?= pk : 0)
cpt, sec <- AEpk(sec)
The client combines the secret and the session cookie to create the session keys, and two unique nonce, 
one key-nonce pair for each channel of the communications stream.
k1, k2, n1, n2 <- KDF(sec, sch)
The receive and transmit channel ciphers are initialized.
cprrx(k2,n2)
cprtx(k1,n1)
*/
static qstp_errors kex_client_exchange_request(qstp_kex_client_state* kcs, qstp_connection_state* cns, const qstp_network_packet* packetin, qstp_network_packet* packetout)
{
	QSTP_ASSERT(kcs != NULL);
	QSTP_ASSERT(cns != NULL);
	QSTP_ASSERT(packetin != NULL);
	QSTP_ASSERT(packetout != NULL);

	qsc_keccak_state kstate = { 0 };
	qstp_cipher_keyparams kp1 = { 0 };
	qstp_cipher_keyparams kp2 = { 0 };
	uint8_t khash[QSTP_CERTIFICATE_HASH_SIZE] = { 0U };
	uint8_t phash[QSTP_CERTIFICATE_HASH_SIZE] = { 0U };
	uint8_t phdr[QSTP_PACKET_HEADER_SIZE] = { 0U };
	uint8_t prnd[QSC_KECCAK_256_RATE] = { 0U };
	uint8_t ssec[QSTP_SECRET_SIZE] = { 0U };
	uint8_t* pubk;
	size_t mlen;
	size_t slen;
	qstp_errors qerr;

	pubk = NULL;
	mlen = QSTP_CERTIFICATE_SIGNED_HASH_SIZE;
	slen = 0U;
	qerr = qstp_error_invalid_input;

	if (kcs != NULL && cns != NULL && packetin != NULL && packetout != NULL)
	{
		if (cns->exflag == qstp_flag_connect_request && packetin->flag == qstp_flag_connect_response)
		{
			/* verify the signed transcript commitment and require the exact recovered hash length */
			if (qstp_signature_verify(khash, &slen, packetin->pmessage, mlen, kcs->verkey) == true && slen == QSTP_CERTIFICATE_HASH_SIZE)
			{
				pubk = packetin->pmessage + mlen;

				/* hash the serialized response header, current transcript, and ephemeral public key */
				qsc_sha3_initialize(&kstate);
				qstp_packet_header_serialize(packetin, phdr);
				qsc_sha3_update(&kstate, qsc_keccak_rate_256, phdr, QSTP_PACKET_HEADER_SIZE);
				qsc_sha3_update(&kstate, qsc_keccak_rate_256, kcs->schash, QSTP_CERTIFICATE_HASH_SIZE);
				qsc_sha3_update(&kstate, qsc_keccak_rate_256, pubk, QSTP_ASYMMETRIC_PUBLIC_KEY_SIZE);
				qsc_sha3_finalize(&kstate, qsc_keccak_rate_256, phash);

				if (qsc_intutils_verify(phash, khash, QSTP_CERTIFICATE_HASH_SIZE) == 0)
				{
					if (qstp_cipher_encapsulate(ssec, packetout->pmessage, pubk, qsc_acp_generate) == true)
					{
						/* advance the transcript only after the signed commitment is accepted */
						qsc_sha3_initialize(&kstate);
						qsc_sha3_update(&kstate, qsc_keccak_rate_256, kcs->schash, QSTP_CERTIFICATE_HASH_SIZE);
						qsc_sha3_update(&kstate, qsc_keccak_rate_256, phash, QSTP_CERTIFICATE_HASH_SIZE);
						qsc_sha3_finalize(&kstate, qsc_keccak_rate_256, kcs->schash);

						/* commit the ciphertext to the transcript */
						qsc_sha3_initialize(&kstate);
						qsc_sha3_update(&kstate, qsc_keccak_rate_256, kcs->schash, QSTP_CERTIFICATE_HASH_SIZE);
						qsc_sha3_update(&kstate, qsc_keccak_rate_256, packetout->pmessage, KEX_EXCHANGE_REQUEST_MESSAGE_SIZE);
						qsc_sha3_finalize(&kstate, qsc_keccak_rate_256, kcs->schash);

						/* assemble the exchange request and derive independent directional channel material */
						qstp_header_create(packetout, qstp_flag_exchange_request, cns->txseq, KEX_EXCHANGE_REQUEST_MESSAGE_SIZE);
						qsc_cshake_initialize(&kstate, qsc_keccak_rate_256, ssec, sizeof(ssec), QSTP_SESSION_KDF_NAME, sizeof(QSTP_SESSION_KDF_NAME), kcs->schash, QSTP_CERTIFICATE_HASH_SIZE);
						qsc_cshake_squeezeblocks(&kstate, qsc_keccak_rate_256, prnd, 1U);

						/* retain only the advanced ratchet seed, not the current traffic key */
						qsc_keccak_permute(&kstate, QSC_KECCAK_PERMUTATION_ROUNDS);
						qsc_memutils_copy(cns->rtcs, (uint8_t*)kstate.state, QSTP_SYMMETRIC_KEY_SIZE);

						kp1.key = prnd;
						kp1.keylen = QSTP_SYMMETRIC_KEY_SIZE;
						kp1.nonce = prnd + QSTP_SYMMETRIC_KEY_SIZE;
#if !defined(QSTP_USE_RCS_ENCRYPTION)
						kp1.noncelen = QSTP_NONCE_SIZE;
#endif
						qstp_cipher_initialize(&cns->txcpr, &kp1, true);

						kp2.key = prnd + QSTP_SYMMETRIC_KEY_SIZE + QSTP_NONCE_SIZE;
						kp2.keylen = QSTP_SYMMETRIC_KEY_SIZE;
						kp2.nonce = prnd + QSTP_SYMMETRIC_KEY_SIZE + QSTP_NONCE_SIZE + QSTP_SYMMETRIC_KEY_SIZE;
#if !defined(QSTP_USE_RCS_ENCRYPTION)
						kp2.noncelen = QSTP_NONCE_SIZE;
#endif
						qstp_cipher_initialize(&cns->rxcpr, &kp2, false);

						cns->exflag = qstp_flag_exchange_request;
						qerr = qstp_error_none;
					}
					else
					{
						cns->exflag = qstp_flag_none;
						qerr = qstp_error_random_failure;
					}
				}
				else
				{
					cns->exflag = qstp_flag_none;
					qerr = qstp_error_verify_failure;
				}
			}
			else
			{
				cns->exflag = qstp_flag_none;
				qerr = qstp_error_authentication_failure;
			}
		}
		else
		{
			cns->exflag = qstp_flag_none;
			qerr = qstp_error_invalid_request;
		}
	}

	qsc_keccak_dispose(&kstate);
	qsc_memutils_clear(&kp1, sizeof(kp1));
	qsc_memutils_clear(&kp2, sizeof(kp2));
	qsc_memutils_clear(khash, sizeof(khash));
	qsc_memutils_clear(phash, sizeof(phash));
	qsc_memutils_clear(phdr, sizeof(phdr));
	qsc_memutils_secure_erase(prnd, sizeof(prnd));
	qsc_memutils_secure_erase(ssec, sizeof(ssec));

	return qerr;
}

/*
Establish Verify:
The client checks the flag of the exchange response packet sent by the server. 
If the flag is set to indicate an error state, the tunnel is torn down on both sides,
otherwise the client tunnel is established and in an operational state.
The client sets the operational state to session established, and is now ready to process data.
*/
static qstp_errors kex_client_establish_verify(const qstp_kex_client_state* kcs, qstp_connection_state* cns, const qstp_network_packet* packetin)
{
	QSTP_ASSERT(kcs != NULL);
	QSTP_ASSERT(cns != NULL);
	QSTP_ASSERT(packetin != NULL);

	qstp_errors qerr;

	if (kcs != NULL && packetin != NULL)
	{
		if (cns->exflag == qstp_flag_exchange_request && packetin->flag == qstp_flag_exchange_response)
		{
			/* verify the transcript hash is identical */
			if (qsc_memutils_are_equal(kcs->schash, packetin->pmessage, QSTP_CERTIFICATE_HASH_SIZE) == true)
			{
				cns->exflag = qstp_flag_session_established;
				qerr = qstp_error_none;
			}
			else
			{
				cns->exflag = qstp_flag_none;
				qerr = qstp_error_authentication_failure;
			}
		}
		else
		{
			cns->exflag = qstp_flag_none;
			qerr = qstp_error_invalid_request;
		}
	}
	else
	{
		qerr = qstp_error_invalid_input;
	}

	return qerr;
}

/*
Connect Response:
The server responds with either an error message, or a response packet. 
Any error during the key exchange will generate an error-packet sent to the remote host, 
which will trigger a tear down of the session and network connection on both sides.
The server first checks that it has the requested asymmetric signature verification key corresponding to that host 
using the serial number array, then verifies that it has a compatible protocol configuration. 
The server stores a hash of the configuration string, key id, and the public signature verification-key, to create the session cookie hash.
sch <- H(cfg || serial || pvk)
The server then generates an asymmetric encryption key-pair, stores the private key, hashes the public encapsulation key, 
and then signs the hash of the public encapsulation key using the asymmetric signature key. 
The public signature verification key can itself be signed by a ‘chain of trust' model, 
like X.509, using a signature verification extension to this protocol. 
pk, sk <- AG(cfg)
pkh <- H(pk)
spkh <- ASsk(pkh)
The server sends a connect response message containing a signed hash of the public asymmetric encapsulation-key, and a copy of that key.
S{ spkh, pk } -> C
*/
static qstp_errors kex_server_connect_response(qstp_kex_server_state* kss, qstp_connection_state* cns, const qstp_network_packet* packetin, qstp_network_packet* packetout)
{
	QSTP_ASSERT(kss != NULL);
	QSTP_ASSERT(cns != NULL);
	QSTP_ASSERT(packetin != NULL);
	QSTP_ASSERT(packetout != NULL);

	qsc_keccak_state kstate = { 0 };
	uint8_t phash[QSTP_CERTIFICATE_HASH_SIZE] = { 0U };
	uint8_t phdr[QSTP_PACKET_HEADER_SIZE] = { 0U };
	const uint8_t* pconf;
	size_t mlen;
	qstp_errors qerr;
	uint64_t tm;
	bool generated;
	bool signed_hash;

	pconf = NULL;
	mlen = 0U;
	qerr = qstp_error_invalid_input;
	tm = 0U;
	generated = false;
	signed_hash = false;

	if (kss != NULL && cns != NULL && packetin != NULL && packetout != NULL)
	{
		if (kex_server_serial_verify(kss->serial, packetin->pmessage) == true)
		{
			tm = qsc_timestamp_datetime_utc();

			if (tm <= kss->expiration)
			{
				pconf = packetin->pmessage + QSTP_CERTIFICATE_SERIAL_SIZE;

				if (qsc_memutils_are_equal(pconf, (const uint8_t*)QSTP_PROTOCOL_SET_STRING, QSTP_PROTOCOL_SET_SIZE - 1U) == true)
				{
					if (kex_initialize_cipher_keys(kss) == true)
					{
						generated = qstp_cipher_generate_keypair(kss->pubkey, kss->prikey, qsc_acp_generate);

						if (generated == true)
						{
							qstp_header_create(packetout, qstp_flag_connect_response, cns->txseq, KEX_CONNECT_RESPONSE_MESSAGE_SIZE);
							qstp_packet_header_serialize(packetout, phdr);
							qsc_sha3_initialize(&kstate);
							qsc_sha3_update(&kstate, qsc_keccak_rate_256, phdr, QSTP_PACKET_HEADER_SIZE);
							qsc_sha3_update(&kstate, qsc_keccak_rate_256, kss->schash, QSTP_CERTIFICATE_HASH_SIZE);
							qsc_sha3_update(&kstate, qsc_keccak_rate_256, kss->pubkey, QSTP_ASYMMETRIC_PUBLIC_KEY_SIZE);
							qsc_sha3_finalize(&kstate, qsc_keccak_rate_256, phash);

							signed_hash = qstp_signature_sign(packetout->pmessage, &mlen, phash, sizeof(phash), kss->sigkey, qsc_acp_generate);

							if (signed_hash == true && mlen == QSTP_CERTIFICATE_SIGNED_HASH_SIZE)
							{
								/* advance the transcript only after the commitment is signed successfully */
								qsc_sha3_initialize(&kstate);
								qsc_sha3_update(&kstate, qsc_keccak_rate_256, kss->schash, QSTP_CERTIFICATE_HASH_SIZE);
								qsc_sha3_update(&kstate, qsc_keccak_rate_256, phash, QSTP_CERTIFICATE_HASH_SIZE);
								qsc_sha3_finalize(&kstate, qsc_keccak_rate_256, kss->schash);
								qsc_memutils_copy(packetout->pmessage + QSTP_CERTIFICATE_SIGNED_HASH_SIZE, kss->pubkey, QSTP_ASYMMETRIC_PUBLIC_KEY_SIZE);

								cns->exflag = qstp_flag_connect_response;
								qerr = qstp_error_none;
							}
							else
							{
								qerr = qstp_error_signature_failure;
							}
						}
						else
						{
							qerr = qstp_error_random_failure;
						}

						kex_dispose_public_key(kss);

						if (qerr != qstp_error_none)
						{
							kex_dispose_private_key(kss);
						}
					}
					else
					{
						qerr = qstp_error_memory_allocation;
					}
				}
				else
				{
					qerr = qstp_error_unknown_protocol;
				}
			}
			else
			{
				qerr = qstp_error_key_expired;
			}
		}
		else
		{
			qerr = qstp_error_key_unrecognized;
		}
	}

	qsc_keccak_dispose(&kstate);
	qsc_memutils_clear(phash, sizeof(phash));
	qsc_memutils_clear(phdr, sizeof(phdr));

	return qerr;
}

/*
Exchange Response:
The server decapsulates the shared-secret.
sec <- -AEsk(cpt)
The server combines the shared secret and the session cookie hash to create two session keys, 
and two unique nonce, one key-nonce pair for each channel of the communications stream.
k1, k2, n1, n2 <- KDF(sec, sch)
The receive and transmit channel ciphers are initialized.
cprrx(k1,n1)
cprtx(k2,n2)
The server sets the packet flag to exchange response, indicating that the encrypted channels have been raised, 
and sends the notification to the client. The server sets the operational state to session established, 
and is now ready to process data.
S{ f } -> C
*/
static qstp_errors kex_server_exchange_response(qstp_kex_server_state* kss, qstp_connection_state* cns, const qstp_network_packet* packetin, qstp_network_packet* packetout)
{
	QSTP_ASSERT(kss != NULL);
	QSTP_ASSERT(cns != NULL);
	QSTP_ASSERT(packetin != NULL);
	QSTP_ASSERT(packetout != NULL);

	qsc_keccak_state kstate = { 0 };
	qstp_cipher_keyparams kp1 = { 0 };
	qstp_cipher_keyparams kp2 = { 0 };
	uint8_t prnd[QSC_KECCAK_256_RATE] = { 0U };
	uint8_t ssec[QSTP_SECRET_SIZE] = { 0U };
	qstp_errors qerr;

	qerr = qstp_error_invalid_input;

	if (kss != NULL && cns != NULL && packetin != NULL && packetout != NULL)
	{
		if (cns->exflag == qstp_flag_connect_response && packetin->flag == qstp_flag_exchange_request && kss->prikey != NULL)
		{
			if (qstp_cipher_decapsulate(ssec, packetin->pmessage, kss->prikey) == true)
			{
				/* commit the received ciphertext to the server transcript */
				qsc_sha3_initialize(&kstate);
				qsc_sha3_update(&kstate, qsc_keccak_rate_256, kss->schash, QSTP_CERTIFICATE_HASH_SIZE);
				qsc_sha3_update(&kstate, qsc_keccak_rate_256, packetin->pmessage, KEX_EXCHANGE_REQUEST_MESSAGE_SIZE);
				qsc_sha3_finalize(&kstate, qsc_keccak_rate_256, kss->schash);
				kex_dispose_private_key(kss);

				qsc_cshake_initialize(&kstate, qsc_keccak_rate_256, ssec, sizeof(ssec), QSTP_SESSION_KDF_NAME, sizeof(QSTP_SESSION_KDF_NAME), kss->schash, QSTP_CERTIFICATE_HASH_SIZE);
				qsc_cshake_squeezeblocks(&kstate, qsc_keccak_rate_256, prnd, 1U);
				qsc_keccak_permute(&kstate, QSC_KECCAK_PERMUTATION_ROUNDS);
				qsc_memutils_copy(cns->rtcs, (uint8_t*)kstate.state, QSTP_SYMMETRIC_KEY_SIZE);

				kp1.key = prnd;
				kp1.keylen = QSTP_SYMMETRIC_KEY_SIZE;
				kp1.nonce = prnd + QSTP_SYMMETRIC_KEY_SIZE;
#if !defined(QSTP_USE_RCS_ENCRYPTION)
				kp1.noncelen = QSTP_NONCE_SIZE;
#endif
				qstp_cipher_initialize(&cns->rxcpr, &kp1, false);

				kp2.key = prnd + QSTP_SYMMETRIC_KEY_SIZE + QSTP_NONCE_SIZE;
				kp2.keylen = QSTP_SYMMETRIC_KEY_SIZE;
				kp2.nonce = prnd + QSTP_SYMMETRIC_KEY_SIZE + QSTP_NONCE_SIZE + QSTP_SYMMETRIC_KEY_SIZE;
#if !defined(QSTP_USE_RCS_ENCRYPTION)
				kp2.noncelen = QSTP_NONCE_SIZE;
#endif
				qstp_cipher_initialize(&cns->txcpr, &kp2, true);

				qstp_header_create(packetout, qstp_flag_exchange_response, cns->txseq, KEX_EXCHANGE_RESPONSE_MESSAGE_SIZE);
				qsc_memutils_copy(packetout->pmessage, kss->schash, QSTP_CERTIFICATE_HASH_SIZE);

				cns->exflag = qstp_flag_session_established;
				qerr = qstp_error_none;
			}
			else
			{
				kex_dispose_private_key(kss);
				cns->exflag = qstp_flag_none;
				qerr = qstp_error_decapsulation_failure;
			}
		}
		else
		{
			cns->exflag = qstp_flag_none;
			qerr = qstp_error_invalid_request;
		}
	}

	qsc_keccak_dispose(&kstate);
	qsc_memutils_clear(&kp1, sizeof(kp1));
	qsc_memutils_clear(&kp2, sizeof(kp2));
	qsc_memutils_secure_erase(prnd, sizeof(prnd));
	qsc_memutils_secure_erase(ssec, sizeof(ssec));

	return qerr;
}

/*! \brief Read an exact handshake byte range with the selected I/O policy.
 * \param sock: Borrowed connected socket.
 * \param frame: Writable length-byte buffer.
 * \param length: Exact byte count.
 * \param received: Receives progress, including on failure.
 * \param transport: Borrowed exact I/O hooks or NULL for legacy I/O.
 * \return Socket exception status.
 */
static qsc_socket_exceptions kex_read(const qsc_socket* sock, uint8_t* frame, size_t length, size_t* received, const qstp_transport* transport)
{
	return transport == NULL ? qsc_socket_receive_progress(sock, frame, length, qsc_socket_receive_flag_none, received) :
		transport->receive(transport->context, sock, frame, length, received);
}

/*! \brief Receive one expected handshake record using exact bounded stream reads.
 * \param cns: Exclusively owned connection state.
 * \param packet: Receives the parsed header and borrowed payload.
 * \param frame: Writable buffer of at least expected + QSTP_PACKET_HEADER_SIZE bytes.
 * \param expected: Expected payload byte count, including any signature.
 * \param flag: Expected handshake flag.
 * \param transport: Borrowed exact I/O hooks or NULL for legacy I/O.
 * \return QSTP status; any failure requires closing the connection. An unauthenticated
 * error record is not interpreted as a trusted remote status.
 */
static qstp_errors kex_receive_record(qstp_connection_state* cns, qstp_network_packet* packet, uint8_t* frame, uint32_t expected, qstp_flags flag, const qstp_transport* transport)
{
	qsc_socket_exceptions serr;
	qstp_errors err;
	size_t received;

	err = qstp_error_receive_failure;
	serr = kex_read(&cns->target, frame, QSTP_PACKET_HEADER_SIZE, &received, transport);

	if (serr == qsc_socket_exception_success && received == QSTP_PACKET_HEADER_SIZE)
	{
		qstp_packet_header_deserialize(frame, packet);
		packet->pmessage = frame + QSTP_PACKET_HEADER_SIZE;

		if (packet->flag == qstp_flag_error_condition && packet->msglen == QSTP_PACKET_ERROR_SIZE)
		{
			serr = kex_read(&cns->target, packet->pmessage, QSTP_PACKET_ERROR_SIZE, &received, transport);

			if (serr == qsc_socket_exception_success && received == QSTP_PACKET_ERROR_SIZE)
			{
				err = qstp_error_connection_failure;
			}
		}
		else if (packet->flag != flag)
		{
			err = qstp_error_invalid_request;
		}
		else if (packet->msglen == expected)
		{
			serr = kex_read(&cns->target, packet->pmessage, expected, &received, transport);

			if (serr == qsc_socket_exception_success && received == expected)
			{
				err = qstp_header_validate(cns, packet, flag, cns->rxseq, expected);
			}
		}
	}

	return err;
}

/*! \brief Transmit a complete generated handshake record.
 * \param cns: Exclusively owned connection state.
 * \param packet: Generated packet with payload already in frame.
 * \param frame: Writable complete record buffer.
 * \param length: Exact serialized record length.
 * \param transport: Borrowed exact I/O hooks or NULL for legacy I/O.
 * \return Success only after all bytes are sent; sequence advances on success.
 */
static qstp_errors kex_send_record(qstp_connection_state* cns, const qstp_network_packet* packet, uint8_t* frame, size_t length, const qstp_transport* transport)
{
	qstp_errors err;
	size_t sent;
	qsc_socket_exceptions serr;

	err = qstp_error_transmit_failure;

	if (cns->txseq != UINT64_MAX && length == QSTP_PACKET_HEADER_SIZE + (size_t)packet->msglen)
	{
		qstp_packet_header_serialize(packet, frame);

		serr = transport == NULL ? qsc_socket_send_progress(&cns->target, frame, length, qsc_socket_send_flag_none, &sent) :
			transport->send(transport->context, &cns->target, frame, length, &sent);

		if (serr == qsc_socket_exception_success && sent == length)
		{
			cns->txseq += 1U;
			err = qstp_error_none;
		}
	}

	return err;
}

/*! \brief Save socket idle timeouts and install the handshake timeouts.
 * \param sock: Borrowed connected socket.
 * \param rtimeout: Receives prior receive timeout in milliseconds.
 * \param stimeout: Receives prior send timeout in milliseconds.
 * \return True only when all operations succeed; caller closes on failure.
 */
static bool kex_timeout_begin(const qsc_socket* sock, int32_t* rtimeout, int32_t* stimeout)
{
	return qsc_socket_get_option(sock, qsc_socket_protocol_socket, qsc_socket_option_receive_time_out, rtimeout) == qsc_socket_exception_success &&
		qsc_socket_get_option(sock, qsc_socket_protocol_socket, qsc_socket_option_send_time_out, stimeout) == qsc_socket_exception_success &&
		qstp_set_network_timeout(sock, QSTP_KEX_TIMEOUT) == qstp_error_none &&
		qsc_socket_set_option(sock, qsc_socket_protocol_socket, qsc_socket_option_send_time_out, QSTP_KEX_TIMEOUT) == qsc_socket_exception_success;
}

/*! \brief Restore the caller's socket timeouts after a successful handshake.
 * \param sock: Borrowed connected socket.
 * \param rtimeout: Prior receive timeout in milliseconds.
 * \param stimeout: Prior send timeout in milliseconds.
 * \return True on success, false if the socket can no longer be used safely.
 */
static bool kex_timeout_end(const qsc_socket* sock, int32_t rtimeout, int32_t stimeout)
{
	return qstp_set_network_timeout(sock, rtimeout) == qstp_error_none &&
		qsc_socket_set_option(sock, qsc_socket_protocol_socket, qsc_socket_option_send_time_out, stimeout) == qsc_socket_exception_success;
}

/*! \brief Erase and free a handshake record buffer.
 * \param buffer: Owned buffer or NULL.
 * \param length: Allocated byte count.
 */
static void kex_buffer_dispose(uint8_t* buffer, size_t length)
{
	if (buffer != NULL)
	{
		qsc_memutils_secure_erase(buffer, length);
		qsc_memutils_alloc_free(buffer);
	}
}

qstp_errors qstp_kex_client_key_exchange(qstp_kex_client_state* kcs, qstp_connection_state* cns)
{
	return qstp_kex_client_key_exchange_transport(kcs, cns, NULL);
}

qstp_errors qstp_kex_client_key_exchange_transport(qstp_kex_client_state* kcs, qstp_connection_state* cns, const qstp_transport* transport)
{
	qstp_network_packet reqt = { 0 };
	qstp_network_packet resp = { 0 };
	uint8_t* brqt;
	uint8_t* brsp;
	const size_t lrqt = KEX_EXCHANGE_REQUEST_PACKET_SIZE > KEX_CONNECT_REQUEST_PACKET_SIZE ? KEX_EXCHANGE_REQUEST_PACKET_SIZE : KEX_CONNECT_REQUEST_PACKET_SIZE;
	const size_t lrsp = KEX_CONNECT_RESPONSE_PACKET_SIZE > KEX_EXCHANGE_RESPONSE_PACKET_SIZE ? KEX_CONNECT_RESPONSE_PACKET_SIZE : KEX_EXCHANGE_RESPONSE_PACKET_SIZE;
	int32_t rtimeout = 0;
	int32_t stimeout = 0;
	qstp_errors qerr;

	if (kcs == NULL || cns == NULL)
	{
		return qstp_error_invalid_input;
	}

	brqt = NULL;
	brsp = NULL;
	qerr = qstp_error_connection_failure;

	if (transport != NULL || kex_timeout_begin(&cns->target, &rtimeout, &stimeout) == true)
	{
		brqt = qsc_memutils_malloc(lrqt);
		brsp = qsc_memutils_malloc(lrsp);
		qerr = qstp_error_memory_allocation;

		if (brqt != NULL && brsp != NULL)
		{
			qsc_memutils_clear(brqt, lrqt);
			qsc_memutils_clear(brsp, lrsp);
			reqt.pmessage = brqt + QSTP_PACKET_HEADER_SIZE;
			qerr = kex_client_connect_request(kcs, cns, &reqt);

			if (qerr == qstp_error_none)
			{
				qerr = kex_send_record(cns, &reqt, brqt, KEX_CONNECT_REQUEST_PACKET_SIZE, transport);
			}

			if (qerr == qstp_error_none)
			{
				qerr = kex_receive_record(cns, &resp, brsp, KEX_CONNECT_RESPONSE_MESSAGE_SIZE, qstp_flag_connect_response, transport);
			}

			if (qerr == qstp_error_none)
			{
				qsc_memutils_clear(brqt, lrqt);
				qerr = kex_client_exchange_request(kcs, cns, &resp, &reqt);
			}

			if (qerr == qstp_error_none)
			{
				qerr = kex_send_record(cns, &reqt, brqt, KEX_EXCHANGE_REQUEST_PACKET_SIZE, transport);
			}

			if (qerr == qstp_error_none)
			{
				qsc_memutils_clear(brsp, lrsp);
				qerr = kex_receive_record(cns, &resp, brsp, KEX_EXCHANGE_RESPONSE_MESSAGE_SIZE, qstp_flag_exchange_response, transport);
			}

			if (qerr == qstp_error_none)
			{
				qerr = kex_client_establish_verify(kcs, cns, &resp);
			}
		}

		if (qerr != qstp_error_none && transport == NULL)
		{
			kex_send_network_error(&cns->target, qerr);
		}
		else if (qerr == qstp_error_none && transport == NULL && kex_timeout_end(&cns->target, rtimeout, stimeout) == false)
		{
			qerr = qstp_error_connection_failure;
		}
	}

	kex_buffer_dispose(brqt, lrqt);
	kex_buffer_dispose(brsp, lrsp);
	kex_client_reset(kcs);

	if (qerr != qstp_error_none)
	{
		cns->exflag = qstp_flag_none;
	}

	return qerr;
}

qstp_errors qstp_kex_server_key_exchange(qstp_kex_server_state* kss, qstp_connection_state* cns)
{
	return qstp_kex_server_key_exchange_transport(kss, cns, NULL);
}

/*! \brief Execute the common server handshake while retaining legacy I/O policy when requested.
 * \param kss: Borrowed exclusively owned server handshake state, reset on return.
 * \param cns: Borrowed exclusively owned connection state.
 * \param transport: Borrowed exact I/O hooks, or NULL for blocking I/O.
 * \param running: Optional atomic legacy listener running flag.
 * \return Core status; failure requires connection disposal.
 */
static qstp_errors kex_server_exchange(qstp_kex_server_state* kss, qstp_connection_state* cns, const qstp_transport* transport, volatile bool* running)
{
	qstp_network_packet reqt = { 0 };
	qstp_network_packet resp = { 0 };
	uint8_t* brqt;
	uint8_t* brsp;
	const size_t lrqt = KEX_EXCHANGE_REQUEST_PACKET_SIZE > KEX_CONNECT_REQUEST_PACKET_SIZE ? KEX_EXCHANGE_REQUEST_PACKET_SIZE : KEX_CONNECT_REQUEST_PACKET_SIZE;
	const size_t lrsp = KEX_CONNECT_RESPONSE_PACKET_SIZE > KEX_EXCHANGE_RESPONSE_PACKET_SIZE ? KEX_CONNECT_RESPONSE_PACKET_SIZE : KEX_EXCHANGE_RESPONSE_PACKET_SIZE;
	int32_t rtimeout = 0;
	int32_t stimeout = 0;
	qstp_errors qerr;
	bool legacy;

	if (kss == NULL || cns == NULL)
	{
		return qstp_error_invalid_input;
	}

	cns->exflag = qstp_flag_none;
	brqt = NULL;
	brsp = NULL;
	qerr = qstp_error_connection_failure;
	legacy = transport == NULL || running != NULL;

	if ((running == NULL || qsc_async_atomic_bool_load(running) == true) &&
		(legacy == false || kex_timeout_begin(&cns->target, &rtimeout, &stimeout) == true))
	{
		brqt = qsc_memutils_malloc(lrqt);
		qerr = qstp_error_memory_allocation;

		if (brqt != NULL)
		{
			qsc_memutils_clear(brqt, lrqt);
			qerr = kex_receive_record(cns, &reqt, brqt, KEX_CONNECT_REQUEST_MESSAGE_SIZE, qstp_flag_connect_request, transport);

			if (qerr == qstp_error_none)
			{
				brsp = qsc_memutils_malloc(lrsp);
				qerr = qstp_error_memory_allocation;

				if (brsp != NULL)
				{
					qsc_memutils_clear(brsp, lrsp);
					resp.pmessage = brsp + QSTP_PACKET_HEADER_SIZE;
					qerr = kex_server_connect_response(kss, cns, &reqt, &resp);
				}
			}

			if (qerr == qstp_error_none)
			{
				qerr = kex_send_record(cns, &resp, brsp, KEX_CONNECT_RESPONSE_PACKET_SIZE, transport);
			}

			if (qerr == qstp_error_none)
			{
				qsc_memutils_clear(brqt, lrqt);
				qerr = kex_receive_record(cns, &reqt, brqt, KEX_EXCHANGE_REQUEST_MESSAGE_SIZE, qstp_flag_exchange_request, transport);
			}

			if (qerr == qstp_error_none)
			{
				qsc_memutils_clear(brsp, lrsp);
				qerr = kex_server_exchange_response(kss, cns, &reqt, &resp);
			}

			if (qerr == qstp_error_none)
			{
				qerr = kex_send_record(cns, &resp, brsp, KEX_EXCHANGE_RESPONSE_PACKET_SIZE, transport);
			}
		}

		if (qerr != qstp_error_none && legacy == true &&
			(running == NULL || qsc_async_atomic_bool_load(running) == true))
		{
			kex_send_network_error(&cns->target, qerr);
		}
		else if (qerr == qstp_error_none && legacy == true && kex_timeout_end(&cns->target, rtimeout, stimeout) == false)
		{
			qerr = qstp_error_connection_failure;
		}
	}

	kex_buffer_dispose(brqt, lrqt);
	kex_buffer_dispose(brsp, lrsp);
	kex_server_reset(kss);

	if (qerr != qstp_error_none)
	{
		cns->exflag = qstp_flag_none;
	}

	return qerr;
}

qstp_errors qstp_kex_server_key_exchange_transport(qstp_kex_server_state* kss, qstp_connection_state* cns, const qstp_transport* transport)
{
	return kex_server_exchange(kss, cns, transport, NULL);
}

qstp_errors qstp_kex_server_key_exchange_interruptible(qstp_kex_server_state* kss, qstp_connection_state* cns, const qstp_transport* transport, volatile bool* running)
{
	if (transport == NULL || transport->receive == NULL || transport->send == NULL || running == NULL)
	{
		return qstp_error_invalid_input;
	}

	return kex_server_exchange(kss, cns, transport, running);
}
