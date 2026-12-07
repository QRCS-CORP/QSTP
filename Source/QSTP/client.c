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

#include "client.h"
#include "qstp.h"
#include "kex.h"
#include "transport.h"
#include "logger.h"
#include "acp.h"
#include "async.h"
#include "intutils.h"
#include "memutils.h"
#include "sha3.h"
#include "socketserver.h"
#include "timestamp.h"

/** \cond */
/*! \brief Legacy client receive worker context owned by the connecting thread. */
typedef struct client_receiver_state
{
	qstp_connection_state* pcns; /*!< Borrowed aligned state, valid until the worker joins. */
	void (*receive_callback)(qstp_connection_state*, const char*, size_t); /*!< Borrowed plaintext callback. */
	void (*disconnect_callback)(qstp_connection_state*); /*!< Optional terminal callback. */
	qstp_errors status; /*!< Receiver result, read only after the worker joins. */
	qstp_session_handle* session; /*!< Owner reference for worker sends and shutdown. */
	qsc_mutex cipher_mutex; /*!< Serializes legacy cipher operations across the callback and receiver threads. */
	volatile bool stop_requested; /*!< Atomic local shutdown request. */
} client_receiver_state;
/** \endcond */

/* Private Functions */

static void symmetric_ratchet(qstp_connection_state* cns, const uint8_t* secret, size_t seclen)
{
	qsc_keccak_state kstate = { 0 };
	qstp_cipher_keyparams kp = { 0 };
	uint8_t prnd[3U * QSC_KECCAK_512_RATE] = { 0U };

	/* re-key the ciphers using the token, ratchet key, and configuration name */
	qsc_cshake_initialize(&kstate, qsc_keccak_rate_512, secret, seclen, (const uint8_t*)QSTP_PROTOCOL_SET_STRING, QSTP_PROTOCOL_SET_SIZE, cns->rtcs, QSTP_SYMMETRIC_KEY_SIZE);
	/* re-key the ciphers using the symmetric ratchet key */
	qsc_cshake_squeezeblocks(&kstate, qsc_keccak_rate_512, prnd, 3);

	if (cns->receiver == true)
	{
		/* initialize for decryption, and raise client channel rx */
		kp.key = prnd;
		kp.keylen = QSTP_SYMMETRIC_KEY_SIZE;
		kp.nonce = ((uint8_t*)prnd + QSTP_SYMMETRIC_KEY_SIZE);
		kp.info = NULL;
		kp.infolen = 0U;
		qstp_cipher_initialize(&cns->rxcpr, &kp, false);

		/* initialize for encryption, and raise client channel tx */
		kp.key = prnd + QSTP_SYMMETRIC_KEY_SIZE + QSTP_NONCE_SIZE;
		kp.keylen = QSTP_SYMMETRIC_KEY_SIZE;
		kp.nonce = ((uint8_t*)prnd + QSTP_SYMMETRIC_KEY_SIZE + QSTP_NONCE_SIZE + QSTP_SYMMETRIC_KEY_SIZE);
		kp.info = NULL;
		kp.infolen = 0U;
		qstp_cipher_initialize(&cns->txcpr, &kp, true);
	}
	else
	{
		/* initialize for encryption, and raise tx */
		kp.key = prnd;
		kp.keylen = QSTP_SYMMETRIC_KEY_SIZE;
		kp.nonce = ((uint8_t*)prnd + QSTP_SYMMETRIC_KEY_SIZE);
		kp.info = NULL;
		kp.infolen = 0U;
		qstp_cipher_initialize(&cns->txcpr, &kp, true);

		/* initialize decryption, and raise rx */
		kp.key = prnd + QSTP_SYMMETRIC_KEY_SIZE + QSTP_NONCE_SIZE;
		kp.keylen = QSTP_SYMMETRIC_KEY_SIZE;
		kp.nonce = ((uint8_t*)prnd + QSTP_SYMMETRIC_KEY_SIZE + QSTP_NONCE_SIZE + QSTP_SYMMETRIC_KEY_SIZE);
		kp.info = NULL;
		kp.infolen = 0U;
		qstp_cipher_initialize(&cns->rxcpr, &kp, false);
	}

	/* permute key state and store next key */
	qsc_keccak_permute(&kstate, QSC_KECCAK_PERMUTATION_ROUNDS);
	qsc_memutils_copy(cns->rtcs, (uint8_t*)kstate.state, QSTP_SYMMETRIC_KEY_SIZE);
	/* erase the key array */
	qsc_keccak_dispose(&kstate);
	qsc_memutils_secure_erase(prnd, sizeof(prnd));
	qsc_memutils_secure_erase((uint8_t*)&kp, sizeof(qstp_cipher_keyparams));
}

bool qstp_receive_symmetric_ratchet_request(qstp_connection_state* cns, const qstp_network_packet* packetin)
{
	uint8_t rkey[QSTP_RTOK_SIZE] = { 0U };
	uint8_t shdr[QSTP_PACKET_HEADER_SIZE] = { 0U };
	size_t mlen;
	bool res;

	res = false;
	if (cns != NULL && packetin != NULL && packetin->pmessage != NULL &&
		cns->exflag == qstp_flag_session_established && cns->rxseq != UINT64_MAX &&
		packetin->flag == qstp_flag_symmetric_ratchet_request && packetin->sequence == cns->rxseq + 1U &&
		packetin->msglen == (uint32_t)(QSTP_RTOK_SIZE + QSTP_MACTAG_SIZE) &&
		(packetin->utctime == 0U || qstp_packet_time_valid(packetin)))
	{
		/* serialize the header and add it to the ciphers associated data */
		qstp_packet_header_serialize(packetin, shdr);
		qstp_cipher_set_associated(&cns->rxcpr, shdr, QSTP_PACKET_HEADER_SIZE);
		mlen = (size_t)QSTP_RTOK_SIZE;

		/* authenticate then decrypt the data */
		if (qstp_cipher_transform(&cns->rxcpr, rkey, packetin->pmessage, mlen) == true)
		{
			/* inject into key state */
			cns->rxseq += 1U;
			symmetric_ratchet(cns, rkey, sizeof(rkey));
			res = true;
		}
	}

	qsc_memutils_secure_erase(rkey, sizeof(rkey));
	qsc_memutils_clear(shdr, sizeof(shdr));

	return res;
}

/** \cond */
static void client_state_initialize(qstp_kex_client_state* kcs, qstp_connection_state* cns, const qstp_root_certificate* root, const qstp_server_certificate* cert)
{
	qstp_server_root_certificate_hash(kcs->schash, root, cert);

	qsc_memutils_copy(kcs->serial, cert->serial, QSTP_CERTIFICATE_SERIAL_SIZE);
	qsc_memutils_copy(kcs->verkey, cert->verkey, QSTP_ASYMMETRIC_VERIFICATION_KEY_SIZE);
	kcs->expiration = cert->expiration.to;
	cns->target.instance = qsc_acp_uint32();
	qstp_cipher_dispose(&cns->rxcpr);
	qstp_cipher_dispose(&cns->txcpr);
	cns->receiver = true;
	cns->exflag = qstp_flag_none;
	cns->cid = 0U;
	cns->rxseq = 0U;
	cns->txseq = 0U;
}

/*! \brief Receive exact bytes until local client shutdown is requested.
 * \param context: Borrowed receiver state; valid until the worker joins.
 * \param sock: Borrowed connected socket; only this worker receives.
 * \param output: Writable length-byte buffer.
 * \param length: Exact byte count.
 * \param progress: Receives actual bytes read, including on failure.
 * \return Socket status, including local cancellation.
 */
static qsc_socket_exceptions client_receive_exact(void* context, const qsc_socket* sock,
	uint8_t* output, size_t length, size_t* progress)
{
	client_receiver_state* state;

	state = (client_receiver_state*)context;

	return qstp_receive_exact_while(sock, output, length, progress, &state->stop_requested, false, NULL);
}

/*! \brief Receive and authenticate complete records on the legacy client receiver thread.
 * \param prcv: Borrowed receiver context, valid until the owning thread joins.
 * \note Only the caller closes the socket; receive callbacks borrow plaintext.
 */
static void client_receive_loop(void* prcv)
{
	qstp_network_packet pkt = { 0 };
	qstp_transport transport = { 0 };
	client_receiver_state* pprcv;
	uint8_t* frame;
	uint8_t* plain;
	size_t length;
	size_t capacity;
	qstp_errors err;

	pprcv = (client_receiver_state*)prcv;
	transport.context = pprcv;
	transport.receive = &client_receive_exact;
	capacity = QSTP_PACKET_HEADER_SIZE + QSTP_PACKET_MESSAGE_MAX;
	frame = qsc_memutils_malloc(capacity);
	err = qstp_error_memory_allocation;

	if (frame != NULL)
	{
		err = qstp_error_none;

		while (qsc_async_atomic_bool_load(&pprcv->stop_requested) == false)
		{
			err = qstp_receive_packet_transport(&pprcv->pcns->target, &pkt, frame, capacity, &transport);

			if (err != qstp_error_none || qsc_async_atomic_bool_load(&pprcv->stop_requested) == true)
			{
				break;
			}

			if (pkt.flag == qstp_flag_encrypted_message)
			{
				length = pkt.msglen - QSTP_MACTAG_SIZE;
				plain = qsc_memutils_malloc(length);

				if (plain == NULL)
				{
					err = qstp_error_memory_allocation;
					break;
				}

				qsc_async_mutex_lock(pprcv->cipher_mutex);
				err = qstp_decrypt_packet(pprcv->pcns, plain, &length, &pkt);
				qsc_async_mutex_unlock(pprcv->cipher_mutex);

				if (err == qstp_error_none)
				{
					pprcv->receive_callback(pprcv->pcns, (const char*)plain, length);
				}

				qsc_memutils_secure_erase(plain, pkt.msglen - QSTP_MACTAG_SIZE);
				qsc_memutils_alloc_free(plain);

				if (err != qstp_error_none)
				{
					break;
				}
			}
			else if (pkt.flag == qstp_flag_symmetric_ratchet_request)
			{
				bool valid;

				qsc_async_mutex_lock(pprcv->cipher_mutex);
				valid = qstp_receive_symmetric_ratchet_request(pprcv->pcns, &pkt);
				qsc_async_mutex_unlock(pprcv->cipher_mutex);

				if (valid == false)
				{
					err = qstp_error_keychain_fail;
					break;
				}
			}
			else
			{
				/* An invalid authenticated-status record is fatal, not a recoverable event. */
				bool valid;

				qsc_async_mutex_lock(pprcv->cipher_mutex);
				valid = qstp_decrypt_error_message(&err, pprcv->pcns, frame);
				qsc_async_mutex_unlock(pprcv->cipher_mutex);

				if (valid == false)
				{
					err = qstp_error_authentication_failure;
				}

				break;
			}
		}

		qsc_memutils_alloc_free(frame);
	}

	if (qsc_async_atomic_bool_load(&pprcv->stop_requested) == true || !qstp_session_is_open(pprcv->session))
	{
		if (err == qstp_error_receive_failure || err == qstp_error_channel_down)
		{
			err = qstp_error_none;
		}
	}
	else
	{
		/* Wake any blocked socket sender, without closing or mutating the descriptor. */
		(void)qstp_session_request_close(pprcv->session, err, false);
	}

	pprcv->status = err;

	if (err != qstp_error_none)
	{
		(void)qstp_log_status(err, "Client receive");
	}

	if (pprcv->disconnect_callback != NULL)
	{
		pprcv->disconnect_callback(pprcv->pcns);
	}
}

/*! \brief Run both callbacks with one session guard and retain the calling thread as final socket owner.
 * \param state Borrowed allocated client state valid through worker join.
 * \param send_func Synchronous sender callback on the calling thread.
 * \return Receiver status or allocation failure.
 */
static qstp_errors client_run_callbacks(client_receiver_state* state, void (*send_func)(qstp_connection_state*))
{
	qsc_thread worker;
	qstp_errors err;

	err = qstp_error_memory_allocation;
	state->cipher_mutex = qsc_async_mutex_create();

	if (state->cipher_mutex != NULL)
	{
		state->session = qstp_session_attach(state->pcns, state->cipher_mutex);
		worker = (qsc_thread)0;

		if (state->session != NULL)
		{
			worker = qsc_async_thread_create(&client_receive_loop, state);
		}

		if (worker != 0)
		{
			send_func(state->pcns);
			qsc_async_atomic_bool_store(&state->stop_requested, true);
			qsc_async_thread_wait(worker);
			err = state->status;
		}

		if (state->session != NULL)
		{
			qstp_errors reason;

			reason = qstp_session_detach(state->session, err == qstp_error_none);

			if (reason != qstp_error_none)
			{
				err = reason;
			}

			qstp_connection_close(state->pcns, qstp_error_none, false);
			qstp_session_release(state->session);
		}

		(void)qsc_async_mutex_destroy(state->cipher_mutex);
		state->cipher_mutex = NULL;
	}

	return err;
}

/** \endcond */

/* Public Functions */

/*! \brief Send an application-directed synchronous ratchet request.
 * \param cns: Active caller-owned connection; the application must quiesce traffic.
 * \return True on successful encryption, transmission and local ratchet update.
 */
bool qstp_send_symmetric_ratchet_request(qstp_connection_state* cns)
{
	qsc_mutex guard;
	bool res;

	guard = qstp_session_callback_mutex(cns);

	if (guard == NULL)
	{
		return qstp_send_symmetric_ratchet_request_transport(cns, NULL);
	}

	qsc_async_mutex_lock(guard);
	res = qstp_send_symmetric_ratchet_request_transport(cns, NULL);
	qsc_async_mutex_unlock(guard);
	return res;
}

bool qstp_send_symmetric_ratchet_request_transport(qstp_connection_state* cns, const qstp_transport* transport)
{
	QSTP_ASSERT(cns != NULL);

	size_t plen;
	size_t slen;
	qsc_socket_exceptions serr;
	bool res;

	res = false;

	if (cns != NULL && cns->exflag == qstp_flag_session_established && cns->txseq != UINT64_MAX)
	{
		qstp_network_packet pkt = { 0 };
		uint8_t pmsg[QSTP_RTOK_SIZE + QSTP_MACTAG_SIZE] = { 0U };
		uint8_t rkey[QSTP_RTOK_SIZE] = { 0U };

		/* generate the token key */
		if (qsc_acp_generate(rkey, sizeof(rkey)) == true)
		{
			uint8_t shdr[QSTP_PACKET_HEADER_SIZE] = { 0U };
			uint8_t spct[QSTP_PACKET_HEADER_SIZE + QSTP_RTOK_SIZE + QSTP_MACTAG_SIZE] = { 0U };

			pkt.pmessage = pmsg;
			pkt.flag = qstp_flag_symmetric_ratchet_request;
			pkt.msglen = QSTP_RTOK_SIZE + QSTP_MACTAG_SIZE;
			pkt.sequence = cns->txseq + 1U;
			qstp_packet_set_utc_time(&pkt);

			/* serialize the header and add it to the ciphers associated data */
			qstp_packet_header_serialize(&pkt, shdr);
			qstp_cipher_set_associated(&cns->txcpr, shdr, QSTP_PACKET_HEADER_SIZE);
			/* encrypt the message */
			if (qstp_cipher_transform(&cns->txcpr, pkt.pmessage, rkey, sizeof(rkey)) == true)
			{
				plen = qstp_packet_to_stream(&pkt, spct);
				serr = transport == NULL ? qsc_socket_send_progress(&cns->target, spct, plen, qsc_socket_send_flag_none, &slen) :
					transport->send(transport->context, &cns->target, spct, plen, &slen);

				if (serr == qsc_socket_exception_success && slen == plen)
				{
					cns->txseq += 1U;
					symmetric_ratchet(cns, rkey, sizeof(rkey));
					res = true;
				}
			}

			if (res == false)
			{
				cns->exflag = qstp_flag_none;
			}

			qsc_memutils_clear(shdr, sizeof(shdr));
			qsc_memutils_clear(spct, sizeof(spct));
		}

		qsc_memutils_clear(pmsg, sizeof(pmsg));
		qsc_memutils_secure_erase(rkey, sizeof(rkey));
	}

	return res;
}

qstp_errors qstp_client_connect_ipv4(const qstp_root_certificate* root, 
	const qstp_server_certificate* cert,
	const qsc_ipinfo_ipv4_address* address, uint16_t port, 
	void (*send_func)(qstp_connection_state*), 
	void (*receive_callback)(qstp_connection_state*, const char*, size_t))
{
	QSTP_ASSERT(root != NULL);
	QSTP_ASSERT(cert != NULL);
	QSTP_ASSERT(address != NULL);
	QSTP_ASSERT(send_func != NULL);
	QSTP_ASSERT(receive_callback != NULL);

	qstp_kex_client_state* kcs;
	client_receiver_state* prcv;
	qsc_socket_exceptions serr;
	qstp_errors qerr;
	bool logactive;
	bool socketsactive;

	socketsactive = false;
	kcs = NULL;
	prcv = NULL;
	logactive = qstp_logger_initialize_ex(NULL);

	if (root != NULL && cert != NULL && address != NULL && port != 0U && send_func != NULL && receive_callback != NULL)
	{
		if (qstp_server_root_certificate_verify(root, cert) == true)
		{
			kcs = (qstp_kex_client_state*)qsc_memutils_malloc(sizeof(qstp_kex_client_state));

			if (kcs != NULL)
			{
				qsc_memutils_clear(kcs, sizeof(qstp_kex_client_state));
				prcv = (client_receiver_state*)qsc_memutils_malloc(sizeof(client_receiver_state));

				if (prcv != NULL)
				{
					qsc_memutils_clear(prcv, sizeof(client_receiver_state));
					prcv->pcns = (qstp_connection_state*)qsc_memutils_aligned_alloc(64, sizeof(qstp_connection_state));

					if (prcv->pcns != NULL)
					{
						qsc_memutils_clear(prcv->pcns, sizeof(qstp_connection_state));
						prcv->receive_callback = receive_callback;

						/* connect to the server */
						qsc_socket_clear_socket(&prcv->pcns->target);
						socketsactive = qsc_socket_start_sockets();
						serr = qsc_socket_exception_error;

						if (socketsactive == true)
						{
							serr = qsc_socket_client_connect_ipv4(&prcv->pcns->target, address, port);
						}

						if (serr == qsc_socket_exception_success)
						{
							/* initialize the client */
							client_state_initialize(kcs, prcv->pcns, root, cert);

							/* perform the key exchange */
							qerr = qstp_kex_client_key_exchange(kcs, prcv->pcns);
							qsc_memutils_alloc_free(kcs);
							kcs = NULL;

							if (qerr == qstp_error_none)
							{
								qerr = client_run_callbacks(prcv, send_func);
							}
							else
							{
								qstp_log_write(qstp_messages_kex_fail, (const char*)prcv->pcns->target.address);
								/* Preserve the KEX error returned by the protocol layer. */
							}

							/* On success, final close was performed after the receiver join.
							 * On failure, no receiver owns the socket. */
						}
						else
						{
							qstp_log_error(qstp_messages_connection_fail, serr, (const char*)prcv->pcns->target.address);
							(void)qsc_socket_close_socket(&prcv->pcns->target);
							qerr = qstp_error_connection_failure;
						}
					}
					else
					{
						qstp_log_message(qstp_messages_allocate_fail);
						qerr = qstp_error_memory_allocation;
					}
				}
				else
				{
					qstp_log_message(qstp_messages_allocate_fail);
					qerr = qstp_error_memory_allocation;
				}
			}
			else
			{
				qstp_log_message(qstp_messages_allocate_fail);
				qerr = qstp_error_memory_allocation;
			}
		}
		else
		{
			qstp_log_message(qstp_messages_kex_fail);
			qerr = qstp_error_verify_failure;
		}
	}
	else
	{
		qstp_log_message(qstp_messages_invalid_request);
		qerr = qstp_error_invalid_input;
	}

	if (qerr != qstp_error_none)
	{
		(void)qstp_log_status(qerr, "Client connection");
	}

	if (logactive == true)
	{
		qstp_logger_dispose();
	}

	if (kcs != NULL)
	{
		qsc_memutils_alloc_free(kcs);
		kcs = NULL;
	}

	if (prcv != NULL)
	{
		if (prcv->pcns != NULL)
		{
			/* Also covers setup and handshake failure before receiver creation. */
			if (prcv->pcns->target.connection != QSC_UNINITIALIZED_SOCKET)
			{
				qstp_connection_close(prcv->pcns, qstp_error_none, false);
			}

			qstp_connection_state_dispose(prcv->pcns);
			qsc_memutils_aligned_free(prcv->pcns);
			prcv->pcns = NULL;
		}

		prcv->disconnect_callback = NULL;
		prcv->receive_callback = NULL;
		qsc_memutils_alloc_free(prcv);
		prcv = NULL;
	}

	if (socketsactive == true)
	{
		(void)qsc_socket_shut_down_sockets();
	}

	return qerr;
}

qstp_errors qstp_client_connect_ipv6(const qstp_root_certificate* root, 
	const qstp_server_certificate* cert,
	const qsc_ipinfo_ipv6_address* address, uint16_t port, 
	void (*send_func)(qstp_connection_state*), 
	void (*receive_callback)(qstp_connection_state*, const char*, size_t))
{
	QSTP_ASSERT(root != NULL);
	QSTP_ASSERT(cert != NULL);
	QSTP_ASSERT(address != NULL);
	QSTP_ASSERT(send_func != NULL);
	QSTP_ASSERT(receive_callback != NULL);

	qstp_kex_client_state* kcs;
	client_receiver_state* prcv;
	qsc_socket_exceptions serr;
	qstp_errors qerr;
	bool logactive;
	bool socketsactive;

	socketsactive = false;
	kcs = NULL;
	prcv = NULL;
	logactive = qstp_logger_initialize_ex(NULL);

	if (root != NULL && cert != NULL && address != NULL && port != 0U && send_func != NULL && receive_callback != NULL)
	{
		if (qstp_server_root_certificate_verify(root, cert) == true)
		{
			kcs = (qstp_kex_client_state*)qsc_memutils_malloc(sizeof(qstp_kex_client_state));

			if (kcs != NULL)
			{
				qsc_memutils_clear(kcs, sizeof(qstp_kex_client_state));
				prcv = (client_receiver_state*)qsc_memutils_malloc(sizeof(client_receiver_state));

				if (prcv != NULL)
				{
					qsc_memutils_clear(prcv, sizeof(client_receiver_state));
					prcv->pcns = (qstp_connection_state*)qsc_memutils_aligned_alloc(64, sizeof(qstp_connection_state));

					if (prcv->pcns != NULL)
					{
						qsc_memutils_clear(prcv->pcns, sizeof(qstp_connection_state));
						prcv->receive_callback = receive_callback;
						qsc_socket_clear_socket(&prcv->pcns->target);
						socketsactive = qsc_socket_start_sockets();

						serr = qsc_socket_exception_error;

						if (socketsactive == true)
						{
							serr = qsc_socket_client_connect_ipv6(&prcv->pcns->target, address, port);
						}

						if (serr == qsc_socket_exception_success)
						{
							/* initialize the client */
							client_state_initialize(kcs, prcv->pcns, root, cert);
							qerr = qstp_kex_client_key_exchange(kcs, prcv->pcns);
							qsc_memutils_alloc_free(kcs);
							kcs = NULL;

							if (qerr == qstp_error_none)
							{
								qerr = client_run_callbacks(prcv, send_func);
							}
							else
							{
								qstp_log_write(qstp_messages_kex_fail, (const char*)prcv->pcns->target.address);
								/* Preserve the KEX error returned by the protocol layer. */
							}

						}
						else
						{
							qstp_log_error(qstp_messages_connection_fail, serr, (const char*)prcv->pcns->target.address);
							(void)qsc_socket_close_socket(&prcv->pcns->target);
							qerr = qstp_error_connection_failure;
						}
					}
					else
					{
						qstp_log_message(qstp_messages_allocate_fail);
						qerr = qstp_error_memory_allocation;
					}
				}
				else
				{
					qstp_log_message(qstp_messages_allocate_fail);
					qerr = qstp_error_memory_allocation;
				}
			}
			else
			{
				qstp_log_message(qstp_messages_allocate_fail);
				qerr = qstp_error_memory_allocation;
			}
		}
		else
		{
			qstp_log_message(qstp_messages_kex_fail);
			qerr = qstp_error_verify_failure;
		}
	}
	else
	{
		qstp_log_message(qstp_messages_invalid_request);
		qerr = qstp_error_invalid_input;
	}

	if (qerr != qstp_error_none)
	{
		(void)qstp_log_status(qerr, "Client connection");
	}

	if (logactive == true)
	{
		qstp_logger_dispose();
	}

	if (kcs != NULL)
	{
		qsc_memutils_alloc_free(kcs);
		kcs = NULL;
	}

	if (prcv != NULL)
	{
		if (prcv->pcns != NULL)
		{
			/* Also covers setup and handshake failure before receiver creation. */
			if (prcv->pcns->target.connection != QSC_UNINITIALIZED_SOCKET)
			{
				qstp_connection_close(prcv->pcns, qstp_error_none, false);
			}

			qstp_connection_state_dispose(prcv->pcns);
			qsc_memutils_aligned_free(prcv->pcns);
			prcv->pcns = NULL;
		}

		prcv->receive_callback = NULL;
		qsc_memutils_alloc_free(prcv);
		prcv = NULL;
	}

	if (socketsactive == true)
	{
		(void)qsc_socket_shut_down_sockets();
	}

	return qerr;
}
