#include "client.h"
#include "qstp.h"
#include "kex.h"
#include "logger.h"
#include "acp.h"
#include "async.h"
#include "intutils.h"
#include "memutils.h"
#include "sha3.h"
#include "socketserver.h"
#include "timestamp.h"

/** \cond */
typedef struct client_receiver_state
{
	qstp_connection_state* pcns;
	void (*receive_callback)(qstp_connection_state*, const char*, size_t);
	void (*disconnect_callback)(qstp_connection_state*);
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
	qsc_memutils_secure_erase(prnd, sizeof(prnd));
	qsc_memutils_secure_erase((uint8_t*)&kp, sizeof(qstp_cipher_keyparams));
}

static bool symmetric_ratchet_response(qstp_connection_state* cns, const qstp_network_packet* packetin)
{
	uint8_t rkey[QSTP_RTOK_SIZE] = { 0U };
	uint8_t shdr[QSTP_PACKET_HEADER_SIZE] = { 0U };
	size_t mlen;
	bool res;

	res = false;
	cns->rxseq += 1U;

	if (packetin->sequence == cns->rxseq &&
		packetin->msglen == (uint32_t)(QSTP_RTOK_SIZE + QSTP_MACTAG_SIZE))
	{
		/* serialize the header and add it to the ciphers associated data */
		qstp_packet_header_serialize(packetin, shdr);
		qstp_cipher_set_associated(&cns->rxcpr, shdr, QSTP_PACKET_HEADER_SIZE);
		mlen = (size_t)QSTP_RTOK_SIZE;

		/* authenticate then decrypt the data */
		if (qstp_cipher_transform(&cns->rxcpr, rkey, packetin->pmessage, mlen) == true)
		{
			/* inject into key state */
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

static void client_connection_dispose(client_receiver_state* prcv)
{
	/* The calling thread exclusively owns final socket closure. */
	qstp_connection_close(prcv->pcns, qstp_error_none, false);

	/* dispose of resources */
	qstp_connection_state_dispose(prcv->pcns);
}

static void client_receive_loop(void* prcv)
{
	QSTP_ASSERT(prcv != NULL);

	qstp_network_packet pkt = { 0 };
	char cadd[QSC_SOCKET_ADDRESS_MAX_SIZE] = { 0 };
	client_receiver_state* pprcv;
	qsc_socket_exceptions serr;
	uint8_t* rbuf;
	uint8_t* rtmp;
	size_t mlen;
	size_t plen;
	size_t slen;
	qstp_errors qerr;

	pprcv = (client_receiver_state*)prcv;
	qsc_memutils_copy(cadd, (const char*)pprcv->pcns->target.address, sizeof(cadd));

	rbuf = (uint8_t*)qsc_memutils_malloc(QSTP_PACKET_HEADER_SIZE);
	rtmp = NULL;
	qerr = qstp_error_none;

	if (rbuf != NULL)
	{
		while (pprcv->pcns->target.connection_status == qsc_socket_state_connected)
		{
			mlen = 0U;
			slen = 0U;
			qsc_memutils_clear(rbuf, QSTP_PACKET_HEADER_SIZE);

			qsc_socket_set_last_error(qsc_socket_exception_success);
			plen = qsc_socket_peek(&pprcv->pcns->target, rbuf, QSTP_PACKET_HEADER_SIZE);

			if (plen == QSTP_PACKET_HEADER_SIZE)
			{
				qstp_packet_header_deserialize(rbuf, &pkt);

				if (pkt.msglen > QSTP_MACTAG_SIZE && pkt.msglen <= QSTP_PACKET_MESSAGE_MAX)
				{
					plen = pkt.msglen + QSTP_PACKET_HEADER_SIZE;
					rtmp = (uint8_t*)qsc_memutils_realloc(rbuf, plen);

					if (rtmp != NULL)
					{
						rbuf = rtmp;
						rtmp = NULL;

						qsc_memutils_clear(rbuf, plen);

						qsc_socket_set_last_error(qsc_socket_exception_success);
						mlen = qsc_socket_receive(&pprcv->pcns->target, rbuf, plen, qsc_socket_receive_flag_wait_all);

						if (mlen == plen)
						{
							pkt.pmessage = rbuf + QSTP_PACKET_HEADER_SIZE;

							if (pkt.flag == qstp_flag_encrypted_message)
							{
								uint8_t* mstr;

								slen = pkt.msglen - QSTP_MACTAG_SIZE;
								mstr = (uint8_t*)qsc_memutils_malloc(slen);

								if (mstr != NULL)
								{
									qsc_memutils_clear(mstr, slen);

									qerr = qstp_decrypt_packet(pprcv->pcns, mstr, &mlen, &pkt);

									if (qerr == qstp_error_none)
									{
										pprcv->receive_callback(pprcv->pcns, (const char*)mstr, mlen);

										qsc_memutils_alloc_free(mstr);
									}
									else
									{
										/* close the connection on authentication failure */
										qstp_log_write(qstp_messages_decryption_fail, cadd);

										qsc_memutils_alloc_free(mstr);
										break;
									}
								}
								else
								{
									/* close the connection on memory allocation failure */
									qstp_log_write(qstp_messages_allocate_fail, cadd);

									break;
								}
							}
							else if (pkt.flag == qstp_flag_symmetric_ratchet_request)
							{
								if (symmetric_ratchet_response(pprcv->pcns, &pkt) == false)
								{
									qstp_log_write(qstp_messages_symmetric_ratchet, (const char*)pprcv->pcns->target.address);

									break;
								}
							}
							else if (pkt.flag == qstp_flag_error_condition)
							{
								/*
								 * Only accept the error condition after its
								 * authenticated payload has been verified.
								 */
								if (qstp_decrypt_error_message(&qerr, pprcv->pcns, rbuf) == true)
								{
									qstp_log_system_error(qerr);
									break;
								}
							}
							else
							{
								/* unknown authenticated message type */
								qstp_log_write(qstp_messages_receive_fail, cadd);

								break;
							}
						}
						else
						{
							serr = qsc_socket_get_last_error();

							if (mlen == 0U && serr == qsc_socket_exception_success)
							{
								/* peer performed an orderly TCP shutdown */
								qstp_log_write(qstp_messages_disconnect, cadd);

								break;
							}
							else if (qstp_socket_error_is_fatal(serr) == true)
							{
								qstp_log_error(qstp_messages_receive_fail, serr, cadd);

								qstp_log_write(qstp_messages_connection_fail, cadd);

								break;
							}
							else if (mlen != 0U)
							{
								/* MSG_WAITALL returned a partial QSTP frame.
								 * Never pass an incomplete authenticated frame to the packet decryptor. */
								qstp_log_write(qstp_messages_receive_fail, cadd);

								break;
							}
							else
							{
								/* transient receive condition */
								qsc_async_thread_sleep(1U);
							}
						}
					}
					else
					{
						/* close the connection on memory allocation failure */
						qstp_log_write(qstp_messages_allocate_fail, cadd);

						break;
					}
				}
				else
				{
					/* close the connection on invalid message length */
					qstp_log_write(qstp_messages_receive_fail, cadd);

					break;
				}
			}
			else if (plen == 0U)
			{
				serr = qsc_socket_get_last_error();

				if (serr == qsc_socket_exception_success)
				{
					/* peer performed an orderly TCP shutdown */
					qstp_log_write(qstp_messages_disconnect, cadd);

					break;
				}
				else if (qstp_socket_error_is_fatal(serr) == true)
				{
					qstp_log_error(qstp_messages_receive_fail, serr, cadd);
					qstp_log_write(qstp_messages_connection_fail, cadd);

					break;
				}
				else
				{
					/* transient socket condition */
					qsc_async_thread_sleep(1U);
				}
			}
			else
			{
				/*
				 * TCP delivered only part of the QSTP header.
				 * Preserve the peek so the header remains queued,
				 * but do not busy-spin while waiting for the rest.
				 */
				qsc_async_thread_sleep(1U);
			}
		}

		qsc_memutils_alloc_free(rbuf);
	}
	else
	{
		qstp_log_write(qstp_messages_allocate_fail, cadd);
	}

	/* Do not close the socket here: the sender can still be active.
	 * The calling thread joins this receiver before final closure. */
	if (pprcv != NULL && pprcv->disconnect_callback != NULL)
	{
		pprcv->disconnect_callback(pprcv->pcns);
	}
}

/** \endcond */

/* Public Functions */

bool qstp_send_symmetric_ratchet_request(qstp_connection_state* cns)
{
	QSTP_ASSERT(cns != NULL);

	size_t plen;
	size_t slen;
	bool res;

	res = false;

	if (cns != NULL)
	{
		qstp_network_packet pkt = { 0 };
		uint8_t pmsg[QSTP_RTOK_SIZE + QSTP_MACTAG_SIZE] = { 0U };
		uint8_t rkey[QSTP_RTOK_SIZE] = { 0U };

		/* generate the token key */
		if (qsc_acp_generate(rkey, sizeof(rkey)) == true)
		{
			uint8_t shdr[QSTP_PACKET_HEADER_SIZE] = { 0U };
			uint8_t spct[QSTP_PACKET_HEADER_SIZE + QSTP_RTOK_SIZE + QSTP_MACTAG_SIZE] = { 0U };

			cns->txseq += 1U;
			pkt.pmessage = pmsg;
			pkt.flag = qstp_flag_symmetric_ratchet_request;
			pkt.msglen = QSTP_RTOK_SIZE + QSTP_MACTAG_SIZE;
			pkt.sequence = cns->txseq;

			/* serialize the header and add it to the ciphers associated data */
			qstp_packet_header_serialize(&pkt, shdr);
			qstp_cipher_set_associated(&cns->txcpr, shdr, QSTP_PACKET_HEADER_SIZE);
			/* encrypt the message */
			qstp_cipher_transform(&cns->txcpr, pkt.pmessage, rkey, sizeof(rkey));

			/* convert the packet to bytes */
			plen = qstp_packet_to_stream(&pkt, spct);

			/* send the ratchet request */
			slen = qsc_socket_send(&cns->target, spct, plen, qsc_socket_send_flag_none);

			if (slen == plen)
			{
				symmetric_ratchet(cns, rkey, sizeof(rkey));
				res = true;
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
	qsc_thread trcv;
	qsc_socket_exceptions serr;
	qstp_errors qerr;

	kcs = NULL;
	prcv = NULL;
	qstp_logger_initialize(NULL);

	if (address != NULL && send_func != NULL && receive_callback != NULL)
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
					prcv->pcns = (qstp_connection_state*)qsc_memutils_malloc(sizeof(qstp_connection_state));

					if (prcv->pcns != NULL)
					{
						prcv->receive_callback = receive_callback;

						/* connect to the server */
						qsc_socket_client_initialize(&prcv->pcns->target);
						serr = qsc_socket_client_connect_ipv4(&prcv->pcns->target, address, port);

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
								/* start the receive loop on a new thread */
								trcv = qsc_async_thread_create(&client_receive_loop, prcv);

								if (trcv)
								{
									/* start the send loop on the main thread */
									send_func(prcv->pcns);

									/* unblock the receiver and signal connection shutdown. */
									(void)qsc_socket_shut_down(&prcv->pcns->target, qsc_socket_shut_down_flag_both);

									/* wait until the receiver has completely exited. */
									qsc_async_thread_wait(trcv);

									/* release connection resources after the receiver exits. */
									client_connection_dispose(prcv);
								}
								else
								{
									qerr = qstp_error_memory_allocation;
									qstp_log_message(qstp_messages_allocate_fail);
								}
							}
							else
							{
								qstp_log_write(qstp_messages_kex_fail, (const char*)prcv->pcns->target.address);
								/* Preserve the KEX error returned by the protocol layer. */
							}

							/* On success, final close was performed after the receiver join.
							 * On failure, no receiver owns the socket. */
							if (qerr != qstp_error_none && prcv != NULL && prcv->pcns != NULL)
							{
								qstp_connection_close(prcv->pcns, qstp_error_none, false);
							}
						}
						else
						{
							qstp_log_write(qstp_messages_kex_fail, (const char*)prcv->pcns->target.address);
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

	qstp_logger_dispose();

	if (kcs != NULL)
	{
		qsc_memutils_alloc_free(kcs);
		kcs = NULL;
	}

	if (prcv != NULL)
	{
		if (prcv->pcns != NULL)
		{
			qsc_memutils_alloc_free(prcv->pcns);
			prcv->pcns = NULL;
		}

		prcv->disconnect_callback = NULL;
		prcv->receive_callback = NULL;
		qsc_memutils_alloc_free(prcv);
		prcv = NULL;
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
	qsc_thread trcv;
	qsc_socket_exceptions serr;
	qstp_errors qerr;

	kcs = NULL;
	prcv = NULL;
	qstp_logger_initialize(NULL);

	if (address != NULL && send_func != NULL && receive_callback != NULL)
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
					prcv->pcns = (qstp_connection_state*)qsc_memutils_malloc(sizeof(qstp_connection_state));

					if (prcv->pcns != NULL)
					{
						prcv->receive_callback = receive_callback;
						qsc_socket_client_initialize(&prcv->pcns->target);

						serr = qsc_socket_client_connect_ipv6(&prcv->pcns->target, address, port);

						if (serr == qsc_socket_exception_success)
						{
							/* initialize the client */
							client_state_initialize(kcs, prcv->pcns, root, cert);
							qerr = qstp_kex_client_key_exchange(kcs, prcv->pcns);
							qsc_memutils_alloc_free(kcs);
							kcs = NULL;

							if (qerr == qstp_error_none)
							{
								/* start the receive loop on a new thread */
								trcv = qsc_async_thread_create(&client_receive_loop, prcv);

								if (trcv)
								{
									/* start the send loop on the main thread */
									send_func(prcv->pcns);

									/* unblock the receiver and signal connection shutdown. */
									(void)qsc_socket_shut_down(&prcv->pcns->target, qsc_socket_shut_down_flag_both);

									/* wait until the receiver has completely exited. */
									qsc_async_thread_wait(trcv);

									/* release connection resources after the receiver exits. */
									client_connection_dispose(prcv);
								}
								else
								{
									qerr = qstp_error_memory_allocation;
									qstp_log_message(qstp_messages_allocate_fail);
								}
							}
							else
							{
								qstp_log_write(qstp_messages_kex_fail, (const char*)prcv->pcns->target.address);
								/* Preserve the KEX error returned by the protocol layer. */
							}

							if (qerr != qstp_error_none && prcv != NULL && prcv->pcns != NULL)
							{
								qstp_connection_close(prcv->pcns, qstp_error_none, false);
							}
						}
						else
						{
							qstp_log_write(qstp_messages_kex_fail, (const char*)prcv->pcns->target.address);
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

	qstp_logger_dispose();

	if (kcs != NULL)
	{
		qsc_memutils_alloc_free(kcs);
		kcs = NULL;
	}

	if (prcv != NULL)
	{
		if (prcv->pcns != NULL)
		{
			qsc_memutils_alloc_free(prcv->pcns);
			prcv->pcns = NULL;
		}

		prcv->receive_callback = NULL;
		qsc_memutils_alloc_free(prcv);
		prcv = NULL;
	}

	return qerr;
}
