#include "server.h"
#include "connections.h"
#include "kex.h"
#include "logger.h"
#include "acp.h"
#include "async.h"
#include "consoleutils.h"
#include "encoding.h"
#include "intutils.h"
#include "memutils.h"
#include "sha3.h"
#include "stringutils.h"
#include "timestamp.h"

/** \cond */
typedef struct server_receiver_state
{
	qstp_connection_state* pcns;
	const qstp_server_signature_key* kset;
	void (*receive_callback)(qstp_connection_state*, const char*, size_t);
	void (*disconnect_callback)(qstp_connection_state*);
} server_receiver_state;
/** \endcond */

/** \cond */

static void server_symmetric_ratchet(qstp_connection_state* cns, const uint8_t* secret, size_t seclen)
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

static bool server_symmetric_ratchet_response(qstp_connection_state* cns, const qstp_network_packet* packetin)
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
			server_symmetric_ratchet(cns, rkey, sizeof(rkey));
			res = true;
		}
	}

	qsc_memutils_secure_erase(rkey, sizeof(rkey));
	qsc_memutils_clear(shdr, sizeof(shdr));

	return res;
}


volatile bool m_server_pause = false;
volatile bool m_server_run = false;
static socket_t m_server_listener_handle = QSC_UNINITIALIZED_SOCKET;
static bool m_server_listener_released = false;
static volatile int32_t m_server_listener_lock = 0;

#define QSTP_SERVER_SHUTDOWN_INTERVAL 10U

static void server_listener_lock(void)
{
	while (qsc_async_atomic_int32_compare_exchange(&m_server_listener_lock, 0, 1) == false)
	{
		qsc_async_thread_sleep(1U);
	}
}

static void server_listener_unlock(void)
{
	qsc_async_atomic_int32_store(&m_server_listener_lock, 0);
}

static void server_listener_publish(const qsc_socket* source)
{
	if (source != NULL)
	{
		server_listener_lock();
		m_server_listener_handle = source->connection;
		m_server_listener_released = false;
		server_listener_unlock();
	}
}

static void server_listener_release(void)
{
	qsc_socket temporary;

	qsc_memutils_clear(&temporary, sizeof(temporary));
	server_listener_lock();

	if (m_server_listener_handle != QSC_UNINITIALIZED_SOCKET)
	{
		temporary.connection = m_server_listener_handle;
		temporary.connection_status = qsc_socket_state_connected;
		(void)qsc_socket_shut_down(&temporary,
			qsc_socket_shut_down_flag_both);
		(void)qsc_socket_close_socket(&temporary);
		m_server_listener_handle = QSC_UNINITIALIZED_SOCKET;
		m_server_listener_released = true;
	}

	server_listener_unlock();
}

static void server_listener_finish(qsc_socket* source)
{
	server_listener_lock();

	if (source != NULL)
	{
		if (m_server_listener_released == false &&
			source->connection != QSC_UNINITIALIZED_SOCKET)
		{
			(void)qsc_socket_close_socket(source);
		}
		else
		{
			source->connection = QSC_UNINITIALIZED_SOCKET;
			source->connection_status = qsc_socket_state_none;
		}
	}

	m_server_listener_handle = QSC_UNINITIALIZED_SOCKET;
	m_server_listener_released = false;
	server_listener_unlock();
}

static void server_state_initialize(qstp_kex_server_state* kss, const server_receiver_state* prcv)
{
	qsc_memutils_copy(kss->schash, prcv->kset->schash, QSTP_CERTIFICATE_HASH_SIZE);
	qsc_memutils_copy(kss->serial, prcv->kset->serial, QSTP_CERTIFICATE_SERIAL_SIZE);
	qsc_memutils_copy(kss->sigkey, prcv->kset->sigkey, QSTP_ASYMMETRIC_SIGNING_KEY_SIZE);
	qsc_memutils_copy(kss->verkey, prcv->kset->verkey, QSTP_ASYMMETRIC_VERIFICATION_KEY_SIZE);
	kss->prikey = NULL;
	kss->pubkey = NULL;
	kss->expiration = prcv->kset->expiration.to;
}

static void server_close_connections(void)
{
	size_t clen;

	clen = qstp_connections_size();

	for (size_t i = 0U; i < clen; ++i)
	{
		qstp_connection_state* cns;

		cns = qstp_connections_index(i);

		if (cns != NULL && qstp_connections_active(i) == true)
		{
			if (qsc_socket_is_connected(&cns->target) == true)
			{
				/* Wake the receiver thread; it owns final socket closure and slot release. */
				(void)qsc_socket_shut_down(&cns->target, qsc_socket_shut_down_flag_both);
			}
		}
	}
}

static void server_dispose_connections(void)
{
	size_t clen;

	clen = qstp_connections_size();

	while (qstp_connections_available() != clen)
	{
		qsc_async_thread_sleep(QSTP_SERVER_SHUTDOWN_INTERVAL);
	}

	qstp_connections_dispose();
}

static void server_receive_loop(void* prcv)
{
	QSTP_ASSERT(prcv != NULL);

	qstp_network_packet pkt = { 0 };
	char cadd[QSC_SOCKET_ADDRESS_MAX_SIZE] = { 0 };
	qstp_kex_server_state* pkss;
	server_receiver_state* pprcv;
	uint8_t* rbuf;
	size_t mlen;
	size_t plen;
	size_t slen;
	uint32_t cid;
	qstp_errors qerr;

	pprcv = (server_receiver_state*)prcv;
	cid = pprcv->pcns->cid;
	qsc_memutils_copy(cadd, (const char*)pprcv->pcns->target.address, sizeof(cadd));
	pkss = (qstp_kex_server_state*)qsc_memutils_malloc(sizeof(qstp_kex_server_state));

	if (pkss != NULL)
	{
		server_state_initialize(pkss, pprcv);
		qerr = qstp_kex_server_key_exchange(pkss, pprcv->pcns);
		qsc_memutils_alloc_free(pkss);
		pkss = NULL;

		if (qerr == qstp_error_none)
		{
			rbuf = (uint8_t*)qsc_memutils_malloc(QSTP_PACKET_HEADER_SIZE);

			if (rbuf != NULL)
			{
				while (pprcv->pcns->target.connection_status == qsc_socket_state_connected)
				{
					mlen = 0U;
					slen = 0U;

					qsc_socket_set_last_error(qsc_socket_exception_success);
					plen = qsc_socket_peek(&pprcv->pcns->target, rbuf, QSTP_PACKET_HEADER_SIZE);

					if (plen == QSTP_PACKET_HEADER_SIZE)
					{
						qstp_packet_header_deserialize(rbuf, &pkt);

						if (pkt.msglen > QSTP_MACTAG_SIZE && pkt.msglen <= QSTP_PACKET_MESSAGE_MAX)
						{
							uint8_t* rtmp;

							plen = pkt.msglen + QSTP_PACKET_HEADER_SIZE;
							rtmp = (uint8_t*)qsc_memutils_realloc(rbuf, plen);

							if (rtmp != NULL)
							{
								rbuf = rtmp;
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
												pprcv->receive_callback(pprcv->pcns, (char*)mstr, mlen);
												qsc_memutils_secure_erase(mstr, mlen);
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
										if (server_symmetric_ratchet_response(pprcv->pcns, &pkt) == false)
										{
											qstp_log_write(qstp_messages_symmetric_ratchet, cadd);
											break;
										}
									}
									else if (pkt.flag == qstp_flag_error_condition)
									{
										/* anti-dos: break on error message is conditional
										   on succesful authentication/decryption */
										if (qstp_decrypt_error_message(&qerr, pprcv->pcns, rbuf) == true)
										{
											qstp_log_system_error(qerr);
											break;
										}
									}
									else
									{
										/* unknown message type, we fail out of caution */
										qstp_log_write(qstp_messages_receive_fail, cadd);
										break;
									}
								}
								else if (mlen != 0U)
								{
									/* A short positive receive has consumed part of the frame and cannot be recovered safely. */
									break;
								}
								else
								{
									qsc_socket_exceptions err = qsc_socket_get_last_error();

									if (err != qsc_socket_exception_success)
									{
										qstp_log_error(qstp_messages_receive_fail, err, cadd);

										if (qstp_socket_error_is_fatal(err) == true)
										{
											qstp_log_write(qstp_messages_connection_fail, cadd);
											break;
										}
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
							/* message size exceeds maximum allowable */
							qstp_log_write(qstp_messages_invalid_request, cadd);
							break;
						}
					}
					else if (plen != 0U)
					{
						/* A partial TCP header remains queued by peek; yield until the remainder arrives. */
						qsc_async_thread_sleep(1U);
					}
					else
					{
						qsc_socket_exceptions serr;

						serr = qsc_socket_get_last_error();

						if (serr == qsc_socket_exception_success)
						{
							/* peer performed an orderly TCP close */
							break;
						}

						if (qstp_socket_error_is_fatal(serr) == true)
						{
							/* reset, timeout, dropped connection, shutdown, etc. */
							break;
						}
					}
				}

				qsc_memutils_alloc_free(rbuf);
			}
			else
			{
				/* close the connection on memory allocation failure */
				qstp_log_write(qstp_messages_allocate_fail, cadd);
			}

		}
		else
		{
			qstp_log_message(qstp_messages_kex_fail);
		}

		if (pprcv != NULL)
		{
			/* The KEX failure path can dispose the connection state and clear cid.
			   Restore the pool-owned identifier before callback and slot release. */
			pprcv->pcns->cid = cid;

			if (pprcv->disconnect_callback != NULL)
			{
				pprcv->disconnect_callback(pprcv->pcns);
			}

			if (qsc_socket_is_connected(&pprcv->pcns->target) == true)
			{
				qstp_connection_close(pprcv->pcns, qstp_error_none, false);
			}

			qstp_connections_reset(cid);
			qsc_memutils_alloc_free(pprcv);
			pprcv = NULL;
		}
	}
	else
	{
		qstp_log_message(qstp_messages_allocate_fail);

		if (pprcv->disconnect_callback != NULL)
		{
			pprcv->disconnect_callback(pprcv->pcns);
		}

		(void)qsc_socket_shut_down(&pprcv->pcns->target, qsc_socket_shut_down_flag_both);

		(void)qsc_socket_close_socket(&pprcv->pcns->target);

		qstp_connections_reset(cid);

		qsc_memutils_alloc_free(pprcv);
		pprcv = NULL;
	}
}

static qstp_errors server_start(const qstp_server_signature_key* kset,
	qsc_socket* source,
	qstp_server_admission_callback admission_callback,
	void (*receive_callback)(qstp_connection_state*, const char*, size_t),
	void (*disconnect_callback)(qstp_connection_state*),
	qstp_server_ready_callback ready_callback, void* ready_context)
{
	QSTP_ASSERT(kset != NULL);
	QSTP_ASSERT(source != NULL);
	QSTP_ASSERT(receive_callback != NULL);

	qsc_socket_exceptions res;
	qstp_errors qerr;

	qerr = qstp_error_none;

	qsc_async_atomic_bool_store(&m_server_pause, false);
	qsc_async_atomic_bool_store(&m_server_run, true);

	qstp_logger_initialize(NULL);

	if (qstp_connections_initialize(QSTP_CONNECTIONS_MAX) == true)
	{
		if (ready_callback != NULL)
		{
			ready_callback(ready_context, source);
		}

		while (qsc_async_atomic_bool_load(&m_server_run) == true)
		{
			qsc_socket target;
			qstp_connection_state* cns;
			bool admitted;

			qsc_memutils_clear(&target, sizeof(target));
			qsc_socket_server_initialize(&target);
			res = qsc_socket_accept(source, &target);

			if (res == qsc_socket_exception_success)
			{
				admitted = (admission_callback == NULL || admission_callback(&target) == true);

				if (admitted == true)
				{
					cns = qstp_connections_next();

					if (cns != NULL)
					{
						server_receiver_state* prcv;

						cns->target = target;
						cns->target.connection_status = qsc_socket_state_connected;
						prcv = (server_receiver_state*)qsc_memutils_malloc(sizeof(server_receiver_state));

						if (prcv != NULL)
						{
							qsc_thread trcv;

							prcv->pcns = cns;
							prcv->kset = kset;
							prcv->disconnect_callback = disconnect_callback;
							prcv->receive_callback = receive_callback;

							trcv = qsc_async_thread_create(&server_receive_loop, prcv);

							if (trcv == 0)
							{
								(void)qsc_socket_shut_down(&cns->target, qsc_socket_shut_down_flag_both);
								(void)qsc_socket_close_socket(&cns->target);
								qstp_connections_reset(cns->cid);
								qsc_memutils_alloc_free(prcv);
								qerr = qstp_error_memory_allocation;
								qstp_log_message(qstp_messages_allocate_fail);
							}
							else
							{
								qstp_log_write(qstp_messages_connect_success, (const char*)cns->target.address);
							}
						}
						else
						{
							if (disconnect_callback != NULL)
							{
								disconnect_callback(cns);
							}

							(void)qsc_socket_shut_down(&cns->target, qsc_socket_shut_down_flag_both);
							(void)qsc_socket_close_socket(&cns->target);
							qstp_connections_reset(cns->cid);
							qerr = qstp_error_memory_allocation;
							qstp_log_message(qstp_messages_sockalloc_fail);
						}
					}
					else
					{
						(void)qsc_socket_shut_down(&target, qsc_socket_shut_down_flag_both);
						(void)qsc_socket_close_socket(&target);
						qerr = qstp_error_hosts_exceeded;
						qstp_log_message(qstp_messages_queue_empty);
					}
				}
				else
				{
					(void)qsc_socket_shut_down(&target, qsc_socket_shut_down_flag_both);
					(void)qsc_socket_close_socket(&target);
				}
			}
			else if (qsc_async_atomic_bool_load(&m_server_run) == true)
			{
				qerr = qstp_error_accept_fail;
				qstp_log_message(qstp_messages_accept_fail);
			}

			while (qsc_async_atomic_bool_load(&m_server_pause) == true &&
				qsc_async_atomic_bool_load(&m_server_run) == true)
			{
				qsc_async_thread_sleep(QSTP_SERVER_PAUSE_INTERVAL);
			}
		}

		server_close_connections();
		server_dispose_connections();
	}
	else
	{
		qerr = qstp_error_memory_allocation;
		qstp_log_message(qstp_messages_allocate_fail);
	}

	return qerr;
}
/** \endcond */

bool qstp_server_expiration_check(const qstp_server_signature_key* kset)
{
	uint64_t ctime;

	ctime = qsc_timestamp_datetime_utc();

	return (ctime < kset->expiration.to);
}

/* Public Functions */

void qstp_server_certificate_print(const qstp_server_certificate* cert)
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

void qstp_server_key_generate(qstp_server_signature_key* kset, const char issuer[QSTP_CERTIFICATE_ISSUER_SIZE], uint32_t exp)
{
	QSTP_ASSERT(kset != NULL);
	QSTP_ASSERT(exp != 0U);

	if (kset != NULL && exp != 0U)
	{
		uint64_t period;

		period = (uint64_t)exp * 24U * 60U * 60U;

		if (period >= QSTP_CERTIFICATE_MINIMUM_PERIOD && period <= QSTP_CERTIFICATE_MAXIMUM_PERIOD)
		{
			qsc_acp_generate(kset->serial, QSTP_CERTIFICATE_SERIAL_SIZE);
			qsc_memutils_copy(kset->issuer, issuer, QSTP_CERTIFICATE_ISSUER_SIZE);
			kset->expiration.from = qsc_timestamp_datetime_utc();
			kset->expiration.to = kset->expiration.from + period;
			kset->algorithm = QSTP_CONFIGURATION_SET;
			kset->version = (uint8_t)QSTP_ACTIVE_VERSION;
			qstp_signature_generate_keypair(kset->verkey, kset->sigkey, &qsc_acp_generate);
		}
	}
}

void qstp_server_pause(void)
{
	qsc_async_atomic_bool_store(&m_server_pause, true);
}

void qstp_server_quit(qsc_socket* source)
{
	(void)source;
	qsc_async_atomic_bool_store(&m_server_run, false);
	server_listener_release();
}

void qstp_server_resume(void)
{
	qsc_async_atomic_bool_store(&m_server_pause, false);
}

qstp_errors qstp_server_start_ipv4(qsc_socket* source,
	const qsc_ipinfo_ipv4_address* address,
	uint16_t port,
	const qstp_server_signature_key* kset,
	qstp_server_admission_callback admission_callback,
	void (*receive_callback)(qstp_connection_state*, const char*, size_t),
	void (*disconnect_callback)(qstp_connection_state*))
{
	return qstp_server_start_ipv4_ex(source, address, port, kset,
		admission_callback, receive_callback, disconnect_callback, NULL, NULL);
}

qstp_errors qstp_server_start_ipv4_ex(qsc_socket* source,
	const qsc_ipinfo_ipv4_address* address,
	uint16_t port,
	const qstp_server_signature_key* kset,
	qstp_server_admission_callback admission_callback,
	void (*receive_callback)(qstp_connection_state*, const char*, size_t),
	void (*disconnect_callback)(qstp_connection_state*),
	qstp_server_ready_callback ready_callback, void* ready_context)
{
	QSTP_ASSERT(source != NULL);
	QSTP_ASSERT(address != NULL);
	QSTP_ASSERT(kset != NULL);
	QSTP_ASSERT(qsc_memutils_zeroed(kset->schash, QSTP_CERTIFICATE_HASH_SIZE) == false);
	QSTP_ASSERT(receive_callback != NULL);

	qsc_socket_exceptions res;
	qstp_errors qerr;

	qerr = qstp_error_invalid_input;

	if (source != NULL && address != NULL && port != 0U && kset != NULL &&
		qsc_memutils_zeroed(kset->schash, QSTP_CERTIFICATE_HASH_SIZE) == false &&
		receive_callback != NULL)
	{
		qsc_socket_server_initialize(source);
		res = qsc_socket_create(source, qsc_socket_address_family_ipv4,
			qsc_socket_transport_stream, qsc_socket_protocol_tcp);

		if (res == qsc_socket_exception_success)
		{
			res = qsc_socket_bind_ipv4(source, address, port);

			if (res == qsc_socket_exception_success)
			{
				res = qsc_socket_listen(source, QSC_SOCKET_SERVER_LISTEN_BACKLOG);

				if (res == qsc_socket_exception_success)
				{
					server_listener_publish(source);
					qerr = server_start(kset, source, admission_callback,
						receive_callback, disconnect_callback, ready_callback,
						ready_context);
				}
				else
				{
					qerr = qstp_error_listener_fail;
					qstp_log_message(qstp_messages_listener_fail);
				}
			}
			else
			{
				qerr = qstp_error_connection_failure;
				qstp_log_message(qstp_messages_bind_fail);
			}
		}
		else
		{
			qerr = qstp_error_connection_failure;
			qstp_log_message(qstp_messages_create_fail);
		}
	}
	else
	{
		qstp_log_message(qstp_messages_invalid_request);
	}

	server_listener_finish(source);
	qstp_logger_dispose();

	return qerr;
}

qstp_errors qstp_server_start_ipv6(qsc_socket* source,
	const qsc_ipinfo_ipv6_address* address,
	uint16_t port,
	const qstp_server_signature_key* kset,
	qstp_server_admission_callback admission_callback,
	void (*receive_callback)(qstp_connection_state*, const char*, size_t),
	void (*disconnect_callback)(qstp_connection_state*))
{
	return qstp_server_start_ipv6_ex(source, address, port, kset,
		admission_callback, receive_callback, disconnect_callback, NULL, NULL);
}

qstp_errors qstp_server_start_ipv6_ex(qsc_socket* source,
	const qsc_ipinfo_ipv6_address* address,
	uint16_t port,
	const qstp_server_signature_key* kset,
	qstp_server_admission_callback admission_callback,
	void (*receive_callback)(qstp_connection_state*, const char*, size_t),
	void (*disconnect_callback)(qstp_connection_state*),
	qstp_server_ready_callback ready_callback,
	void* ready_context)
{
	QSTP_ASSERT(source != NULL);
	QSTP_ASSERT(address != NULL);
	QSTP_ASSERT(kset != NULL);
	QSTP_ASSERT(qsc_memutils_zeroed(kset->schash, QSTP_CERTIFICATE_HASH_SIZE) == false);
	QSTP_ASSERT(receive_callback != NULL);

	qsc_socket_exceptions res;
	qstp_errors qerr;

	qerr = qstp_error_invalid_input;

	if (source != NULL && address != NULL && port != 0U && kset != NULL &&
		qsc_memutils_zeroed(kset->schash, QSTP_CERTIFICATE_HASH_SIZE) == false &&
		receive_callback != NULL)
	{
		qsc_socket_server_initialize(source);
		res = qsc_socket_create(source, qsc_socket_address_family_ipv6, qsc_socket_transport_stream, qsc_socket_protocol_tcp);

		if (res == qsc_socket_exception_success)
		{
			res = qsc_socket_bind_ipv6(source, address, port);

			if (res == qsc_socket_exception_success)
			{
				res = qsc_socket_listen(source, QSC_SOCKET_SERVER_LISTEN_BACKLOG);

				if (res == qsc_socket_exception_success)
				{
					server_listener_publish(source);
					qerr = server_start(kset, source, admission_callback, receive_callback, disconnect_callback, ready_callback, ready_context);
				}
				else
				{
					qerr = qstp_error_listener_fail;
					qstp_log_message(qstp_messages_listener_fail);
				}
			}
			else
			{
				qerr = qstp_error_connection_failure;
				qstp_log_message(qstp_messages_bind_fail);
			}
		}
		else
		{
			qerr = qstp_error_connection_failure;
			qstp_log_message(qstp_messages_create_fail);
		}
	}
	else
	{
		qstp_log_message(qstp_messages_invalid_request);
	}

	server_listener_finish(source);
	qstp_logger_dispose();

	return qerr;
}
