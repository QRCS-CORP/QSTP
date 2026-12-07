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

#include "server.h"
#include "client.h"
#include "connections.h"
#include "kex.h"
#include "logger.h"
#include "transport.h"
#include "acp.h"
#include "async.h"
#include "consoleutils.h"
#include "encoding.h"
#include "intutils.h"
#include "memutils.h"
#include "sha3.h"
#include "stringutils.h"
#include "timestamp.h"
#include "timerex.h"

/*! \brief Listener-owned registry protecting worker socket shutdown and final close. */
typedef struct server_worker_registry
{
	qsc_mutex mutex; /*!< Protects the descriptor registry and final socket closure. */
	socket_t sockets[QSTP_CONNECTIONS_MAX]; /*!< Live worker descriptors, invalid after close. */
} server_worker_registry;

/*! \brief Receiver context owned by a single worker after successful thread creation. */
typedef struct server_receiver_state
{
	qstp_connection_state* pcns; /*!< Borrowed reserved connection-pool slot. */
	const qstp_server_signature_key* kset; /*!< Borrowed key, valid until all workers join. */
	server_worker_registry* registry; /*!< Borrowed listener registry, valid until join. */
	uint64_t started; /*!< Admission stopwatch shared by all handshake reads and writes. */
	bool handshake; /*!< True until the worker completes key exchange. */
	qstp_server_admission_budget_callback budget_callback; /*!< Optional absolute admission budget. */
	void (*receive_callback)(qstp_connection_state*, const char*, size_t); /*!< Authenticated plaintext callback. */
	void (*disconnect_callback)(qstp_connection_state*); /*!< Optional terminal callback. */
} server_receiver_state;

/*! \brief Legacy server paused flag, accessed atomically. */
volatile bool m_server_pause = false;
/*! \brief Legacy server running flag, accessed atomically. */
volatile bool m_server_run = false;
/*! \brief Prevent concurrent initialization of the legacy singleton listener. */
static volatile bool m_server_active = false;
/*! \brief Process-lifetime admission generation, written by the exclusive listener owner. */
static uint32_t m_server_admission_generation = 0U;

/*! \brief Claim exclusive ownership of the legacy listener and pool.
 * \return True on success; false if another listener is active.
 */
static bool server_claim(void)
{
	bool res;

	res = qsc_async_atomic_bool_compare_exchange(&m_server_active, false, true);

	if (res == true)
	{
		qsc_async_atomic_bool_store(&m_server_pause, false);
		qsc_async_atomic_bool_store(&m_server_run, true);
	}

	return res;
}

/*! \brief Release the legacy singleton after all resources and workers are disposed. */
static void server_release(void)
{
	qsc_async_atomic_bool_store(&m_server_run, false);
	qsc_async_atomic_bool_store(&m_server_pause, false);
	qsc_async_atomic_bool_store(&m_server_active, false);
}

/*! \brief Populate the server's private handshake state.
 * \param kss: Writable handshake state.
 * \param prcv: Borrowed worker context.
 */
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

/*! \brief Wake every registered worker without closing its descriptor.
 * \param registry: Listener-owned registry, valid until all workers join.
 */
static void server_shutdown_workers(server_worker_registry* registry)
{
	qsc_socket target;

	qsc_socket_clear_socket(&target);
	qsc_async_mutex_lock(registry->mutex);

	for (size_t i = 0U; i < QSTP_CONNECTIONS_MAX; ++i)
	{
		if (registry->sockets[i] != QSC_UNINITIALIZED_SOCKET)
		{
			target.connection = registry->sockets[i];
			(void)qsc_socket_shut_down(&target, qsc_socket_shut_down_flag_both);
		}
	}

	qsc_async_mutex_unlock(registry->mutex);
}

/*! \brief Close an owned connection and release its registry entry and pool slot.
 * \param registry: Borrowed registry.
 * \param cns: Reserved pool slot, exclusively owned by this caller.
 * \param cid: Stable slot index.
 * \note No socket or cipher access is permitted after the slot is released.
 */
static void server_close_worker(server_worker_registry* registry, qstp_connection_state* cns, uint32_t cid)
{
	qsc_async_mutex_lock(registry->mutex);
	(void)qsc_socket_close_socket(&cns->target);
	registry->sockets[cid] = QSC_UNINITIALIZED_SOCKET;
	qsc_async_mutex_unlock(registry->mutex);
	qstp_connections_reset(cid);
}

/*! \brief Obtain remaining pre-authentication budget from the host.
 * \param context Borrowed owning worker context.
 * \return Remaining milliseconds, UINT32_MAX when no guard is supplied.
 */
static uint32_t server_admission_budget(void* context)
{
	server_receiver_state* state;
	uint32_t result;

	state = (server_receiver_state*)context;
	result = UINT32_MAX;

	if (state->budget_callback != NULL)
	{
		result = state->budget_callback(&state->pcns->target);

		if (result == UINT32_MAX)
		{
			state->budget_callback = NULL;
		}
	}

	return result;
}

/*! \brief Receive exact bytes while the legacy listener remains active.
 * \param context: Borrowed receiver state with the admission timestamp.
 * \param sock: Borrowed connected socket; only this worker receives.
 * \param output: Writable length-byte buffer.
 * \param length: Exact byte count.
 * \param progress: Receives actual bytes read, including on failure.
 * \return Socket status, including local listener cancellation.
 */
static qsc_socket_exceptions server_receive_exact(void* context, const qsc_socket* sock,
	uint8_t* output, size_t length, size_t* progress)
{
	server_receiver_state* state;

	state = (server_receiver_state*)context;
	return qstp_receive_exact_guarded(sock, output, length, progress, &m_server_run, true, state->handshake ? &state->started : NULL,
		state->budget_callback != NULL ? &server_admission_budget : NULL, state);
}

/*! \brief Send a handshake record within the remaining admission budget.
 * \param context: Borrowed receiver state with the admission timestamp.
 * \param sock: Borrowed connected socket; only this worker sends.
 * \param input: Readable length-byte buffer.
 * \param length: Exact byte count.
 * \param progress: Receives actual bytes sent, including on failure.
 * \return Socket status, including cancellation before transmission.
 * \note The listener requests socket shutdown for pending blocking sends;
 * the remaining total handshake budget bounds each socket write.
 */
static qsc_socket_exceptions server_send_exact(void* context, const qsc_socket* sock,
	const uint8_t* input, size_t length, size_t* progress)
{
	server_receiver_state* state;
	uint64_t elapsed;
	uint32_t remaining;
	uint32_t budget;
	size_t count;
	qsc_socket_exceptions err;

	state = (server_receiver_state*)context;
	*progress = 0U;

	while (*progress < length)
	{
		if (!qsc_async_atomic_bool_load(&m_server_run))
		{
			return qsc_socket_exception_blocking_cancelled;
		}

		elapsed = qsc_timerex_stopwatch_elapsed(state->started);

		if (state->started == UINT64_MAX || elapsed >= QSTP_KEX_TIMEOUT)
		{
			return qsc_socket_exception_circuit_timeout;
		}

		remaining = (uint32_t)(QSTP_KEX_TIMEOUT - elapsed);
		budget = server_admission_budget(state);

		if (budget == 0U)
		{
			return qsc_socket_exception_circuit_timeout;
		}

		if (budget < remaining)
		{
			remaining = budget;
		}

		err = qsc_socket_set_option(sock, qsc_socket_protocol_socket, qsc_socket_option_send_time_out, (int32_t)remaining);

		if (err != qsc_socket_exception_success)
		{
			return err;
		}

		count = qsc_socket_send(sock, input + *progress, length - *progress, qsc_socket_send_flag_none);

		if (count == 0U)
		{
			return qsc_socket_exception_not_connected;
		}

		*progress += count;
	}

	return qsc_timerex_stopwatch_elapsed(state->started) < QSTP_KEX_TIMEOUT && server_admission_budget(state) != 0U ? qsc_socket_exception_success : qsc_socket_exception_circuit_timeout;
}

/*! \brief Run one admitted connection until peer close, failure or listener shutdown.
 * \param prcv: Owned receiver context; released before worker exit.
 * \note Callbacks borrow the state and plaintext and must return promptly.
 */
static void server_receive_loop(void* prcv)
{
	qstp_network_packet pkt = { 0 };
	qstp_transport transport = { 0 };
	qstp_kex_server_state* pkss;
	qstp_session_handle* session;
	qsc_mutex cipher;
	server_receiver_state* pprcv;
	uint8_t* frame;
	uint8_t* plain;
	size_t capacity;
	size_t length;
	uint32_t cid;
	qstp_errors err;

	pprcv = (server_receiver_state*)prcv;
	transport.context = pprcv;
	transport.receive = &server_receive_exact;
	transport.send = &server_send_exact;
	cid = pprcv->pcns->cid;
	cipher = NULL;
	session = NULL;
	pkss = qsc_memutils_malloc(sizeof(qstp_kex_server_state));
	err = qstp_error_memory_allocation;

	if (pkss != NULL)
	{
		qsc_memutils_clear(pkss, sizeof(qstp_kex_server_state));
		server_state_initialize(pkss, pprcv);
		err = qstp_kex_server_key_exchange_interruptible(pkss, pprcv->pcns, &transport, &m_server_run);
		pprcv->handshake = false;
		qsc_memutils_secure_erase(pkss, sizeof(qstp_kex_server_state));
		qsc_memutils_alloc_free(pkss);

		if (err == qstp_error_none)
		{
			cipher = qsc_async_mutex_create();

			if (cipher != NULL)
			{
				session = qstp_session_attach(pprcv->pcns, cipher);
			}

			capacity = QSTP_PACKET_HEADER_SIZE + QSTP_PACKET_MESSAGE_MAX;
			frame = session != NULL ? qsc_memutils_malloc(capacity) : NULL;
			err = qstp_error_memory_allocation;

			if (frame != NULL)
			{
				err = qstp_error_none;

				while (qsc_async_atomic_bool_load(&m_server_run) == true && qstp_session_is_open(session))
				{
					err = qstp_receive_packet_transport(&pprcv->pcns->target, &pkt, frame, capacity, &transport);

					if (err != qstp_error_none || qsc_async_atomic_bool_load(&m_server_run) == false || !qstp_session_is_open(session))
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

						qsc_async_mutex_lock(cipher);
						err = qstp_decrypt_packet(pprcv->pcns, plain, &length, &pkt);
						qsc_async_mutex_unlock(cipher);

						if (err == qstp_error_none && server_admission_budget(pprcv) == 0U)
						{
							err = qstp_error_receive_failure;
						}

						if (err == qstp_error_none)
						{
							pprcv->receive_callback(pprcv->pcns, (const char*)plain, length);

							if (pprcv->pcns->exflag != qstp_flag_session_established)
							{
								err = qstp_error_transmit_failure;
							}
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

						qsc_async_mutex_lock(cipher);
						valid = qstp_receive_symmetric_ratchet_request(pprcv->pcns, &pkt);
						qsc_async_mutex_unlock(cipher);

						if (!valid)
						{
							err = qstp_error_keychain_fail;
							break;
						}
					}
					else
					{
						bool valid;

						qsc_async_mutex_lock(cipher);
						valid = qstp_decrypt_error_message(&err, pprcv->pcns, frame);
						qsc_async_mutex_unlock(cipher);

						if (!valid)
						{
							err = qstp_error_authentication_failure;
						}

						break;
					}
				}

				qsc_memutils_alloc_free(frame);
			}
		}
	}

	if (err != qstp_error_none && qsc_async_atomic_bool_load(&m_server_run) == true)
	{
		(void)qstp_log_status(err, "Server connection");
	}

	if (session != NULL)
	{
		(void)qstp_session_detach(session, false);
	}

	if (pprcv->disconnect_callback != NULL)
	{
		pprcv->disconnect_callback(pprcv->pcns);
	}

	qstp_session_release(session);

	if (cipher != NULL)
	{
		(void)qsc_async_mutex_destroy(cipher);
	}

	server_close_worker(pprcv->registry, pprcv->pcns, cid);
	qsc_memutils_alloc_free(pprcv);
}

/*! \brief Own the legacy listener and join all admitted connection workers before returning.
 * \param kset: Borrowed server signing record.
 * \param source: Borrowed valid listener, closed only by the calling owner.
 * \param admission_callback: Optional pre-handshake admission callback.
 * \param budget_callback: Optional absolute admission budget callback.
 * \param receive_callback: Required authenticated plaintext callback.
 * \param disconnect_callback: Optional terminal callback for reserved connections.
 * \param ready_callback: Optional listener-ready callback.
 * \param ready_context: Borrowed caller context.
 * \return Listener-level status. Individual failed handshakes are logged.
 */
static qstp_errors server_start(const qstp_server_signature_key* kset,
	qsc_socket* source,
	qstp_server_admission_callback admission_callback,
	qstp_server_admission_budget_callback budget_callback,
	void (*receive_callback)(qstp_connection_state*, const char*, size_t),
	void (*disconnect_callback)(qstp_connection_state*),
	qstp_server_ready_callback ready_callback, void* ready_context)
{
	server_worker_registry registry;
	qsc_thread threads[QSTP_CONNECTIONS_MAX] = { 0 };
	qsc_socket_exceptions res;
	qstp_errors qerr;

	qerr = qstp_error_memory_allocation;
	registry.mutex = qsc_async_mutex_create();

	if (registry.mutex == NULL)
	{
		return qerr;
	}

	for (size_t i = 0U; i < QSTP_CONNECTIONS_MAX; ++i)
	{
		registry.sockets[i] = QSC_UNINITIALIZED_SOCKET;
	}

	if (qstp_connections_initialize(QSTP_CONNECTIONS_MAX) == true)
	{
		qerr = qstp_error_none;

		if (ready_callback != NULL && qsc_async_atomic_bool_load(&m_server_run) == true)
		{
			ready_callback(ready_context, source);
		}

		while (qsc_async_atomic_bool_load(&m_server_run) == true)
		{
			qsc_socket target;
			qstp_connection_state* cns;
			server_receiver_state* prcv;
			uint32_t cid;

			if (qsc_async_atomic_bool_load(&m_server_pause) == true)
			{
				qsc_async_thread_sleep(QSTP_SERVER_PAUSE_INTERVAL);
				continue;
			}

			res = qstp_socket_wait_read(source, QSTP_SERVER_PAUSE_INTERVAL);

			if (res == qsc_socket_exception_would_block || res == qsc_socket_exception_blocking_cancelled)
			{
				continue;
			}

			if (qsc_async_atomic_bool_load(&m_server_run) == false)
			{
				break;
			}

			if (res != qsc_socket_exception_success)
			{
				qerr = qstp_error_listener_fail;
				qstp_log_error(qstp_messages_listener_fail, res, "");
				break;
			}

			if (qsc_async_atomic_bool_load(&m_server_pause) == true)
			{
				continue;
			}

			qsc_socket_clear_socket(&target);
			res = qsc_socket_accept(source, &target);

			if (res != qsc_socket_exception_success)
			{
				if (res == qsc_socket_exception_blocking_cancelled || res == qsc_socket_exception_would_block)
				{
					continue;
				}

				qerr = qstp_error_accept_fail;
				qstp_log_error(qstp_messages_accept_fail, res, "");
				break;
			}

			if (qsc_socket_set_blocking(&target, true) != qsc_socket_exception_success ||
				qsc_async_atomic_bool_load(&m_server_run) == false || m_server_admission_generation == UINT32_MAX)
			{
				(void)qsc_socket_close_socket(&target);
				continue;
			}

			cns = qstp_connections_next();

			if (cns == NULL)
			{
				(void)qsc_socket_close_socket(&target);
				qstp_log_message(qstp_messages_queue_empty);
				continue;
			}

			cid = cns->cid;

			/* A reset slot can be reused only after its preceding thread has returned. */
			if (threads[cid] != (qsc_thread)0)
			{
				qsc_async_thread_wait(threads[cid]);
				threads[cid] = (qsc_thread)0;
			}

			target.instance = ++m_server_admission_generation;

			if (admission_callback != NULL && admission_callback(&target) == false)
			{
				(void)qsc_socket_close_socket(&target);
				qstp_connections_reset(cid);
				continue;
			}

			cns->target = target;
			cns->target.connection_status = qsc_socket_state_connected;
			qsc_async_mutex_lock(registry.mutex);
			registry.sockets[cid] = target.connection;
			qsc_async_mutex_unlock(registry.mutex);
			prcv = qsc_memutils_malloc(sizeof(server_receiver_state));

			if (prcv != NULL && qsc_async_atomic_bool_load(&m_server_run) == true)
			{
				prcv->pcns = cns;
				prcv->kset = kset;
				prcv->registry = &registry;
				prcv->started = qsc_timerex_stopwatch_start();
				prcv->handshake = true;
				prcv->budget_callback = budget_callback;
				prcv->disconnect_callback = disconnect_callback;
				prcv->receive_callback = receive_callback;
				threads[cid] = qsc_async_thread_create(&server_receive_loop, prcv);
			}

			if (threads[cid] != (qsc_thread)0)
			{
				/* The worker may already have released cns; log the local address copy. */
				qstp_log_write(qstp_messages_connect_success, (const char*)target.address);
			}
			else
			{
				if (disconnect_callback != NULL)
				{
					disconnect_callback(cns);
				}

				server_close_worker(&registry, cns, cid);

				if (prcv != NULL)
				{
					qsc_memutils_alloc_free(prcv);
				}

				qstp_log_message(qstp_messages_allocate_fail);
			}
		}

		qsc_async_atomic_bool_store(&m_server_run, false);
		server_shutdown_workers(&registry);

		for (size_t i = 0U; i < QSTP_CONNECTIONS_MAX; ++i)
		{
			if (threads[i] != (qsc_thread)0)
			{
				qsc_async_thread_wait(threads[i]);
			}
		}

		qstp_connections_dispose();
	}
	else
	{
		qstp_log_message(qstp_messages_allocate_fail);
	}

	(void)qsc_async_mutex_destroy(registry.mutex);

	return qerr;
}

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

/*! \brief Generate a native server key, returning a precise local status.
 * \param kset: Caller-owned output; cleared on failure.
 * \param issuer: Borrowed QSTP_CERTIFICATE_ISSUER_SIZE-byte issuer field.
 * \param exp: Validity in days.
 * \return QSTP status; no partial private key survives failure.
 * \note Synchronous; the caller must exclusively own the output and inputs must not overlap it.
 */
qstp_errors qstp_server_key_generate_ex(qstp_server_signature_key* kset, const char issuer[QSTP_CERTIFICATE_ISSUER_SIZE], uint32_t exp)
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

void qstp_server_key_generate(qstp_server_signature_key* kset, const char issuer[QSTP_CERTIFICATE_ISSUER_SIZE], uint32_t exp)
{
	(void)qstp_server_key_generate_ex(kset, issuer, exp);
}

void qstp_server_pause(void)
{
	qsc_async_atomic_bool_store(&m_server_pause, true);
}

void qstp_server_quit(qsc_socket* source)
{
	(void)source;
	qsc_async_atomic_bool_store(&m_server_run, false);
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
	return qstp_server_start_ipv4_guarded(source, address, port, kset, admission_callback, NULL, receive_callback, disconnect_callback, ready_callback, ready_context);
}

qstp_errors qstp_server_start_ipv4_guarded(qsc_socket* source,
	const qsc_ipinfo_ipv4_address* address,
	uint16_t port,
	const qstp_server_signature_key* kset,
	qstp_server_admission_callback admission_callback,
	qstp_server_admission_budget_callback budget_callback,
	void (*receive_callback)(qstp_connection_state*, const char*, size_t),
	void (*disconnect_callback)(qstp_connection_state*),
	qstp_server_ready_callback ready_callback, void* ready_context)
{
	QSTP_ASSERT(source != NULL);
	QSTP_ASSERT(address != NULL);
	QSTP_ASSERT(kset != NULL);
	QSTP_ASSERT(kset == NULL || qsc_memutils_zeroed(kset->schash, QSTP_CERTIFICATE_HASH_SIZE) == false);
	QSTP_ASSERT(receive_callback != NULL);

	qsc_socket_exceptions res;
	qstp_errors qerr;
	bool logactive;
	bool socketsactive;

	qerr = qstp_error_invalid_input;
	socketsactive = false;

	if (source == NULL || address == NULL || port == 0U || kset == NULL ||
		qsc_memutils_zeroed(kset->schash, QSTP_CERTIFICATE_HASH_SIZE) == true || receive_callback == NULL)
	{
		return qerr;
	}

	if (server_claim() == false)
	{
		return qstp_error_listener_fail;
	}

	logactive = qstp_logger_initialize_ex(NULL);

	qsc_socket_clear_socket(source);
	socketsactive = qsc_socket_start_sockets();

	if (socketsactive == true)
	{
		res = qsc_socket_create(source, qsc_socket_address_family_ipv4,
			qsc_socket_transport_stream, qsc_socket_protocol_tcp);

		if (res == qsc_socket_exception_success)
		{
#if defined(QSC_SYSTEM_OS_POSIX)
			res = qsc_socket_set_option(source, qsc_socket_protocol_socket, qsc_socket_option_reuse_address, 1);
#else
			int32_t exclusive;

			exclusive = 1;
			res = (qsc_socket_exceptions)setsockopt(source->connection, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char*)&exclusive, sizeof(exclusive));
#endif

			if (res == qsc_socket_exception_success)
			{
				res = qsc_socket_bind_ipv4(source, address, port);
			}

			if (res == qsc_socket_exception_success)
			{
				res = qsc_socket_listen(source, QSC_SOCKET_SERVER_LISTEN_BACKLOG);

				if (res == qsc_socket_exception_success)
				{
					res = qsc_socket_set_blocking(source, false);
				}

				if (res == qsc_socket_exception_success)
				{
					qerr = server_start(kset, source, admission_callback, budget_callback,
						receive_callback, disconnect_callback, ready_callback,
						ready_context);
				}
				else
				{
					qerr = qstp_error_listener_fail;
					qstp_log_error(qstp_messages_listener_fail, res, "");
				}
			}
			else
			{
				qerr = qstp_error_connection_failure;
				qstp_log_error(qstp_messages_bind_fail, res, "");
			}
		}
		else
		{
			qerr = qstp_error_connection_failure;
			qstp_log_error(qstp_messages_create_fail, res, "");
		}
	}
	else
	{
		qerr = qstp_error_connection_failure;
	}

	if (socketsactive == true)
	{
		(void)qsc_socket_close_socket(source);
		(void)qsc_socket_shut_down_sockets();
	}

	if (qerr != qstp_error_none)
	{
		(void)qstp_log_status(qerr, "Server listener");
	}

	if (logactive == true)
	{
		qstp_logger_dispose();
	}

	server_release();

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
	return qstp_server_start_ipv6_guarded(source, address, port, kset, admission_callback, NULL, receive_callback, disconnect_callback, ready_callback, ready_context);
}

qstp_errors qstp_server_start_ipv6_guarded(qsc_socket* source,
	const qsc_ipinfo_ipv6_address* address,
	uint16_t port,
	const qstp_server_signature_key* kset,
	qstp_server_admission_callback admission_callback,
	qstp_server_admission_budget_callback budget_callback,
	void (*receive_callback)(qstp_connection_state*, const char*, size_t),
	void (*disconnect_callback)(qstp_connection_state*),
	qstp_server_ready_callback ready_callback,
	void* ready_context)
{
	QSTP_ASSERT(source != NULL);
	QSTP_ASSERT(address != NULL);
	QSTP_ASSERT(kset != NULL);
	QSTP_ASSERT(kset == NULL || qsc_memutils_zeroed(kset->schash, QSTP_CERTIFICATE_HASH_SIZE) == false);
	QSTP_ASSERT(receive_callback != NULL);

	qsc_socket_exceptions res;
	qstp_errors qerr;
	bool logactive;
	bool socketsactive;

	qerr = qstp_error_invalid_input;
	socketsactive = false;

	if (source == NULL || address == NULL || port == 0U || kset == NULL ||
		qsc_memutils_zeroed(kset->schash, QSTP_CERTIFICATE_HASH_SIZE) == true || receive_callback == NULL)
	{
		return qerr;
	}

	if (server_claim() == false)
	{
		return qstp_error_listener_fail;
	}

	logactive = qstp_logger_initialize_ex(NULL);

	qsc_socket_clear_socket(source);
	socketsactive = qsc_socket_start_sockets();

	if (socketsactive == true)
	{
		res = qsc_socket_create(source, qsc_socket_address_family_ipv6, qsc_socket_transport_stream, qsc_socket_protocol_tcp);

		if (res == qsc_socket_exception_success)
		{
#if defined(QSC_SYSTEM_OS_POSIX)
			res = qsc_socket_set_option(source, qsc_socket_protocol_socket, qsc_socket_option_reuse_address, 1);
#else
			int32_t exclusive;

			exclusive = 1;
			res = (qsc_socket_exceptions)setsockopt(source->connection, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char*)&exclusive, sizeof(exclusive));
#endif

			if (res == qsc_socket_exception_success)
			{
				res = qsc_socket_bind_ipv6(source, address, port);
			}

			if (res == qsc_socket_exception_success)
			{
				res = qsc_socket_listen(source, QSC_SOCKET_SERVER_LISTEN_BACKLOG);

				if (res == qsc_socket_exception_success)
				{
					res = qsc_socket_set_blocking(source, false);
				}

				if (res == qsc_socket_exception_success)
				{
					qerr = server_start(kset, source, admission_callback, budget_callback, receive_callback, disconnect_callback, ready_callback, ready_context);
				}
				else
				{
					qerr = qstp_error_listener_fail;
					qstp_log_error(qstp_messages_listener_fail, res, "");
				}
			}
			else
			{
				qerr = qstp_error_connection_failure;
				qstp_log_error(qstp_messages_bind_fail, res, "");
			}
		}
		else
		{
			qerr = qstp_error_connection_failure;
			qstp_log_error(qstp_messages_create_fail, res, "");
		}
	}
	else
	{
		qerr = qstp_error_connection_failure;
	}

	if (socketsactive == true)
	{
		(void)qsc_socket_close_socket(source);
		(void)qsc_socket_shut_down_sockets();
	}

	if (qerr != qstp_error_none)
	{
		(void)qstp_log_status(qerr, "Server listener");
	}

	if (logactive == true)
	{
		qstp_logger_dispose();
	}

	server_release();

	return qerr;
}
