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
#include "qstp.h"
#include "client.h"
#include "connections.h"
#include "root.h"
#include "server.h"
#include "async.h"
#include "memutils.h"
#include "timerex.h"
#include <stdio.h>
#include <stdlib.h>

#if defined(QSC_SYSTEM_OS_WINDOWS)
#	include <WinSock2.h>
#	include <WS2tcpip.h>
#else
#	include <arpa/inet.h>
#endif

/*! \brief A bounded wait for test synchronization, in milliseconds. */
#define TEST_WAIT_MS 5000
/*! \brief Maximum total duration of the legacy lifecycle test, in milliseconds. */
#define TEST_LEGACY_TIMEOUT_MS 180000U
/*! \brief Local listener address. */
static const qsc_ipinfo_ipv4_address TEST_LOOPBACK = { { 127U, 0U, 0U, 1U } };
/*! \brief Binary echo fixture, intentionally containing NUL. */
static const uint8_t TEST_MESSAGE[4U] = { 0x41U, 0U, 0x42U, 0xFFU };

/*! \brief A raw connected socket pair, owned by one test. */
typedef struct test_pair
{
	qsc_socket sender; /*!< Writing endpoint. */
	qsc_socket receiver; /*!< Reading endpoint. */
} test_pair;

/*! \brief Borrowed inputs for a fragmented record writer thread. */
typedef struct test_writer
{
	qsc_socket* sock; /*!< Borrowed writing socket. */
	const uint8_t* frame; /*!< Borrowed record bytes. */
	size_t length; /*!< Record size. */
	bool success; /*!< Result, inspected only after thread join. */
} test_writer;

/*! \brief Legacy listener test context, valid until its thread joins. */
typedef struct test_listener
{
	qsc_socket source; /*!< Listener-owned socket. */
	const qstp_server_signature_key* key; /*!< Borrowed native private key. */
	uint16_t port; /*!< Requested nonzero loopback port. */
	volatile bool ready; /*!< Atomic listener-ready indication. */
	volatile bool done; /*!< Atomic completion indication. */
	qstp_errors status; /*!< Listener result, read after join. */
} test_listener;

/*! \brief Counts admitted TCP connections in the current legacy test. */
static volatile int32_t m_admitted = 0;
/*! \brief Counts completed connections; atomically updated by workers. */
static volatile int32_t m_disconnected = 0;
/*! \brief Records whether a legacy client received its expected binary echo. */
static volatile bool m_client_received = false;
/*! \brief Records transmission of the deliberately incomplete response. */
static volatile bool m_partial_sent = false;
/*! \brief Calling-thread timestamp immediately before requesting legacy close. */
static uint64_t m_client_close_start = 0U;
/*! \brief Records any callback-level failure. */
static volatile bool m_callback_failed = false;
/*! \brief Requests watchdog exit after all lifecycle test work is finished. */
static volatile bool m_legacy_watchdog_stop = false;

/*! \brief Fail a lifecycle test that exceeds its total execution limit.
 * \param input: Unused thread argument.
 * \note The test process must not return with unjoined workers borrowing its
 * stack state. Only a timeout causes failure output and process termination.
 */
static void test_legacy_watchdog(void* input)
{
	uint64_t start;

	(void)input;
	start = qsc_timerex_stopwatch_start();

	while (qsc_async_atomic_bool_load(&m_legacy_watchdog_stop) == false)
	{
		if (qsc_timerex_stopwatch_elapsed(start) >= TEST_LEGACY_TIMEOUT_MS)
		{
			if (qsc_async_atomic_bool_load(&m_legacy_watchdog_stop) == false)
			{
				fprintf(stderr, "[FAIL] 01.04.998  Legacy lifecycle exceeded %u ms.\n", (unsigned int)TEST_LEGACY_TIMEOUT_MS);
				(void)fflush(stderr);
				_Exit(EXIT_FAILURE);
			}

			break;
		}

		qsc_async_thread_sleep(100U);
	}
}

/*! \brief Report an assertion failure with its test operation.
 * \param operation: Description of the operation.
 * \param condition: Required condition.
 * \return Condition.
 */
static bool test_check(const char* operation, bool condition)
{
	if (condition == false)
	{
		printf("  [DIAG] %s\n", operation);
		(void)fflush(stdout);
	}

	return condition;
}

/*! \brief Check a returned protocol status.
 * \param operation: Test operation.
 * \param actual: Observed status.
 * \param expected: Required status.
 * \return True on equality.
 */
static bool test_status(const char* operation, int32_t actual, int32_t expected)
{
	if (actual != expected)
	{
		printf("  [DIAG] %s: got %d, expected %d\n", operation, (int)actual, (int)expected);
		(void)fflush(stdout);
		return false;
	}

	return true;
}

/*! \brief Reserve an OS-selected port on a temporary listening socket.
 * \param source: Receives the socket, owned by caller even on failure.
 * \return Bound port, or zero on failure.
 */
static uint16_t test_bind(qsc_socket* source)
{
	struct sockaddr_in local;
	socklen_t length;
	qsc_socket_exceptions status;
	uint16_t port;

	port = 0U;
	qsc_socket_clear_socket(source);
	status = qsc_socket_create(source, qsc_socket_address_family_ipv4, qsc_socket_transport_stream, qsc_socket_protocol_tcp);

	if (status == qsc_socket_exception_success)
	{
		status = qsc_socket_bind_ipv4(source, &TEST_LOOPBACK, 0U);
	}

	if (status == qsc_socket_exception_success)
	{
		status = qsc_socket_listen(source, 8);
	}

	if (status == qsc_socket_exception_success)
	{
		qsc_memutils_clear(&local, sizeof(local));
		length = (socklen_t)sizeof(local);

		if (getsockname(source->connection, (struct sockaddr*)&local, &length) == 0)
		{
			port = ntohs(local.sin_port);
		}
		else
		{
			status = qsc_socket_get_last_error();
		}
	}

	if (port == 0U)
	{
		printf("  [DIAG] reserve loopback port, socket status %d\n", (int)status);
		(void)fflush(stdout);
	}

	return port;
}

/*! \brief Connect a raw TCP test peer.
 * \param sock: Receives owned socket or invalid descriptor on failure.
 * \param port: Listener port.
 * \return True on success.
 */
static bool test_connect(qsc_socket* sock, uint16_t port)
{
	qsc_socket_exceptions status;

	qsc_socket_clear_socket(sock);
	status = qsc_socket_create(sock, qsc_socket_address_family_ipv4, qsc_socket_transport_stream, qsc_socket_protocol_tcp);

	if (status != qsc_socket_exception_success)
	{
		printf("  [DIAG] create raw peer, socket status %d\n", (int)status);
		(void)fflush(stdout);
		return false;
	}

	status = qsc_socket_connect_ipv4(sock, &TEST_LOOPBACK, port);

	if (status != qsc_socket_exception_success || qstp_set_network_timeout(sock, TEST_WAIT_MS) != qstp_error_none)
	{
		if (status == qsc_socket_exception_success)
		{
			status = qsc_socket_get_last_error();
		}

		printf("  [DIAG] connect/configure raw peer on port %u, socket status %d\n", (unsigned int)port, (int)status);
		(void)fflush(stdout);
		(void)qsc_socket_close_socket(sock);
		return false;
	}

	return true;
}

/*! \brief Open a local TCP pair with finite test receive timeout.
 * \param pair: Receives both sockets on success; initially invalid on failure.
 * \return True on success.
 */
static bool test_pair_open(test_pair* pair)
{
	qsc_socket source;
	uint16_t port;
	bool res;

	qsc_socket_clear_socket(&pair->sender);
	qsc_socket_clear_socket(&pair->receiver);
	port = test_bind(&source);
	res = port != 0U && test_connect(&pair->sender, port) &&
		qsc_socket_accept(&source, &pair->receiver) == qsc_socket_exception_success &&
		qstp_set_network_timeout(&pair->receiver, TEST_WAIT_MS) == qstp_error_none;

	(void)qsc_socket_close_socket(&source);

	return res;
}

/*! \brief Close both pair endpoints; invalid descriptors are ignored.
 * \param pair: Owned TCP pair.
 */
static void test_pair_close(test_pair* pair)
{
	(void)qsc_socket_close_socket(&pair->sender);
	(void)qsc_socket_close_socket(&pair->receiver);
}

/*! \brief Populate a test record header and synthetic ciphertext.
 * \param frame: Writable header plus MAC and four payload bytes.
 * \param length: Declared payload length.
 */
static void test_frame_create(uint8_t* frame, uint32_t length)
{
	qstp_network_packet pkt = { 0 };

	qstp_header_create(&pkt, qstp_flag_encrypted_message, 1U, length);
	qstp_packet_header_serialize(&pkt, frame);
}

/*! \brief Send a record using separate one-to-three-byte stream writes.
 * \param input: Borrowed writer context, exclusively accessed by this thread until join.
 */
static void test_fragment_writer(void* input)
{
	test_writer* writer;
	size_t chunk;

	writer = (test_writer*)input;
	writer->success = true;

	for (size_t i = 0U; i < writer->length; i += chunk)
	{
		chunk = writer->length - i < 3U ? writer->length - i : 3U;

		if (qsc_socket_send_all(writer->sock, writer->frame + i, chunk, qsc_socket_send_flag_none) != chunk)
		{
			writer->success = false;
			break;
		}

		qsc_async_thread_sleep(1U);
	}
}

/*! \brief Verify bounded reception of a deliberately fragmented frame.
 * \return True on success.
 */
static bool test_fragmented_record(void)
{
	test_pair pair;
	test_writer writer;
	qstp_network_packet pkt = { 0 };
	qsc_thread thread;
	uint8_t frame[QSTP_PACKET_HEADER_SIZE + QSTP_MACTAG_SIZE + 4U] = { 0 };
	uint8_t output[sizeof(frame)] = { 0 };
	bool res;

	res = test_check("open fragmented record sockets", test_pair_open(&pair));

	if (res == true)
	{
		test_frame_create(frame, QSTP_MACTAG_SIZE + 4U);
		writer.sock = &pair.sender;
		writer.frame = frame;
		writer.length = sizeof(frame);
		writer.success = false;
		thread = qsc_async_thread_create(&test_fragment_writer, &writer);
		res = test_check("start fragmented writer", thread != (qsc_thread)0);

		if (res == true)
		{
			res = test_status("read complete fragmented record", qstp_receive_packet(&pair.receiver, &pkt, output, sizeof(output)), qstp_error_none);
			qsc_async_thread_wait(thread);
			res = test_check("fragmented writer and payload pointer", writer.success && pkt.pmessage == output + QSTP_PACKET_HEADER_SIZE) && res;
			res = test_check("fragmented frame bytes", qsc_memutils_are_equal(frame, output, sizeof(frame))) && res;
		}
	}

	test_pair_close(&pair);

	return res;
}

/*! \brief Exercise a malformed or incomplete record via a raw TCP peer.
 * \param declared: Header-declared payload byte count.
 * \param sent: Number of bytes to send before half-closing the stream.
 * \param expected: Required receive status.
 * \return True on success; no payload pointer is exposed on failure.
 */
static bool test_record_failure(uint32_t declared, size_t sent, qstp_errors expected)
{
	test_pair pair;
	qstp_network_packet pkt = { 0 };
	uint8_t frame[QSTP_PACKET_HEADER_SIZE + QSTP_MACTAG_SIZE + 4U] = { 0 };
	uint8_t output[sizeof(frame)] = { 0 };
	bool res;

	res = test_check("open negative record sockets", test_pair_open(&pair));

	if (res == true)
	{
		test_frame_create(frame, declared);

		if (sent != 0U)
		{
			res = test_check("send negative record prefix", qsc_socket_send_all(&pair.sender, frame, sent, qsc_socket_send_flag_none) == sent);
		}

		(void)qsc_socket_shut_down(&pair.sender, qsc_socket_shut_down_flag_send);
		res = test_status("negative record result", qstp_receive_packet(&pair.receiver, &pkt, output, sizeof(output)), expected) && res;
		res = test_check("failed frame does not expose payload", pkt.pmessage == NULL && pkt.msglen == 0U) && res;
	}

	test_pair_close(&pair);

	return res;
}

/*! \brief Reject an oversized length before attempting a payload read.
 * \return True on success.
 */
static bool test_oversized_record(void)
{
	return test_record_failure(QSTP_PACKET_MESSAGE_MAX + 1U, QSTP_PACKET_HEADER_SIZE, qstp_error_invalid_request);
}

/*! \brief Reject a truncated header at TCP EOF.
 * \return True on success.
 */
static bool test_truncated_header(void)
{
	return test_record_failure(QSTP_MACTAG_SIZE + 4U, 3U, qstp_error_receive_failure);
}

/*! \brief Reject a truncated payload at TCP EOF.
 * \return True on success.
 */
static bool test_truncated_payload(void)
{
	return test_record_failure(QSTP_MACTAG_SIZE + 4U, QSTP_PACKET_HEADER_SIZE + 2U, qstp_error_receive_failure);
}

/*! \brief Distinguish transport EOF from an incomplete record.
 * \return True on success.
 */
static bool test_boundary_eof(void)
{
	return test_record_failure(QSTP_MACTAG_SIZE + 4U, 0U, qstp_error_channel_down);
}

/*! \brief Count an admitted socket.
 * \param source: Borrowed accepted socket, valid during this callback.
 * \return True unconditionally for test peers.
 */
static bool test_admit(const qsc_socket* source)
{
	(void)source;
	(void)qsc_async_atomic_int32_increment(&m_admitted);

	return true;
}

/*! \brief Count one terminal callback.
 * \param cns: Borrowed reserved connection, not retained.
 */
static void test_disconnect(qstp_connection_state* cns)
{
	(void)cns;
	(void)qsc_async_atomic_int32_increment(&m_disconnected);
}

/*! \brief Echo authenticated data or deliberately transmit an incomplete response.
 * \param cns: Borrowed current worker state.
 * \param message: Borrowed plaintext.
 * \param length: Exact plaintext length.
 */
static void test_echo(qstp_connection_state* cns, const char* message, size_t length)
{
	qstp_network_packet pkt = { 0 };
	uint8_t frame[QSTP_PACKET_HEADER_SIZE + QSTP_MACTAG_SIZE + sizeof(TEST_MESSAGE)] = { 0 };
	size_t count;
	bool res;

	pkt.pmessage = frame + QSTP_PACKET_HEADER_SIZE;
	res = false;

	if (length == 1U && message[0U] == 'P')
	{
		/* Test nonzero readiness followed by a receive idle timeout. */
		qstp_header_create(&pkt, qstp_flag_encrypted_message, cns->txseq + 1U, QSTP_MACTAG_SIZE + 1U);
		qstp_packet_header_serialize(&pkt, frame);
		count = QSTP_PACKET_HEADER_SIZE + 1U;
		res = qsc_socket_send_all(&cns->target, frame, count, qsc_socket_send_flag_none) == count;

		if (res == true)
		{
			qsc_async_atomic_bool_store(&m_partial_sent, true);
		}
	}
	else if (length == sizeof(TEST_MESSAGE) &&
		qstp_encrypt_packet(cns, &pkt, (const uint8_t*)message, length) == qstp_error_none)
	{
		qstp_packet_header_serialize(&pkt, frame);
		count = QSTP_PACKET_HEADER_SIZE + pkt.msglen;
		res = qsc_socket_send_all(&cns->target, frame, count, qsc_socket_send_flag_none) == count;
	}

	if (res == false)
	{
		qsc_async_atomic_bool_store(&m_callback_failed, true);
	}
}

/*! \brief Record successful listener readiness.
 * \param input: Borrowed listener test context.
 * \param source: Borrowed active listener.
 */
static void test_ready(void* input, qsc_socket* source)
{
	test_listener* ctx;

	ctx = (test_listener*)input;
	(void)source;
	qsc_async_atomic_bool_store(&ctx->ready, true);
}

/*! \brief Run the legacy listener in a joinable thread.
 * \param input: Borrowed listener test context.
 */
static void test_listener_run(void* input)
{
	test_listener* ctx;

	ctx = (test_listener*)input;
	ctx->status = qstp_server_start_ipv4_ex(&ctx->source, &TEST_LOOPBACK, ctx->port, ctx->key,
		&test_admit, &test_echo, &test_disconnect, &test_ready, ctx);
	qsc_async_atomic_bool_store(&ctx->done, true);
}

/*! \brief Wait for a counter to reach a required value.
 * \param count: Atomic counter.
 * \param expected: Minimum expected count.
 * \return True before the finite test wait expires.
 */
static bool test_wait_count(volatile int32_t* count, int32_t expected)
{
	for (size_t i = 0U; i < TEST_WAIT_MS / 10U; ++i)
	{
		if (qsc_async_atomic_int32_load(count) >= expected)
		{
			return true;
		}

		qsc_async_thread_sleep(10U);
	}

	return false;
}

/*! \brief Start a listener on an unused OS-selected port.
 * \param ctx: Writable context, owned until join.
 * \param key: Borrowed provisioned server key.
 * \param thread: Receives joinable worker handle, or zero.
 * \return True if listener signals ready.
 */
static bool test_start_listener(test_listener* ctx, const qstp_server_signature_key* key, qsc_thread* thread)
{
	qsc_socket sample;

	qsc_memutils_clear(ctx, sizeof(*ctx));
	ctx->key = key;
	ctx->port = test_bind(&sample);
	(void)qsc_socket_close_socket(&sample);
	*thread = (qsc_thread)0;

	if (ctx->port == 0U)
	{
		return false;
	}

	*thread = qsc_async_thread_create(&test_listener_run, ctx);

	if (*thread == (qsc_thread)0)
	{
		return false;
	}

	for (size_t i = 0U; i < TEST_WAIT_MS / 10U; ++i)
	{
		if (qsc_async_atomic_bool_load(&ctx->ready) == true)
		{
			return true;
		}

		if (qsc_async_atomic_bool_load(&ctx->done) == true)
		{
			printf("  [DIAG] listener exited before readiness, QSTP status %d\n", (int)ctx->status);
			(void)fflush(stdout);
			break;
		}

		qsc_async_thread_sleep(10U);
	}

	return false;
}

/*! \brief Stop a joinable listener without losing a stop request during startup.
 * \param ctx: Borrowed listener context, valid until the thread joins.
 * \param thread: Owned joinable listener thread handle.
 * \note The watchdog bounds this wait; never release a borrowed context
 * while the listener might still own it.
 */
static void test_stop_listener(test_listener* ctx, qsc_thread thread)
{
	while (qsc_async_atomic_bool_load(&ctx->ready) == false &&
		qsc_async_atomic_bool_load(&ctx->done) == false)
	{
		qsc_async_thread_sleep(10U);
	}

	if (qsc_async_atomic_bool_load(&ctx->done) == false)
	{
		qstp_server_quit(&ctx->source);
	}

	qsc_async_thread_wait(thread);
}

/*! \brief Send an invalid handshake header without its claimed payload.
 * \param sock: Connected raw test socket.
 * \return True on complete header transmission.
 */
static bool test_bad_kex_header(qsc_socket* sock)
{
	qstp_network_packet pkt = { 0 };
	uint8_t header[QSTP_PACKET_HEADER_SIZE] = { 0 };

	qstp_header_create(&pkt, qstp_flag_connect_request, 0U, UINT32_MAX);
	qstp_packet_header_serialize(&pkt, header);

	return qsc_socket_send_all(sock, header, sizeof(header), qsc_socket_send_flag_none) == sizeof(header);
}

/*! \brief Send a valid-length handshake header and withhold most of its payload.
 * \param sock: Borrowed connected raw test socket.
 * \return True on full transmission of the intentionally incomplete request.
 */
static bool test_partial_kex_request(qsc_socket* sock)
{
	qstp_network_packet pkt = { 0 };
	uint8_t frame[QSTP_PACKET_HEADER_SIZE + 1U] = { 0 };

	qstp_header_create(&pkt, qstp_flag_connect_request, 0U,
		QSTP_CERTIFICATE_SERIAL_SIZE + QSTP_PROTOCOL_SET_SIZE);
	qstp_packet_header_serialize(&pkt, frame);

	return qsc_socket_send_all(sock, frame, sizeof(frame), qsc_socket_send_flag_none) == sizeof(frame);
}

/*! \brief Read an untrusted handshake rejection within the test deadline.
 * \param sock: Connected raw socket.
 * \return True on a complete error record with the expected framing.
 */
static bool test_kex_rejection(qsc_socket* sock)
{
	qstp_network_packet pkt = { 0 };
	uint8_t record[QSTP_PACKET_HEADER_SIZE + QSTP_PACKET_ERROR_SIZE] = { 0 };
	bool res;

	res = qstp_socket_wait_read(sock, TEST_WAIT_MS) == qsc_socket_exception_success &&
		qsc_socket_receive_all(sock, record, sizeof(record), qsc_socket_receive_flag_none) == sizeof(record);

	if (res == true)
	{
		qstp_packet_header_deserialize(record, &pkt);
		res = pkt.flag == qstp_flag_error_condition && pkt.msglen == QSTP_PACKET_ERROR_SIZE;
	}

	return res;
}

/*! \brief Legacy client receiver callback, checking an exact binary echo.
 * \param cns: Borrowed connection.
 * \param message: Borrowed authenticated bytes.
 * \param length: Received length.
 */
static void test_client_receive(qstp_connection_state* cns, const char* message, size_t length)
{
	(void)cns;

	if (length == sizeof(TEST_MESSAGE) && qsc_memutils_are_equal((const uint8_t*)message, TEST_MESSAGE, sizeof(TEST_MESSAGE)))
	{
		qsc_async_atomic_bool_store(&m_client_received, true);
	}
	else
	{
		qsc_async_atomic_bool_store(&m_callback_failed, true);
	}
}

/*! \brief Legacy client sends once and returns to the owner after receiving its echo.
 * \param cns: Borrowed connection; never closes the socket.
 */
static void test_client_send(qstp_connection_state* cns)
{
	qstp_network_packet pkt = { 0 };
	uint8_t frame[QSTP_PACKET_HEADER_SIZE + QSTP_MACTAG_SIZE + sizeof(TEST_MESSAGE)] = { 0 };

	pkt.pmessage = frame + QSTP_PACKET_HEADER_SIZE;

	if (qstp_encrypt_packet(cns, &pkt, TEST_MESSAGE, sizeof(TEST_MESSAGE)) == qstp_error_none)
	{
		qstp_packet_header_serialize(&pkt, frame);

		if (qsc_socket_send_all(&cns->target, frame, sizeof(frame), qsc_socket_send_flag_none) == sizeof(frame))
		{
			for (size_t i = 0U; i < TEST_WAIT_MS / 10U; ++i)
			{
				if (qsc_async_atomic_bool_load(&m_client_received) == true)
				{
					return;
				}

				qsc_async_thread_sleep(10U);
			}
		}
	}

	qsc_async_atomic_bool_store(&m_callback_failed, true);
}

/*! \brief Request an incomplete server response, then return for local close.
 * \param cns: Borrowed established client connection on the calling thread.
 * \note The server deliberately sends a full header and only one payload byte.
 * Neither callback closes or changes the socket's blocking mode.
 */
static void test_client_send_partial(qstp_connection_state* cns)
{
	qstp_network_packet pkt = { 0 };
	uint8_t frame[QSTP_PACKET_HEADER_SIZE + QSTP_MACTAG_SIZE + 1U] = { 0 };
	uint8_t trigger[1U] = { 'P' };
	bool res;

	pkt.pmessage = frame + QSTP_PACKET_HEADER_SIZE;
	res = qstp_encrypt_packet(cns, &pkt, trigger, sizeof(trigger)) == qstp_error_none;

	if (res == true)
	{
		qstp_packet_header_serialize(&pkt, frame);
		res = qsc_socket_send_all(&cns->target, frame, sizeof(frame), qsc_socket_send_flag_none) == sizeof(frame);
	}

	if (res == true)
	{
		res = false;

		for (size_t i = 0U; i < TEST_WAIT_MS / 10U; ++i)
		{
			if (qsc_async_atomic_bool_load(&m_partial_sent) == true)
			{
				res = true;
				break;
			}

			qsc_async_thread_sleep(10U);
		}
	}

	if (res == true)
	{
		/* Allow the receiver to enter the incomplete payload read. */
		qsc_async_thread_sleep(500U);
	}
	else
	{
		qsc_async_atomic_bool_store(&m_callback_failed, true);
	}

	m_client_close_start = qsc_timerex_stopwatch_start();
}

/*! \brief Verify owner-directed legacy close while a peer withholds payload bytes.
 * \param root: Borrowed trusted native root certificate.
 * \param cert: Borrowed signed native server certificate.
 * \param port: Active loopback listener port.
 * \return True if the incomplete record is discarded, the worker joins promptly,
 * and the server disconnects without delivering unauthenticated plaintext.
 */
static bool test_legacy_partial_close(const qstp_root_certificate* root, const qstp_server_certificate* cert, uint16_t port)
{
	int32_t expected;
	bool res;

	expected = qsc_async_atomic_int32_load(&m_disconnected) + 1;
	qsc_async_atomic_bool_store(&m_partial_sent, false);
	qsc_async_atomic_bool_store(&m_client_received, false);
	m_client_close_start = UINT64_MAX;
	res = test_status("legacy partial-response local close", qstp_client_connect_ipv4(root, cert, &TEST_LOOPBACK, port,
		&test_client_send_partial, &test_client_receive), qstp_error_none);
	res = test_check("partial-response receiver joined promptly", m_client_close_start != UINT64_MAX &&
		qsc_timerex_stopwatch_elapsed(m_client_close_start) < TEST_WAIT_MS) && res;
	res = test_check("server transmitted incomplete payload", qsc_async_atomic_bool_load(&m_partial_sent)) && res;
	res = test_check("no unauthenticated partial response delivered", qsc_async_atomic_bool_load(&m_client_received) == false &&
		qsc_async_atomic_bool_load(&m_callback_failed) == false) && res;
	res = test_check("partial-response peer disconnected", test_wait_count(&m_disconnected, expected)) && res;
	qstp_test_print_result("01.04.006", "Legacy close during incomplete payload.", res);
	(void)fflush(stdout);

	return res;
}

/*! \brief Create matching root/server records without persisting secrets.
 * \param root: Writable root certificate.
 * \param cert: Writable signed server certificate.
 * \param key: Writable native server private record.
 * \return True on successful provisioning.
 */
static bool test_credentials(qstp_root_certificate* root, qstp_server_certificate* cert, qstp_server_signature_key* key)
{
	qstp_root_signature_key rkey = { 0 };
	char issuer[QSTP_CERTIFICATE_ISSUER_SIZE] = { "Transport test" };
	bool res;

	res = qstp_root_key_generate_ex(&rkey, issuer, 3U) == qstp_error_none &&
		qstp_root_certificate_extract_ex(root, &rkey) == qstp_error_none &&
		qstp_server_key_generate_ex(key, issuer, 2U) == qstp_error_none &&
		qstp_server_certificate_extract_ex(cert, key) == qstp_error_none &&
		qstp_server_root_certificate_sign_ex(cert, root, rkey.sigkey) == qstp_error_none;

	if (res == true)
	{
		qstp_server_root_certificate_hash(key->schash, root, cert);
	}

	qsc_memutils_secure_erase(&rkey, sizeof(rkey));

	return res;
}

/*! \brief Exercise live legacy callbacks, slot reuse, pause, failed KEX and shutdown.
 * \return True on success.
 */
static bool test_legacy_lifecycle_run(void)
{
	qstp_root_certificate root = { 0 };
	qstp_server_certificate cert = { 0 };
	qstp_server_signature_key key = { 0 };
	qsc_socket raw;
	qsc_socket duplicate;
	test_listener ctx;
	qsc_thread thread;
	uint64_t close_start;
	int32_t admitted;
	bool res;

	qsc_socket_clear_socket(&raw);
	qsc_socket_clear_socket(&duplicate);
	thread = (qsc_thread)0;
	qsc_async_atomic_int32_store(&m_admitted, 0);
	qsc_async_atomic_int32_store(&m_disconnected, 0);
	qsc_async_atomic_bool_store(&m_client_received, false);
	qsc_async_atomic_bool_store(&m_callback_failed, false);
	res = test_check("generate matching credentials", test_credentials(&root, &cert, &key));

	if (res == true)
	{
		res = test_check("start legacy listener", test_start_listener(&ctx, &key, &thread));
	}

	if (res == true)
	{
		res = test_status("reject concurrent singleton listener", qstp_server_start_ipv4(&duplicate, &TEST_LOOPBACK, ctx.port, &key, NULL, &test_echo, NULL), qstp_error_listener_fail);
		res = res && test_check("connect raw handshake peer", test_connect(&raw, ctx.port));
		res = res && test_check("send excessive KEX length", test_bad_kex_header(&raw));
		res = res && test_check("reject header without waiting for claimed body", test_kex_rejection(&raw));
		(void)qsc_socket_close_socket(&raw);
		res = res && test_check("failed KEX callback", test_wait_count(&m_disconnected, 1));

		qstp_server_pause();
		qsc_async_thread_sleep(2U * QSTP_SERVER_PAUSE_INTERVAL);
		res = res && test_check("connect while paused", test_connect(&raw, ctx.port));
		res = res && test_check("queue invalid header while paused", test_bad_kex_header(&raw));
		res = res && test_check("paused listener does not accept", qstp_socket_wait_read(&raw, 150) == qsc_socket_exception_would_block);
		qstp_server_resume();
		res = res && test_check("resumed listener rejects header", test_kex_rejection(&raw));
		(void)qsc_socket_close_socket(&raw);
		res = res && test_check("second failed KEX callback", test_wait_count(&m_disconnected, 2));

		res = res && test_status("legacy client callback exchange", qstp_client_connect_ipv4(&root, &cert, &TEST_LOOPBACK, ctx.port, &test_client_send, &test_client_receive), qstp_error_none);
		res = res && test_check("legacy client received binary data", qsc_async_atomic_bool_load(&m_client_received));
		res = res && test_check("legacy callback completed", test_wait_count(&m_disconnected, 3));

		for (size_t i = 0U; i < 8U && res == true; ++i)
		{
			qsc_async_atomic_bool_store(&m_client_received, false);
			res = test_status("reused native callback connection", qstp_client_connect_ipv4(&root, &cert, &TEST_LOOPBACK, ctx.port, &test_client_send, &test_client_receive), qstp_error_none);
			res = res && test_check("reused client received binary data", qsc_async_atomic_bool_load(&m_client_received));
			res = res && test_check("recycled worker slot", test_wait_count(&m_disconnected, (int32_t)i + 4));
		}

		res = res && test_check("connect stalled handshake for shutdown", test_connect(&raw, ctx.port));
		res = res && test_check("stalled shutdown peer admitted", test_wait_count(&m_admitted, 12));
		res = res && test_check("send incomplete handshake request before shutdown", test_partial_kex_request(&raw));
		res = res && test_check("incomplete handshake remains pending", qstp_socket_wait_read(&raw, 150) == qsc_socket_exception_would_block);
	}

	if (thread != (qsc_thread)0)
	{
		close_start = qsc_timerex_stopwatch_start();
		test_stop_listener(&ctx, thread);
		res = test_check("listener joined incomplete-handshake worker promptly",
			close_start != UINT64_MAX && qsc_timerex_stopwatch_elapsed(close_start) < TEST_WAIT_MS) && res;
		res = test_status("listener returns after joining workers", ctx.status, qstp_error_none) && res;
		admitted = qsc_async_atomic_int32_load(&m_admitted);
		res = test_check("one disconnect callback per admitted reserved peer", qsc_async_atomic_int32_load(&m_disconnected) == admitted) && res;
		res = test_check("all pool resources released", qstp_connections_size() == 0U) && res;
	}

	(void)qsc_socket_close_socket(&raw);
	res = test_check("callbacks succeeded", qsc_async_atomic_bool_load(&m_callback_failed) == false) && res;

	if (res == true)
	{
		res = test_check("restart singleton after complete teardown", test_start_listener(&ctx, &key, &thread));

		if (res == true)
		{
			res = test_legacy_partial_close(&root, &cert, ctx.port);
		}

		if (thread != (qsc_thread)0)
		{
			test_stop_listener(&ctx, thread);
			res = test_status("restart shutdown", ctx.status, qstp_error_none) && res;
		}
	}

	qsc_memutils_secure_erase(&key, sizeof(key));

	return res;
}

/*! \brief Exercise the legacy lifecycle with a total execution limit.
 * \return True only on complete lifecycle qualification.
 */
static bool test_legacy_lifecycle(void)
{
	qsc_thread watchdog;
	bool res;

	qsc_async_atomic_bool_store(&m_legacy_watchdog_stop, false);
	watchdog = qsc_async_thread_create(&test_legacy_watchdog, NULL);

	if (watchdog == (qsc_thread)0)
	{
		printf("  [DIAG] create legacy test watchdog\n");
		return false;
	}

	res = test_legacy_lifecycle_run();
	qsc_async_atomic_bool_store(&m_legacy_watchdog_stop, true);
	qsc_async_thread_wait(watchdog);
	(void)fflush(stdout);

	return res;
}

/*! \brief Execute named tests sequentially.
 * \return Zero on success, nonzero if any test fails.
 */
int qstp_test_transport_run(void)
{
	bool res;
	bool test;

	printf("[INFO] QSTP transport framing and legacy lifecycle qualification\n");

	if (qsc_socket_start_sockets() == false)
	{
		qstp_test_print_result("01.04.000", "Socket subsystem initialization.", false);
		return 1;
	}

	res = test_fragmented_record();
	qstp_test_print_result("01.04.001", "Fragmented complete record.", res);
	test = test_oversized_record();
	qstp_test_print_result("01.04.002", "Oversized record header.", test);
	res = res && test;
	test = test_truncated_header();
	qstp_test_print_result("01.04.003", "Truncated header.", test);
	res = res && test;
	test = test_truncated_payload();
	qstp_test_print_result("01.04.004", "Truncated body.", test);
	res = res && test;
	test = test_boundary_eof();
	qstp_test_print_result("01.04.005", "Boundary transport EOF.", test);
	(void)fflush(stdout);
	res = res && test;
	test = test_legacy_lifecycle();
	qstp_test_print_result("01.04.007", "Legacy listener, callback, reuse and shutdown lifecycle.", test);
	res = res && test;
	(void)qsc_socket_shut_down_sockets();
#if !defined(QSTP_TEST_RUNNER)
	qstp_test_print_result("01.04.999", "Transport qualification summary.", res);
#endif

	return res ? 0 : 1;
}

#if !defined(QSTP_TEST_RUNNER)
/*! \brief Execute this qualification suite as a standalone program.
 * \return Zero on success, nonzero on failure.
 */
int main(void)
{
	return qstp_test_transport_run();
}
#endif
