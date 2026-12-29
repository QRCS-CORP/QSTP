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

#include "qstp.h"
#include "transport.h"
#include "logger.h"
#include "async.h"
#include "acp.h"
#include "encoding.h"
#include "fileutils.h"
#include "intutils.h"
#include "memutils.h"
#include "netutils.h"
#include "sha3.h"
#include "stringutils.h"
#include "timerex.h"
#include "timestamp.h"

#include <errno.h>
#include <stdio.h>
#if defined(QSC_SYSTEM_OS_WINDOWS)
#	include <windows.h>
#elif defined(QSC_SYSTEM_OS_POSIX)
#	include <fcntl.h>
#	include <sys/stat.h>
#	include <unistd.h>
#	include <poll.h>
#	include <sys/socket.h>
#endif

/*! \brief Maximum readiness wait before observing a local stop request, in milliseconds. */
#define QSTP_RECEIVE_POLL_MS 250

#if defined(QSTP_CONFIG_DILITHIUM_MCELIECE)
#	if defined(QSC_DILITHIUM_S1P44) && defined(QSC_MCELIECE_S1N3488T64)
		const char QSTP_PROTOCOL_SET_STRING[QSTP_PROTOCOL_SET_SIZE] = "dilithium-s1_mceliece-s1_rcs-256_sha3-256";
#	elif defined(QSC_DILITHIUM_S3P65) && defined(QSC_MCELIECE_S3N4608T96)
		const char QSTP_PROTOCOL_SET_STRING[QSTP_PROTOCOL_SET_SIZE] = "dilithium-s3_mceliece-s3_rcs-256_sha3-256";
#	elif defined(QSC_DILITHIUM_S5P87) && defined(QSC_MCELIECE_S5N6688T128)
		const char QSTP_PROTOCOL_SET_STRING[QSTP_PROTOCOL_SET_SIZE] = "dilithium-s5_mceliece-s5_rcs-256_sha3-256";
#	elif defined(QSC_DILITHIUM_S5P87) && defined(QSC_MCELIECE_S6N6960T119)
		const char QSTP_PROTOCOL_SET_STRING[QSTP_PROTOCOL_SET_SIZE] = "dilithium-s5_mceliece-s6_rcs-256_sha3-256";
#	elif defined(QSC_DILITHIUM_S5P87) && defined(QSC_MCELIECE_S7N8192T128)
		const char QSTP_PROTOCOL_SET_STRING[QSTP_PROTOCOL_SET_SIZE] = "dilithium-s5_mceliece-s7_rcs-256_sha3-256";
#	else
#		error the library parameter sets are mismatched!
#	endif
#elif defined(QSTP_CONFIG_DILITHIUM_KYBER)
#	if defined(QSC_DILITHIUM_S1P44) && defined(QSC_KYBER_S1K2P512)
		const char QSTP_PROTOCOL_SET_STRING[QSTP_PROTOCOL_SET_SIZE] = "dilithium-s1_kyber-s1_rcs-256_sha3-256";
#	elif defined(QSC_DILITHIUM_S3P65) && defined(QSC_KYBER_S3K3P768)
		const char QSTP_PROTOCOL_SET_STRING[QSTP_PROTOCOL_SET_SIZE] = "dilithium-s3_kyber-s3_rcs-256_sha3-256";
#	elif defined(QSC_DILITHIUM_S5P87) && defined(QSC_KYBER_S5K4P1024)
		const char QSTP_PROTOCOL_SET_STRING[QSTP_PROTOCOL_SET_SIZE] = "dilithium-s5_kyber-s5_rcs-256_sha3-256";
#	elif defined(QSC_DILITHIUM_S5P87) && defined(QSC_KYBER_S6K5P1280)
		const char QSTP_PROTOCOL_SET_STRING[QSTP_PROTOCOL_SET_SIZE] = "dilithium-s5_kyber-s6_rcs-256_sha3-256";
#	else
#		error the library parameter sets are mismatched!
#	endif
#elif defined(QSTP_CONFIG_SPHINCS_MCELIECE)
#	if defined(QSC_MCELIECE_S1N3488T64) && defined(QSC_SPHINCSPLUS_S1S128SHAKERS)
const char QSTP_PROTOCOL_SET_STRING[QSTP_PROTOCOL_SET_SIZE] = "sphincs-s1_mceliece-s1_rcs-256_sha3-256";
#	elif defined(QSC_MCELIECE_S3N4608T96) && defined(QSC_SPHINCSPLUS_S3S192SHAKERS)
const char QSTP_PROTOCOL_SET_STRING[QSTP_PROTOCOL_SET_SIZE] = "sphincs-s3_mceliece-s3_rcs-256_sha3-256";
#	elif defined(QSC_MCELIECE_S5N6688T128) && defined(QSC_SPHINCSPLUS_S5S256SHAKERS)
const char QSTP_PROTOCOL_SET_STRING[QSTP_PROTOCOL_SET_SIZE] = "sphincs-s5_mceliece-s5_rcs-256_sha3-256";
#	elif defined(QSC_MCELIECE_S6N6960T119) && defined(QSC_SPHINCSPLUS_S5S256SHAKERS)
const char QSTP_PROTOCOL_SET_STRING[QSTP_PROTOCOL_SET_SIZE] = "sphincs-s5_mceliece-s6_rcs-256_sha3-256";
#	elif defined(QSC_MCELIECE_S7N8192T128) && defined(QSC_SPHINCSPLUS_S5S256SHAKERS)
const char QSTP_PROTOCOL_SET_STRING[QSTP_PROTOCOL_SET_SIZE] = "sphincs-s5_mceliece-s7_rcs-256_sha3-256";
#	else
#		error the library parameter sets are mismatched!
#	endif
#endif

const char QSTP_PARAMETER_STRINGS[QSTP_PROTOCOL_SET_DEPTH][QSTP_PROTOCOL_SET_SIZE] =
{
	"qstp-configuration-set-none",
	"dilithium-s1_kyber-s1_rcs-256_sha3-256",
	"dilithium-s3_kyber-s3_rcs-256_sha3-256",
	"dilithium-s5_kyber-s5_rcs-256_sha3-256",
	"dilithium-s5_kyber-s6_rcs-256_sha3-256",
	"dilithium-s1_mceliece-s1_rcs-256_sha3-256",
	"dilithium-s3_mceliece-s3_rcs-256_sha3-256",
	"dilithium-s5_mceliece-s5_rcs-256_sha3-256",
	"dilithium-s5_mceliece-s6_rcs-256_sha3-256",
	"dilithium-s5_mceliece-s7_rcs-256_sha3-256",
	"sphincs-s1_mceliece-s1_rcs-256_sha3-256",
	"sphincs-s3_mceliece-s3_rcs-256_sha3-256",
	"sphincs-s5_mceliece-s5_rcs-256_sha3-256",
	"sphincs-s5_mceliece-s6_rcs-256_sha3-256",
	"sphincs-s5_mceliece-s7_rcs-256_sha3-256"
};

const char QSTP_MESSAGE_STRINGS[QSTP_MESSAGE_STRING_DEPTH][QSTP_MESSAGE_STRING_WIDTH] =
{
	"No configuration was specified.",
	"The socket accept failed.",
	"The listener socket could not connect.",
	"The listener socket could not bind to the address.",
	"The listener socket could not be created.",
	"The server connected to a host.",
	"The socket receive function failed.",
	"The server memory allocation request has failed.",
	"The key exchange has experienced a failure.",
	"The server has disconnected the client.",
	"The server has disconnected the client due to an error.",
	"The server has had a socket level error.",
	"The server has reached the maximum number of connections.",
	"The server listener socket has failed.",
	"The server has run out of socket connections.",
	"The message decryption has failed.",
	"The connection failed or was interrupted.",
	"The function received an invalid request.",
	"The host received a symmetric ratchet request"
};

const char QSTP_ERROR_STRINGS[QSTP_ERROR_STRING_DEPTH][QSTP_ERROR_STRING_WIDTH] =
{
	"No error was detected",
	"The socket accept function returned an error",
	"The symmetric cipher had an authentication failure",
	"The communications channel has failed",
	"The device could not make a connection to the remote host",
	"The transmission failed at the KEX connection phase",
	"The asymmetric cipher failed to decapsulate the shared secret",
	"The decryption authentication has failed",
	"The transmission failed at the KEX establish phase",
	"The transmission failed at the KEX exchange phase",
	"The public key hash is invalid",
	"The server has run out of socket connections",
	"The expected input was invalid",
	"The packet flag was unexpected",
	"The QSTP public key has expired",
	"The key identity is unrecognized",
	"The ratchet operation has failed",
	"The listener function failed to initialize",
	"The server has run out of memory",
	"The packet has valid time expired",
	"The packet was received out of sequence",
	"The random generator has failed",
	"The receiver failed at the network layer",
	"The signing function has failed",
	"The transmitter failed at the network layer",
	"The protocol string was not recognized",
	"The expected data could not be verified",
	"The remote host sent an error or disconnect message",
	"The requested certificate validity period is invalid",
	"The signature key-pair generator failed",
	"A credential record could not be read",
	"A credential record could not be written",
	"The certificate and key metadata or public keys differ"
};

typedef struct qstp_certificate_text_reader
{
	const char* input;
	size_t length;
	size_t position;
} qstp_certificate_text_reader;

static bool qstp_certificate_text_consume(qstp_certificate_text_reader* reader, const char* value, size_t value_length)
{
	bool res;

	res = false;

	if (reader != NULL && value != NULL && reader->position <= reader->length && value_length <= reader->length - reader->position)
	{
		res = qsc_memutils_are_equal((const uint8_t*)reader->input + reader->position, (const uint8_t*)value, value_length);

		if (res == true)
		{
			reader->position += value_length;
		}
	}

	return res;
}

static bool qstp_certificate_text_consume_newline(qstp_certificate_text_reader* reader)
{
	static const char newline = '\n';
	bool res;

	res = qstp_certificate_text_consume(reader, &newline, sizeof(newline));

	return res;
}

static bool qstp_certificate_text_finish(const qstp_certificate_text_reader* reader)
{
	bool res;

	res = false;

	if (reader != NULL && reader->position <= reader->length)
	{
		if (reader->position == reader->length)
		{
			res = true;
		}
		else if (reader->position + 1U == reader->length && reader->input[reader->position] == '\0')
		{
			res = true;
		}
	}

	return res;
}

static bool qstp_certificate_text_read_base64(qstp_certificate_text_reader* reader, uint8_t* output, size_t output_length)
{
	char* encoded;
	size_t encoded_length;
	size_t i;
	bool res;

	encoded = NULL;
	encoded_length = qsc_encoding_base64_encoded_size(output_length);
	i = 0U;
	res = false;

	if (reader != NULL && output != NULL && output_length != 0U && encoded_length != 0U)
	{
		encoded = (char*)qsc_memutils_malloc(encoded_length);

		if (encoded != NULL)
		{
			res = true;

			while (i < encoded_length && res == true)
			{
				if (i != 0U && (i % QSTP_CERTIFICATE_LINE_LENGTH) == 0U)
				{
					res = qstp_certificate_text_consume_newline(reader);
				}

				if (res == true)
				{
					if (reader->position < reader->length && reader->input[reader->position] != '\n' && reader->input[reader->position] != '\0')
					{
						encoded[i] = reader->input[reader->position];
						++reader->position;
						++i;
					}
					else
					{
						res = false;
					}
				}
			}

			if (res == true)
			{
				res = qstp_certificate_text_consume_newline(reader);
			}

			if (res == true && (encoded_length % QSTP_CERTIFICATE_LINE_LENGTH) == 0U)
			{
				res = qstp_certificate_text_consume_newline(reader);
			}

			if (res == true)
			{
				res = qsc_encoding_base64_decode(output, output_length, encoded, encoded_length);
			}

			qsc_memutils_clear(encoded, encoded_length);
			qsc_memutils_alloc_free(encoded);
		}
	}

	return res;
}

/*!
 * \brief Copy one LF-terminated certificate line and consume its delimiter on success.
 * \param reader Borrowed input state. The caller must serialize access to this reader.
 * \param output Caller-owned buffer, disjoint from the input, for the terminated line.
 * \param output_length Capacity in bytes, including room for the terminating zero.
 * \param line_length Receives the byte count excluding the delimiter and terminator on success.
 * \return True on success. Invalid arguments, incomplete lines, embedded zeros or insufficient
 * capacity return false without advancing the reader or changing the outputs.
 */
static bool qstp_certificate_text_read_line(qstp_certificate_text_reader* reader, char* output, size_t output_length, size_t* line_length)
{
	size_t end;
	size_t length;
	bool res;

	res = false;

	if (reader != NULL && output != NULL && output_length != 0U && line_length != NULL && reader->position <= reader->length)
	{
		end = reader->position;

		while (end < reader->length && reader->input[end] != '\n' && reader->input[end] != '\0')
		{
			++end;
		}

		length = end - reader->position;

		if (end < reader->length && reader->input[end] == '\n' && length < output_length)
		{
			qsc_memutils_clear(output, output_length);

			if (length != 0U)
			{
				qsc_memutils_copy(output, reader->input + reader->position, length);
			}

			reader->position = end + 1U;
			*line_length = length;
			res = true;
		}
	}

	return res;
}

qstp_configuration_sets qstp_configuration_from_string(const char* config)
{
	QSTP_ASSERT(config != NULL);

	size_t length;
	size_t slen;
	qstp_configuration_sets res;

	res = qstp_configuration_set_none;

	if (config != NULL)
	{
		length = qsc_stringutils_string_size(config);

		for (size_t i = 0U; i < QSTP_PROTOCOL_SET_DEPTH; ++i)
		{
			slen = qsc_stringutils_string_size(QSTP_PARAMETER_STRINGS[i]);

			if (length == slen && qsc_stringutils_compare_strings(config, QSTP_PARAMETER_STRINGS[i], slen) == true)
			{
				res = (qstp_configuration_sets)i;
				break;
			}
		}
	}

	return res;
}

const char* qstp_configuration_to_string(qstp_configuration_sets cset)
{
	const char* cres;

	cres = NULL;

	if ((uint32_t)cset < (uint32_t)QSTP_PROTOCOL_SET_DEPTH)
	{
		cres = QSTP_PARAMETER_STRINGS[(size_t)cset];
	}

	return cres;
}

/*! \brief Callback-session reference. Registry access protects lifetime and change of state.
 * The record mutex belongs to the connection owner. Pending operations keep it alive until detach.
 */
struct qstp_session_handle
{
	struct qstp_session_handle* next; /*!< Next reference still held by an owner or worker. */
	qstp_connection_state* state; /*!< Active native state, withdrawn before its slot is reused. */
	qstp_connection_state* identity; /*!< Optional immutable metadata for callback-compatible consumers. */
	qsc_mutex cipher; /*!< Owner's cipher and transmit lock. */
	size_t references; /*!< Owner and application references. */
	size_t operations; /*!< Send operations admitted before closure. */
	qstp_errors reason; /*!< First requested close reason. */
	bool closing; /*!< Closed to new operations. */
	bool notify; /*!< Owner should transmit an authenticated close before final disposal. */
};

/*! \brief Live references, including detached identities retained by application workers. */
static qstp_session_handle* m_session_handles;
#if defined(QSC_SYSTEM_OS_WINDOWS)
/*! \brief Statically initialized Windows lifetime lock. */
static SRWLOCK m_session_lock = SRWLOCK_INIT;
#else
/*! \brief Statically initialized POSIX lifetime lock. */
static pthread_mutex_t m_session_lock = PTHREAD_MUTEX_INITIALIZER;
#endif

/*! \brief Lock the reference registry for short metadata operations. */
static void session_lock(void)
{
#if defined(QSC_SYSTEM_OS_WINDOWS)
	AcquireSRWLockExclusive(&m_session_lock);
#else
	(void)pthread_mutex_lock(&m_session_lock);
#endif
}

/*! \brief Release the reference registry lock. */
static void session_unlock(void)
{
#if defined(QSC_SYSTEM_OS_WINDOWS)
	ReleaseSRWLockExclusive(&m_session_lock);
#else
	(void)pthread_mutex_unlock(&m_session_lock);
#endif
}

qsc_mutex qstp_session_callback_mutex(const qstp_connection_state* state)
{
	qstp_session_handle* session;
	qsc_mutex guard;

	guard = NULL;
	session = qstp_session_acquire(state);

	if (session != NULL)
	{
		guard = session->cipher;
		qstp_session_release(session);
	}

	return guard;
}

qstp_session_handle* qstp_session_attach(qstp_connection_state* state, qsc_mutex cipher)
{
	qstp_session_handle* session;

	session = qsc_memutils_malloc(sizeof(*session));

	if (session != NULL)
	{
		qsc_memutils_clear(session, sizeof(*session));
		session->state = state;
		session->cipher = cipher;
		session->references = 1U;
		session_lock();
		session->next = m_session_handles;
		m_session_handles = session;
		session_unlock();
	}

	return session;
}

qstp_session_handle* qstp_session_acquire(const qstp_connection_state* connection)
{
	qstp_session_handle* session;

	session = NULL;

	if (connection != NULL)
	{
		session_lock();
		session = m_session_handles;

		while (session != NULL && session->state != connection && session->identity != connection)
		{
			session = session->next;
		}

		if (session != NULL)
		{
			++session->references;
		}

		session_unlock();
	}

	return session;
}

void qstp_session_release(qstp_session_handle* session)
{
	qstp_session_handle** link;
	bool dispose;

	if (session != NULL)
	{
		session_lock();
		--session->references;
		dispose = session->references == 0U;

		if (dispose)
		{
			link = &m_session_handles;

			while (*link != session)
			{
				link = &(*link)->next;
			}

			*link = session->next;
		}

		session_unlock();

		if (dispose)
		{
			if (session->identity != NULL)
			{
				qsc_memutils_aligned_free(session->identity);
			}

			qsc_memutils_alloc_free(session);
		}
	}
}

const qstp_connection_state* qstp_session_identity(qstp_session_handle* session)
{
	const qstp_connection_state* identity;

	identity = NULL;

	if (session != NULL)
	{
		session_lock();

		if (session->identity == NULL && session->state != NULL)
		{
			session->identity = qsc_memutils_aligned_alloc(64, sizeof(*session->identity));

			if (session->identity != NULL)
			{
				qsc_memutils_clear(session->identity, sizeof(*session->identity));
				session->identity->cid = session->state->cid;
				session->identity->target = session->state->target;
				session->identity->target.connection = QSC_UNINITIALIZED_SOCKET;
			}
		}

		identity = session->identity;
		session_unlock();
	}

	return identity;
}

bool qstp_session_is_open(const qstp_session_handle* session)
{
	bool open;

	session_lock();
	open = session != NULL && !session->closing;
	session_unlock();
	return open;
}

qstp_errors qstp_session_request_close(qstp_session_handle* session, qstp_errors error, bool notify)
{
	qstp_errors result;

	result = qstp_error_channel_down;
	session_lock();

	if (session != NULL && !session->closing)
	{
		session->closing = true;
		session->reason = error;
		session->notify = notify;
		(void)qsc_socket_shut_down(&session->state->target, notify ? qsc_socket_shut_down_flag_receive : qsc_socket_shut_down_flag_both);
		result = qstp_error_none;
	}

	session_unlock();
	return result;
}

/*! \brief Default managed record-write deadline in milliseconds when the socket has no send timeout. */
#define QSTP_SESSION_WRITE_TIMEOUT 30000

/*! \brief Write a complete managed record using a total deadline and restore the caller's socket timeout.
 * \param context Unused transport context.
 * \param sock Borrowed connected socket, with exclusive transmit ownership.
 * \param input Readable record of length bytes.
 * \param length Number of bytes to send.
 * \param progress Receives the number of bytes sent even on failure.
 * \return Success only after the entire record is transmitted.
 */
static qsc_socket_exceptions session_send_exact(void* context, const qsc_socket* sock, const uint8_t* input, size_t length, size_t* progress)
{
	uint64_t started;
	uint64_t elapsed;
	size_t count;
	int32_t previous;
	int32_t budget;
	qsc_socket_exceptions err;

	(void)context;
	*progress = 0U;
	err = qsc_socket_get_option(sock, qsc_socket_protocol_socket, qsc_socket_option_send_time_out, &previous);

	if (err == qsc_socket_exception_success)
	{
		budget = previous > 0 ? previous : QSTP_SESSION_WRITE_TIMEOUT;
		started = qsc_timerex_stopwatch_start();

		while (*progress < length)
		{
			elapsed = qsc_timerex_stopwatch_elapsed(started);

			if (started == UINT64_MAX || elapsed >= (uint64_t)budget)
			{
				err = qsc_socket_exception_circuit_timeout;
				break;
			}

			err = qsc_socket_set_option(sock, qsc_socket_protocol_socket, qsc_socket_option_send_time_out, budget - (int32_t)elapsed);

			if (err != qsc_socket_exception_success)
			{
				break;
			}

			count = qsc_socket_send(sock, input + *progress, length - *progress, qsc_socket_send_flag_none);

			if (count == 0U)
			{
				err = qsc_socket_get_last_error();

				if (err == qsc_socket_exception_blocking_cancelled)
				{
					continue;
				}

				if (err == qsc_socket_exception_success)
				{
					err = qsc_socket_exception_not_connected;
				}

				break;
			}

			*progress += count;
		}

		if (qsc_socket_set_option(sock, qsc_socket_protocol_socket, qsc_socket_option_send_time_out, previous) != qsc_socket_exception_success)
		{
			err = qsc_socket_exception_error;
		}
	}

	return err;
}

qstp_errors qstp_session_send(qstp_session_handle* session, const uint8_t* message, size_t length)
{
	qstp_network_packet packet = { 0 };
	qstp_connection_state* state;
	uint8_t* frame;
	size_t size;
	size_t sent;
	qstp_errors err;

	if (session == NULL || message == NULL || length == 0U || length > QSTP_PACKET_MESSAGE_MAX - QSTP_MACTAG_SIZE)
	{
		return qstp_error_invalid_input;
	}

	session_lock();
	state = session->closing ? NULL : session->state;

	if (state != NULL)
	{
		++session->operations;
	}

	session_unlock();

	if (state == NULL)
	{
		return qstp_error_channel_down;
	}

	size = QSTP_PACKET_HEADER_SIZE + length + QSTP_MACTAG_SIZE;
	frame = qsc_memutils_malloc(size);
	err = qstp_error_memory_allocation;

	if (frame != NULL)
	{
		packet.pmessage = frame + QSTP_PACKET_HEADER_SIZE;
		qsc_async_mutex_lock(session->cipher);
		err = qstp_error_channel_down;

		if (qstp_session_is_open(session))
		{
			err = qstp_encrypt_packet_direction(state, &packet, message, length);

			if (err == qstp_error_none)
			{
				qstp_packet_header_serialize(&packet, frame);

				if (session_send_exact(NULL, &state->target, frame, size, &sent) != qsc_socket_exception_success || sent != size)
				{
					err = qstp_error_transmit_failure;
				}
			}

			if (err != qstp_error_none)
			{
				/* A partial record cannot be followed by a valid close record. */
				session_lock();
				session->closing = true;
				session->notify = false;
				session->reason = err;
				(void)qsc_socket_shut_down(&state->target, qsc_socket_shut_down_flag_both);
				session_unlock();
			}
		}

		qsc_async_mutex_unlock(session->cipher);
		qsc_memutils_secure_erase(frame, size);
		qsc_memutils_alloc_free(frame);
	}

	session_lock();
	--session->operations;
	session_unlock();
	return err;
}

qstp_errors qstp_session_detach(qstp_session_handle* session, bool notify_default)
{
	qstp_transport transport = { 0 };
	qstp_connection_state* state;
	qstp_errors reason;
	bool notify;

	session_lock();

	if (!session->closing)
	{
		session->closing = true;
		session->notify = notify_default;
	}

	state = session->state;
	session->state = NULL;
	if (!session->notify)
	{
		(void)qsc_socket_shut_down(&state->target, qsc_socket_shut_down_flag_both);
	}

	while (session->operations != 0U)
	{
		session_unlock();
		qsc_async_thread_sleep(1U);
		session_lock();
	}

	notify = session->notify;
	reason = session->reason;
	session_unlock();

	if (notify)
	{
		transport.send = &session_send_exact;

		if (!qstp_connection_notify_transport(state, reason, &transport) && reason == qstp_error_none)
		{
			reason = qstp_error_transmit_failure;
		}
	}

	return reason;
}

void qstp_connection_close(qstp_connection_state* cns, qstp_errors err, bool notify)
{
	(void)qstp_connection_close_transport(cns, err, notify, NULL);
}

bool qstp_connection_close_transport(qstp_connection_state* cns, qstp_errors err, bool notify, const qstp_transport* transport)
{
	QSTP_ASSERT(cns != NULL);

	bool res;

	res = notify == false;

	if (cns != NULL)
	{
		if (notify == true)
		{
			res = qstp_connection_notify_transport(cns, err, transport);
		}

		(void)qsc_socket_close_socket(&cns->target);
	}

	return res;
}

bool qstp_connection_notify_transport(qstp_connection_state* cns, qstp_errors err, const qstp_transport* transport)
{
	QSTP_ASSERT(cns != NULL);

	qsc_socket_exceptions serr;
	size_t sent;
	bool res;

	res = false;

	if (cns != NULL)
	{
		if (cns->txseq != UINT64_MAX && qsc_socket_is_connected(&cns->target) == true)
		{
			qstp_network_packet resp = { 0U };

			/* build a disconnect message */
			cns->txseq += 1U;
			resp.flag = qstp_flag_error_condition;
			resp.sequence = cns->txseq;
			resp.msglen = QSTP_MACTAG_SIZE + 1U;

			qstp_packet_set_utc_time(&resp);

			/* tunnel gets encrypted message */
			if (cns->exflag == qstp_flag_session_established)
			{
				uint8_t spct[QSTP_PACKET_HEADER_SIZE + QSTP_MACTAG_SIZE + 1U] = { 0U };
				uint8_t pmsg[1U] = { 0U };

				resp.pmessage = spct + QSTP_PACKET_HEADER_SIZE;
				qstp_packet_header_serialize(&resp, spct);

				pmsg[0U] = (uint8_t)((uint32_t)err <= (uint32_t)qstp_messages_system_message ? err : qstp_messages_system_message);

				qstp_cipher_set_associated(&cns->txcpr, spct, QSTP_PACKET_HEADER_SIZE);
				if (qstp_cipher_transform(&cns->txcpr, resp.pmessage, pmsg, sizeof(pmsg)) == true)
				{
					serr = transport == NULL ? qsc_socket_send_progress(&cns->target, spct, sizeof(spct), qsc_socket_send_flag_none, &sent) :
					transport->send(transport->context, &cns->target, spct, sizeof(spct), &sent);
					res = (serr == qsc_socket_exception_success && sent == sizeof(spct));
				}
			}
			else
			{
				uint8_t spct[QSTP_PACKET_HEADER_SIZE + 1U] = { 0U };

				resp.msglen = 1U;
				qstp_packet_header_serialize(&resp, spct);
				spct[QSTP_PACKET_HEADER_SIZE] = (uint8_t)((uint32_t)err <= (uint32_t)qstp_messages_system_message ? err : qstp_messages_system_message);

				serr = transport == NULL ? qsc_socket_send_progress(&cns->target, spct, sizeof(spct), qsc_socket_send_flag_none, &sent) :
					transport->send(transport->context, &cns->target, spct, sizeof(spct), &sent);
				res = (serr == qsc_socket_exception_success && sent == sizeof(spct));
			}
		}
	}

	return res;
}

bool qstp_decrypt_error_message(qstp_errors* merr, qstp_connection_state* cns, const uint8_t* message)
{
	QSTP_ASSERT(merr != NULL);
	QSTP_ASSERT(cns != NULL);
	QSTP_ASSERT(message != NULL);

	qstp_network_packet pkt = { 0U };
	uint8_t dmsg[1U] = { 0U };
	const uint8_t* emsg;
	size_t mlen;
	qstp_errors err;
	bool res;

	res = false;
	err = qstp_error_invalid_input;

	if (merr != NULL && cns != NULL && message != NULL)
	{
		if (cns->exflag == qstp_flag_session_established)
		{
			qstp_packet_header_deserialize(message, &pkt);
			emsg = message + QSTP_PACKET_HEADER_SIZE;

			if (pkt.flag == qstp_flag_error_condition && cns->rxseq != UINT64_MAX && pkt.sequence == cns->rxseq + 1U)
			{
				if (cns->exflag == qstp_flag_session_established)
				{
					/* anti-replay; verify the packet time */
					if (qstp_packet_time_valid(&pkt) == true)
					{
						if (pkt.msglen == QSTP_MACTAG_SIZE + QSTP_PACKET_ERROR_SIZE)
						{
							qstp_cipher_set_associated(&cns->rxcpr, message, QSTP_PACKET_HEADER_SIZE);
							mlen = pkt.msglen - QSTP_MACTAG_SIZE;

							if (mlen == 1U)
							{
								/* authenticate then decrypt the data */
								if (qstp_cipher_transform(&cns->rxcpr, dmsg, emsg, mlen) == true)
								{
									cns->rxseq += 1U;
									err = (dmsg[0U] <= (uint8_t)qstp_messages_system_message) ? (qstp_errors)dmsg[0U] : qstp_messages_system_message;
									res = true;
								}
							}
						}
					}
				}
			}
		}
	}

	if (merr != NULL)
	{
		*merr = err;
	}

	return res;
}

void qstp_connection_state_dispose(qstp_connection_state* cns)
{
	QSTP_ASSERT(cns != NULL);

	if (cns != NULL)
	{
		qstp_cipher_dispose(&cns->rxcpr);
		qstp_cipher_dispose(&cns->txcpr);
		qsc_memutils_secure_erase(&cns->rtcs, QSTP_SYMMETRIC_KEY_SIZE);
		qsc_socket_clear_socket(&cns->target);
		cns->rxseq = 0U;
		cns->txseq = 0U;
		cns->cid = 0U;
		cns->exflag = qstp_flag_none;
	}
}

qstp_errors qstp_decrypt_packet(qstp_connection_state* cns, uint8_t* message, size_t* msglen, const qstp_network_packet* packetin)
{
	QSTP_ASSERT(cns != NULL);
	QSTP_ASSERT(packetin != NULL);
	QSTP_ASSERT(message != NULL);
	QSTP_ASSERT(msglen != NULL);

	uint8_t hdr[QSTP_PACKET_HEADER_SIZE] = { 0U };
	qstp_errors qerr;

	qerr = qstp_error_invalid_input;

	if (msglen != NULL)
	{
		*msglen = 0U;
	}

	if (cns != NULL && message != NULL && msglen != NULL && packetin != NULL && packetin->pmessage != NULL)
	{
		if (cns->rxseq != UINT64_MAX && packetin->sequence == cns->rxseq + 1U)
		{
			if (cns->exflag == qstp_flag_session_established)
			{
				if (qstp_packet_time_valid(packetin) == true)
				{
					if (packetin->flag == qstp_flag_encrypted_message && packetin->msglen > QSTP_MACTAG_SIZE && packetin->msglen <= QSTP_PACKET_MESSAGE_MAX)
					{
						/* serialize the header and add it to the ciphers associated data */
						qstp_packet_header_serialize(packetin, hdr);

						qstp_cipher_set_associated(&cns->rxcpr, hdr, QSTP_PACKET_HEADER_SIZE);
						*msglen = packetin->msglen - QSTP_MACTAG_SIZE;

						/* authenticate then decrypt the data */
						if (qstp_cipher_transform(&cns->rxcpr, message, packetin->pmessage, *msglen) == true)
						{
							cns->rxseq += 1U;
							qerr = qstp_error_none;
						}
						else
						{
							*msglen = 0U;
							qerr = qstp_error_authentication_failure;
						}
					}
					else
					{
						*msglen = 0U;
						qerr = qstp_error_receive_failure;
					}
				}
				else
				{
					qerr = qstp_error_message_time_invalid;
				}
			}
			else
			{
				qerr = qstp_error_channel_down;
			}
		}
		else
		{
			qerr = qstp_error_packet_unsequenced;
		}
	}

	return qerr;
}

/*! \brief Encrypt and authenticate a bounded application record.
 * \param cns: Active caller-owned connection; TX must be exclusive and lifecycle stable.
 * \param packetout: Caller-owned packet with payload capacity for msglen plus the MAC.
 * \param message: Plaintext buffer of msglen bytes.
 * \param msglen: Plaintext byte length.
 * \param invalidate: True for legacy shared exflag invalidation; false when the caller owns terminal lifecycle.
 * \return QSTP status; failed transform does not advance the sequence.
 */
static qstp_errors qstp_encrypt_packet_internal(qstp_connection_state* cns, qstp_network_packet* packetout, const uint8_t* message, size_t msglen, bool invalidate)
{
	QSTP_ASSERT(cns != NULL);
	QSTP_ASSERT(message != NULL);
	QSTP_ASSERT(packetout != NULL);

	qstp_errors qerr;

	qerr = qstp_error_invalid_input;

	if (cns != NULL && message != NULL && packetout != NULL)
	{
		if (cns->exflag == qstp_flag_session_established && msglen != 0U &&
			msglen <= QSTP_PACKET_MESSAGE_MAX - QSTP_MACTAG_SIZE && packetout->pmessage != NULL && cns->txseq != UINT64_MAX)
		{
			uint8_t hdr[QSTP_PACKET_HEADER_SIZE] = { 0U };

			/* assemble the encryption packet */
			qstp_header_create(packetout, qstp_flag_encrypted_message, cns->txseq + 1U, (uint32_t)msglen + QSTP_MACTAG_SIZE);

			/* serialize the header and add it to the ciphers associated data */
			qstp_packet_header_serialize(packetout, hdr);
			qstp_cipher_set_associated(&cns->txcpr, hdr, QSTP_PACKET_HEADER_SIZE);
			/* encrypt the message */
			if (qstp_cipher_transform(&cns->txcpr, packetout->pmessage, message, msglen) == true)
			{
				cns->txseq += 1U;
				qerr = qstp_error_none;
			}
			else
			{
				packetout->msglen = 0U;
				packetout->flag = qstp_flag_none;

				if (invalidate == true)
				{
					cns->exflag = qstp_flag_none;
				}

				qerr = qstp_error_channel_down;
			}
		}
		else
		{
			qerr = qstp_error_channel_down;
		}
	}

	return qerr;
}

qstp_errors qstp_encrypt_packet(qstp_connection_state* cns, qstp_network_packet* packetout, const uint8_t* message, size_t msglen)
{
	qsc_mutex guard;
	qstp_errors err;

	guard = qstp_session_callback_mutex(cns);

	if (guard != NULL)
	{
		qsc_async_mutex_lock(guard);
	}

	err = qstp_encrypt_packet_internal(cns, packetout, message, msglen, true);

	if (guard != NULL)
	{
		qsc_async_mutex_unlock(guard);
	}

	return err;
}

qstp_errors qstp_encrypt_packet_direction(qstp_connection_state* cns, qstp_network_packet* packetout, const uint8_t* message, size_t msglen)
{
	return qstp_encrypt_packet_internal(cns, packetout, message, msglen, false);
}

const char* qstp_error_to_string(qstp_errors error)
{
	const char* dsc;

	dsc = NULL;

	if ((uint32_t)error < (uint32_t)QSTP_ERROR_STRING_DEPTH)
	{
		dsc = QSTP_ERROR_STRINGS[(size_t)error];
	}

	return dsc;
}

void qstp_header_create(qstp_network_packet* packetout, qstp_flags flag, uint64_t sequence, uint32_t msglen)
{
	QSTP_ASSERT(packetout != NULL);

	if (packetout != NULL)
	{
		packetout->flag = flag;
		packetout->sequence = sequence;
		packetout->msglen = msglen;
		/* set the packet creation time */
		qstp_packet_set_utc_time(packetout);
	}
}

qstp_errors qstp_header_validate(qstp_connection_state* cns, const qstp_network_packet* packetin, qstp_flags flag, uint64_t sequence, uint32_t msglen)
{
	QSTP_ASSERT(cns != NULL);
	QSTP_ASSERT(packetin != NULL);

	qstp_errors merr;

	merr = qstp_error_invalid_input;

	if (cns != NULL && packetin != NULL)
	{
		if (packetin->flag == qstp_flag_error_condition)
		{
			merr = qstp_error_connection_failure;
		}
		else
		{
			if (qstp_packet_time_valid(packetin) == true)
			{
				if (packetin->msglen == msglen)
				{
					if (packetin->sequence == sequence)
					{
						if (packetin->flag == flag)
						{
							cns->rxseq += 1U;
							merr = qstp_error_none;
						}
						else
						{
							merr = qstp_error_invalid_request;
						}
					}
					else
					{
						merr = qstp_error_packet_unsequenced;
					}
				}
				else
				{
					merr = qstp_error_receive_failure;
				}
			}
			else
			{
				merr = qstp_error_message_time_invalid;
			}
		}
	}

	return merr;
}

void qstp_log_error(qstp_messages emsg, qsc_socket_exceptions err, const char* msg)
{
	char mtmp[QSTP_LOGGING_MESSAGE_MAX + 1U] = { 0 };
	const char* perr;
	const char* phdr;
	const char* pmsg;

	pmsg = qstp_get_error_description(emsg);

	if (pmsg != NULL)
	{
		if (msg != NULL && msg[0U] != '\0')
		{
			qsc_stringutils_copy_string(mtmp, sizeof(mtmp), pmsg);
			qsc_stringutils_concat_strings(mtmp, sizeof(mtmp), " ");
			qsc_stringutils_concat_strings(mtmp, sizeof(mtmp), msg);
			qstp_logger_write(mtmp);
		}
		else
		{
			qstp_logger_write(pmsg);
		}
	}

	phdr = qstp_get_error_description(qstp_messages_socket_message);
	perr = qsc_socket_error_to_string(err);

	if (phdr != NULL && perr != NULL)
	{
		qsc_stringutils_clear_string(mtmp);
		qsc_stringutils_copy_string(mtmp, sizeof(mtmp), phdr);
		qsc_stringutils_concat_strings(mtmp, sizeof(mtmp), " ");
		qsc_stringutils_concat_strings(mtmp, sizeof(mtmp), perr);
		qstp_logger_write(mtmp);
	}
}

void qstp_log_message(qstp_messages emsg)
{
	const char* msg = qstp_get_error_description(emsg);

	if (msg != NULL)
	{
		qstp_logger_write(msg);
	}
}

/*! \brief Write an error description with optional local operation context.
 * \param err: QSTP status; unknown values use a fixed fallback description.
 * \param operation: Borrowed optional null-terminated diagnostic label (no credentials).
 * \return True when the logger accepted the complete diagnostic.
 */
bool qstp_log_status(qstp_errors err, const char* operation)
{
	char mtmp[QSTP_LOGGING_MESSAGE_MAX + 1U] = { 0 };
	const char* pmsg;

	pmsg = qstp_error_to_string(err);

	if (pmsg == NULL)
	{
		pmsg = "Unknown QSTP error";
	}

	if (operation != NULL && operation[0U] != '\0')
	{
		if (qsc_stringutils_string_size(operation) + 2U + qsc_stringutils_string_size(pmsg) > QSTP_LOGGING_MESSAGE_MAX)
		{
			return false;
		}

		qsc_stringutils_copy_string(mtmp, sizeof(mtmp), operation);
		qsc_stringutils_concat_strings(mtmp, sizeof(mtmp), ": ");
		qsc_stringutils_concat_strings(mtmp, sizeof(mtmp), pmsg);
	}
	else
	{
		qsc_stringutils_copy_string(mtmp, sizeof(mtmp), pmsg);
	}

	return qstp_logger_write(mtmp);
}

void qstp_log_system_error(qstp_errors err)
{
	(void)qstp_log_status(err, "QSTP error");
}

void qstp_log_write(qstp_messages emsg, const char* msg)
{
	QSTP_ASSERT(msg != NULL);

	const char* pmsg = qstp_get_error_description(emsg);

	if (pmsg != NULL)
	{
		if (msg != NULL)
		{
			char mtmp[QSTP_ERROR_STRING_WIDTH] = { 0 };

			qsc_stringutils_copy_string(mtmp, sizeof(mtmp), pmsg);
			qsc_stringutils_concat_strings(mtmp, sizeof(mtmp), msg);
			qstp_logger_write(mtmp);
		}
		else
		{
			qstp_logger_write(pmsg);
		}
	}
}

const char* qstp_get_error_description(qstp_messages message)
{
	const char* dsc;

	dsc = NULL;

	if ((uint32_t)message < (uint32_t)QSTP_MESSAGE_STRING_DEPTH)
	{
		dsc = QSTP_MESSAGE_STRINGS[(size_t)message];

	}

	return dsc;
}

void qstp_packet_clear(qstp_network_packet* packet)
{
	QSTP_ASSERT(packet != NULL);

	if (packet != NULL)
	{
		if (packet->msglen != 0U)
		{
			qsc_memutils_clear(packet->pmessage, packet->msglen);
		}

		packet->flag = (uint8_t)qstp_flag_none;
		packet->msglen = 0U;
		packet->sequence = 0U;
		packet->utctime = 0U;
	}
}

void qstp_packet_error_message(qstp_network_packet* packet, qstp_errors error)
{
	QSTP_ASSERT(packet != NULL);

	if (packet != NULL)
	{
		packet->flag = qstp_flag_error_condition;
		packet->msglen = QSTP_PACKET_ERROR_SIZE;
		packet->sequence = QSTP_PACKET_ERROR_SEQUENCE;
		packet->pmessage[0U] = (uint8_t)((uint32_t)error <= (uint32_t)qstp_messages_system_message ? error : qstp_messages_system_message);
		qstp_packet_set_utc_time(packet);
	}
}

qsc_socket_exceptions qstp_receive_exact_while(const qsc_socket* sock, uint8_t* output, size_t length,
	size_t* progress, volatile bool* flag, bool active, const uint64_t* started)
{
	return qstp_receive_exact_guarded(sock, output, length, progress, flag, active, started, NULL, NULL);
}

/*! \brief Receive exact bytes subject to an absolute admission budget.
 * \param sock Borrowed connected socket, exclusively received by this worker.
 * \param output Writable length-byte buffer.
 * \param length Exact byte count.
 * \param progress Actual bytes read, including on failure.
 * \param flag Borrowed atomic flag.
 * \param active Required flag value.
 * \param started Optional handshake stopwatch.
 * \param budget Optional remaining-budget callback.
 * \param context Borrowed callback context.
 * \return Socket status; zero budget terminates even a partial frame.
 */
qsc_socket_exceptions qstp_receive_exact_guarded(const qsc_socket* sock, uint8_t* output, size_t length,
	size_t* progress, volatile bool* flag, bool active, const uint64_t* started, qstp_transport_budget_fn budget, void* context)
{
	qsc_socket_exceptions serr;
	uint32_t remaining;
	uint64_t elapsed;
	uint64_t start;
	int32_t count;
	int32_t chunk;
	int32_t flags;
	int32_t timeout;
	int32_t wait;

	if (sock == NULL || output == NULL || progress == NULL || flag == NULL)
	{
		return qsc_socket_invalid_input;
	}

	*progress = 0U;
	serr = qsc_socket_get_option(sock, qsc_socket_protocol_socket, qsc_socket_option_receive_time_out, &timeout);

	if (serr != qsc_socket_exception_success)
	{
		return serr;
	}

#if defined(MSG_DONTWAIT)
	flags = MSG_DONTWAIT;
#else
	flags = 0;
#endif

	start = timeout > 0 ? qsc_timerex_stopwatch_start() : 0U;

	while (*progress < length)
	{
		if (qsc_async_atomic_bool_load(flag) != active)
		{
			serr = qsc_socket_exception_blocking_cancelled;
			break;
		}

		wait = QSTP_RECEIVE_POLL_MS;

		if (timeout > 0)
		{
			elapsed = qsc_timerex_stopwatch_elapsed(start);

			if (start == UINT64_MAX || elapsed >= (uint64_t)timeout)
			{
				serr = qsc_socket_exception_circuit_timeout;
				break;
			}

			if ((uint64_t)timeout - elapsed < (uint64_t)wait)
			{
				wait = (int32_t)((uint64_t)timeout - elapsed);
			}
		}

		if (started != NULL)
		{
			elapsed = qsc_timerex_stopwatch_elapsed(*started);

			if (*started == UINT64_MAX || elapsed >= QSTP_KEX_TIMEOUT)
			{
				serr = qsc_socket_exception_circuit_timeout;
				break;
			}

			if (QSTP_KEX_TIMEOUT - elapsed < (uint64_t)wait)
			{
				wait = (int32_t)(QSTP_KEX_TIMEOUT - elapsed);
			}
		}

		if (budget != NULL)
		{
			remaining = budget(context);

			if (remaining == 0U)
			{
				serr = qsc_socket_exception_circuit_timeout;
				break;
			}

			if (remaining < (uint32_t)wait)
			{
				wait = (int32_t)remaining;
			}
		}

		serr = qstp_socket_wait_read(sock, wait);

		if (serr == qsc_socket_exception_would_block || serr == qsc_socket_exception_blocking_cancelled)
		{
			continue;
		}

		if (serr != qsc_socket_exception_success)
		{
			break;
		}

		if (qsc_async_atomic_bool_load(flag) != active)
		{
			serr = qsc_socket_exception_blocking_cancelled;
			break;
		}

		if (budget != NULL && budget(context) == 0U)
		{
			serr = qsc_socket_exception_circuit_timeout;
			break;
		}

		/* Read at most the available data; an exact-length blocking read would
		 * prevent cancellation between partial header or payload fragments. */
		chunk = length - *progress > (size_t)INT32_MAX ? INT32_MAX : (int32_t)(length - *progress);
		count = (int32_t)recv(sock->connection, (char*)(output + *progress), chunk, flags);

		if (count > 0)
		{
			*progress += (size_t)count;

			if (timeout > 0)
			{
				start = qsc_timerex_stopwatch_start();
			}
		}
		else if (count == 0)
		{
			serr = qsc_socket_exception_not_connected;
			break;
		}
		else
		{
			serr = qsc_socket_get_last_error();

			if (serr != qsc_socket_exception_would_block && serr != qsc_socket_exception_blocking_cancelled)
			{
				break;
			}
		}
	}

	if (serr == qsc_socket_exception_success && budget != NULL && budget(context) == 0U)
	{
		serr = qsc_socket_exception_circuit_timeout;
	}

	return serr;
}

qstp_errors qstp_receive_packet(const qsc_socket* sock, qstp_network_packet* packet, uint8_t* frame, size_t capacity)
{
	return qstp_receive_packet_transport(sock, packet, frame, capacity, NULL);
}

qstp_errors qstp_receive_packet_transport(const qsc_socket* sock, qstp_network_packet* packet,
	uint8_t* frame, size_t capacity, const qstp_transport* transport)
{
	qsc_socket_exceptions serr;
	qstp_errors err;
	size_t received;

	if (sock == NULL || packet == NULL || frame == NULL || capacity < QSTP_PACKET_HEADER_SIZE ||
		(transport != NULL && transport->receive == NULL))
	{
		return qstp_error_invalid_input;
	}

	packet->pmessage = NULL;
	packet->msglen = 0U;
	err = qstp_error_receive_failure;
	serr = transport == NULL ? qsc_socket_receive_progress(sock, frame, QSTP_PACKET_HEADER_SIZE, qsc_socket_receive_flag_none, &received) :
		transport->receive(transport->context, sock, frame, QSTP_PACKET_HEADER_SIZE, &received);

	if (serr == qsc_socket_exception_success && received == QSTP_PACKET_HEADER_SIZE)
	{
		qstp_packet_header_deserialize(frame, packet);

		if (packet->msglen <= QSTP_MACTAG_SIZE || packet->msglen > QSTP_PACKET_MESSAGE_MAX ||
			packet->msglen > capacity - QSTP_PACKET_HEADER_SIZE ||
			(packet->flag != qstp_flag_encrypted_message && packet->flag != qstp_flag_symmetric_ratchet_request && packet->flag != qstp_flag_error_condition) ||
			(packet->flag == qstp_flag_symmetric_ratchet_request && packet->msglen != QSTP_RTOK_SIZE + QSTP_MACTAG_SIZE) ||
			(packet->flag == qstp_flag_error_condition && packet->msglen != QSTP_PACKET_ERROR_SIZE + QSTP_MACTAG_SIZE))
		{
			err = qstp_error_invalid_request;
		}
		else
		{
			serr = transport == NULL ? qsc_socket_receive_progress(sock, frame + QSTP_PACKET_HEADER_SIZE, packet->msglen, qsc_socket_receive_flag_none, &received) :
				transport->receive(transport->context, sock, frame + QSTP_PACKET_HEADER_SIZE, packet->msglen, &received);

			if (serr == qsc_socket_exception_success && received == packet->msglen)
			{
				packet->pmessage = frame + QSTP_PACKET_HEADER_SIZE;
				err = qstp_error_none;
			}
		}
	}
	else if (received == 0U && serr == qsc_socket_exception_not_connected)
	{
		/* TCP EOF at a record boundary; not an authenticated protocol close. */
		err = qstp_error_channel_down;
	}

	if (err != qstp_error_none)
	{
		packet->msglen = 0U;
		packet->pmessage = NULL;
	}

	return err;
}

void qstp_packet_header_deserialize(const uint8_t* header, qstp_network_packet* packet)
{
	QSTP_ASSERT(header != NULL);
	QSTP_ASSERT(packet != NULL);

	if (header != NULL && packet != NULL)
	{
		size_t pos;

		packet->flag = header[0U];
		pos = QSTP_PACKET_FLAG_SIZE;
		packet->msglen = qsc_intutils_le8to32(header + pos);
		pos += QSTP_PACKET_MESSAGE_LENGTH_SIZE;
		packet->sequence = qsc_intutils_le8to64(header + pos);
		pos += QSTP_PACKET_SEQUENCE_SIZE;
		packet->utctime = qsc_intutils_le8to64(header + pos);
	}
}

void qstp_packet_header_serialize(const qstp_network_packet* packet, uint8_t* header)
{
	QSTP_ASSERT(header != NULL);
	QSTP_ASSERT(packet != NULL);

	if (header != NULL && packet != NULL)
	{
		size_t pos;

		header[0U] = packet->flag;
		pos = QSTP_PACKET_FLAG_SIZE;
		qsc_intutils_le32to8(header + pos, packet->msglen);
		pos += QSTP_PACKET_MESSAGE_LENGTH_SIZE;
		qsc_intutils_le64to8(header + pos, packet->sequence);
		pos += QSTP_PACKET_SEQUENCE_SIZE;
		qsc_intutils_le64to8(header + pos, packet->utctime);
	}
}

void qstp_packet_set_utc_time(qstp_network_packet* packet)
{
	QSTP_ASSERT(packet != NULL);

	if (packet != NULL)
	{
		packet->utctime = qsc_timestamp_datetime_utc();
	}
}

bool qstp_packet_time_valid(const qstp_network_packet* packet)
{
	QSTP_ASSERT(packet != NULL);

	uint64_t ltime;
	bool res;

	res = false;

	if (packet != NULL)
	{
		ltime = qsc_timestamp_datetime_utc();

		/* two-way variance to account for differences in system clocks */
		if (ltime > 0U && ltime < UINT64_MAX && 
			UINT64_MAX - packet->utctime >= QSTP_PACKET_TIME_THRESHOLD && 
			packet->utctime >= QSTP_PACKET_TIME_THRESHOLD)
		{
			res = (ltime >= packet->utctime - QSTP_PACKET_TIME_THRESHOLD && ltime <= packet->utctime + QSTP_PACKET_TIME_THRESHOLD);
		}
	}

	return res;
}

size_t qstp_packet_to_stream(const qstp_network_packet* packet, uint8_t* pstream)
{
	QSTP_ASSERT(packet != NULL);
	QSTP_ASSERT(pstream != NULL);

	size_t pos;
	size_t res;

	res = 0U;

	if (packet != NULL && pstream != NULL)
	{
		pstream[0U] = packet->flag;
		pos = QSTP_PACKET_FLAG_SIZE;
		qsc_intutils_le32to8(pstream + pos, packet->msglen);
		pos += QSTP_PACKET_MESSAGE_LENGTH_SIZE;
		qsc_intutils_le64to8(pstream + pos, packet->sequence);
		pos += QSTP_PACKET_SEQUENCE_SIZE;
		qsc_intutils_le64to8(pstream + pos, packet->utctime);
		pos += QSTP_CERTIFICATE_TIMESTAMP_SIZE;
		qsc_memutils_copy(pstream + pos, packet->pmessage, packet->msglen);
		res = (size_t)QSTP_PACKET_HEADER_SIZE + packet->msglen;
	}

	return res;
}

/*! \brief Check a fixed-width, zero-padded certificate name before using it as text.
 * \param name Readable issuer-sized field.
 * \return True for a nonempty, terminated, single-line name with canonical padding.
 */
static bool qstp_certificate_name_valid(const char name[QSTP_CERTIFICATE_ISSUER_SIZE])
{
	size_t i;

	i = 0U;

	while (i < QSTP_CERTIFICATE_ISSUER_SIZE && (uint8_t)name[i] >= 0x20U && name[i] != 0x7F)
	{
		++i;
	}

	return i != 0U && i < QSTP_CERTIFICATE_ISSUER_SIZE &&
		qsc_memutils_zeroed((const uint8_t*)name + i, QSTP_CERTIFICATE_ISSUER_SIZE - i);
}

/*! \brief Encode signed epoch seconds as unambiguous UTC certificate text.
 * \param epoch Unix seconds.
 * \param output Writable timestamp storage, including the UTC marker and terminator.
 * \return True if the epoch has a four-digit UTC calendar representation.
 */
static bool qstp_certificate_time_encode(uint64_t epoch, char output[QSC_TIMESTAMP_STRING_SIZE + 1U])
{
	struct tm utc = { 0 };
	time_t value;

	value = (time_t)epoch;

	if (value < (time_t)0 || (uint64_t)value != epoch)
	{
		return false;
	}

#if defined(QSC_SYSTEM_OS_WINDOWS)
	if (gmtime_s(&utc, &value) != 0)
#else
	if (gmtime_r(&value, &utc) == NULL)
#endif
	{
		return false;
	}

	qsc_timestamp_time_struct_to_string(output, &utc);

	if (output[0U] == '\0')
	{
		return false;
	}

	output[10U] = 'T';
	output[13U] = ':';
	output[16U] = ':';
	output[19U] = 'Z';
	output[20U] = '\0';
	return true;
}

/*! \brief Parse a UTC timestamp or an unmarked legacy local timestamp.
 * \param text Writable terminated date field, normalized in place.
 * \param length Number of characters excluding the terminator.
 * \param epoch Receives seconds on success.
 * \return True for a representable calendar time. Legacy input uses the exporting host's timezone.
 */
static bool qstp_certificate_time_decode(char* text, size_t length, uint64_t* epoch)
{
	static const uint16_t month_start[12U] = { 0U, 31U, 59U, 90U, 120U, 151U, 181U, 212U, 243U, 273U, 304U, 334U };
	struct tm date = { 0 };
	char local[QSC_TIMESTAMP_STRING_SIZE] = { 0 };
	uint64_t days;
	uint32_t year;
	uint32_t prior;

	if (length == QSC_TIMESTAMP_STRING_SIZE - 1U)
	{
		if (!qsc_timestamp_string_to_time_struct_checked(&date, text) || date.tm_sec > 59)
		{
			return false;
		}

		*epoch = qsc_timestamp_datetime_to_seconds(text);
		qsc_timestamp_seconds_to_datetime(*epoch, local);
		return qsc_stringutils_compare_strings(text, local, length);
	}

	if (length != QSC_TIMESTAMP_STRING_SIZE || text[10U] != 'T' || text[13U] != ':' || text[16U] != ':' || text[19U] != 'Z')
	{
		return false;
	}

	text[10U] = ' ';
	text[13U] = '-';
	text[16U] = '-';
	text[19U] = '\0';

	if (!qsc_timestamp_string_to_time_struct_checked(&date, text) || date.tm_year < 70 || date.tm_sec > 59)
	{
		return false;
	}

	year = (uint32_t)date.tm_year + 1900U;
	prior = year - 1U;
	/* There were 477 Gregorian leap days through the end of 1969. */
	days = (year - 1970U) * 365U + prior / 4U - prior / 100U + prior / 400U - 477U;
	days += month_start[date.tm_mon] + (uint32_t)date.tm_mday - 1U;

	if (date.tm_mon > 1 && (year % 4U) == 0U && ((year % 100U) != 0U || (year % 400U) == 0U))
	{
		++days;
	}

	*epoch = days * 86400U + (uint32_t)date.tm_hour * 3600U + (uint32_t)date.tm_min * 60U + (uint32_t)date.tm_sec;
	return true;
}

/*! \brief Append terminated certificate text and one newline using caller-owned storage.
 * \param output Writable text buffer.
 * \param capacity Total size in bytes.
 * \param pos Current position, advanced only on success.
 * \param label Terminated field prefix.
 * \param value Terminated field value, validated or generated by the encoder.
 * \return True when the complete line and a trailing terminator fit.
 */
static bool qstp_certificate_write_line(char* output, size_t capacity, size_t* pos, const char* label, const char* value)
{
	size_t a;
	size_t b;

	a = qsc_stringutils_string_size(label);
	b = qsc_stringutils_string_size(value);

	if (*pos >= capacity || a >= capacity - *pos || capacity - *pos - a < 2U || b > capacity - *pos - a - 2U)
	{
		return false;
	}

	qsc_memutils_copy(output + *pos, label, a);
	*pos += a;
	qsc_memutils_copy(output + *pos, value, b);
	*pos += b;
	output[*pos] = '\n';
	++(*pos);
	output[*pos] = '\0';
	return true;
}

/*! \brief Append a wrapped Base64 field using complete three-byte groups per full line.
 * \param output Writable certificate buffer.
 * \param capacity Total size in bytes.
 * \param pos Current write position.
 * \param data Readable binary certificate field.
 * \param length Number of input bytes.
 * \return True on complete encoding. Preserves the legacy blank line after a full final line.
 */
static bool qstp_certificate_write_base64(char* output, size_t capacity, size_t* pos, const uint8_t* data, size_t length)
{
	char line[QSTP_CERTIFICATE_LINE_LENGTH + 1U] = { 0 };
	const size_t block = (QSTP_CERTIFICATE_LINE_LENGTH / 4U) * 3U;
	size_t count;
	size_t encoded;

	do
	{
		count = length < block ? length : block;
		encoded = qsc_encoding_base64_encoded_size(count);

		if (!qsc_encoding_base64_encode(line, sizeof(line), data, count))
		{
			return false;
		}

		line[encoded] = '\0';

		if (!qstp_certificate_write_line(output, capacity, pos, "", line))
		{
			return false;
		}

		data += count;
		length -= count;
	}
	while (length != 0U);

	return encoded != QSTP_CERTIFICATE_LINE_LENGTH || qstp_certificate_write_line(output, capacity, pos, "", "");
}

bool qstp_root_certificate_compare(const qstp_root_certificate* a, const qstp_root_certificate* b)
{
	QSTP_ASSERT(a != NULL);
	QSTP_ASSERT(b != NULL);

	bool res;

	res = false;

	if (a != NULL && b != NULL)
	{
		if (a->algorithm == b->algorithm && 
			a->version == b->version &&
			a->expiration.from == b->expiration.from && 
			a->expiration.to == b->expiration.to)
		{
			if (qsc_memutils_are_equal((const uint8_t*)a->issuer, (const uint8_t*)b->issuer, QSTP_CERTIFICATE_ISSUER_SIZE) == true)
			{
				if (qsc_memutils_are_equal(a->serial, b->serial, QSTP_CERTIFICATE_SERIAL_SIZE) == true)
				{
					if (qsc_memutils_are_equal(a->csig, b->csig, QSTP_CERTIFICATE_SIGNED_HASH_SIZE) == true)
					{
#if defined(QSTP_EXTERNAL_SIGNED_ROOT)
						if (qsc_memutils_are_equal((const uint8_t*)a->authority, (const uint8_t*)b->authority, QSTP_CERTIFICATE_ISSUER_SIZE) == true)
						{
							if (qsc_memutils_are_equal(a->keyid, b->keyid, QSTP_CERTIFICATE_SERIAL_SIZE) == true)
							{
								if (a->scheme == b->scheme)
								{
									res = qsc_memutils_are_equal(a->verkey, b->verkey, QSTP_ASYMMETRIC_VERIFICATION_KEY_SIZE);
								}
							}
						}
#else
						res = qsc_memutils_are_equal(a->verkey, b->verkey, QSTP_ASYMMETRIC_VERIFICATION_KEY_SIZE);
#endif
					}
				}
			}
		}
	}

	return res;
}

bool qstp_root_certificate_decode(qstp_root_certificate* root, const char* enck, size_t enclen)
{
	QSTP_ASSERT(root != NULL);
	QSTP_ASSERT(enck != NULL);

	char dtm[QSC_TIMESTAMP_STRING_SIZE + 1U] = { 0 };
	char hex[(QSTP_CERTIFICATE_SERIAL_SIZE * 2U) + 1U] = { 0 };
	char prot[QSTP_PROTOCOL_SET_SIZE] = { 0 };
	char vers[QSTP_ROOT_ACTIVE_VERSION_STRING_SIZE] = { 0 };
	qstp_certificate_text_reader reader;
	size_t slen;
	bool res;

	reader.input = enck;
	reader.length = enclen;
	reader.position = 0U;
	slen = 0U;
	res = false;

	if (root != NULL && enck != NULL && enclen != 0U)
	{
		qsc_memutils_clear((uint8_t*)root, sizeof(qstp_root_certificate));
		res = qstp_certificate_text_consume(&reader, QSTP_ROOT_CERTIFICATE_HEADER, sizeof(QSTP_ROOT_CERTIFICATE_HEADER) - 1U);
		res = res == true && qstp_certificate_text_consume_newline(&reader);
		res = res == true && qstp_certificate_text_consume(&reader, QSTP_ROOT_CERTIFICATE_ISSUER_PREFIX, sizeof(QSTP_ROOT_CERTIFICATE_ISSUER_PREFIX) - 1U);
		res = res == true && qstp_certificate_text_read_line(&reader, root->issuer, QSTP_CERTIFICATE_ISSUER_SIZE, &slen);
		res = res == true && qstp_certificate_text_consume(&reader, QSTP_ROOT_CERTIFICATE_SERIAL_PREFIX, sizeof(QSTP_ROOT_CERTIFICATE_SERIAL_PREFIX) - 1U);
		res = res == true && qstp_certificate_text_read_line(&reader, hex, sizeof(hex), &slen);

		if (res == true)
		{
			res = slen == (QSTP_CERTIFICATE_SERIAL_SIZE * 2U) && qsc_stringutils_is_hex(hex, slen) == true;

			if (res == true)
			{
				qsc_intutils_hex_to_bin(hex, root->serial, QSTP_CERTIFICATE_SERIAL_SIZE);
			}
		}

		res = res == true && qstp_certificate_text_consume(&reader, QSTP_ROOT_CERTIFICATE_VALID_FROM_PREFIX, sizeof(QSTP_ROOT_CERTIFICATE_VALID_FROM_PREFIX) - 1U);
		res = res == true && qstp_certificate_text_read_line(&reader, dtm, sizeof(dtm), &slen);

		if (res == true)
		{
			res = qstp_certificate_time_decode(dtm, slen, &root->expiration.from);
		}

		qsc_memutils_clear(dtm, sizeof(dtm));
		res = res == true && qstp_certificate_text_consume(&reader, QSTP_ROOT_CERTIFICATE_EXPIRATION_TO_PREFIX, sizeof(QSTP_ROOT_CERTIFICATE_EXPIRATION_TO_PREFIX) - 1U);
		res = res == true && qstp_certificate_text_read_line(&reader, dtm, sizeof(dtm), &slen);

		if (res == true)
		{
			res = qstp_certificate_time_decode(dtm, slen, &root->expiration.to);
		}

		res = res == true && qstp_certificate_text_consume(&reader, QSTP_ROOT_CERTIFICATE_PROTOCOL_PREFIX, sizeof(QSTP_ROOT_CERTIFICATE_PROTOCOL_PREFIX) - 1U);
		res = res == true && qstp_certificate_text_read_line(&reader, prot, sizeof(prot), &slen);

		if (res == true)
		{
			root->algorithm = qstp_configuration_from_string(prot);
			res = root->algorithm != qstp_configuration_set_none;
		}

		res = res == true && qstp_certificate_text_consume(&reader, QSTP_ROOT_CERTIFICATE_VERSION_PREFIX, sizeof(QSTP_ROOT_CERTIFICATE_VERSION_PREFIX) - 1U);
		res = res == true && qstp_certificate_text_read_line(&reader, vers, sizeof(vers), &slen);

		if (res == true)
		{
			res = slen == (sizeof(QSTP_ACTIVE_VERSION_STRING) - 1U) && vers[0U] == '0' && vers[1U] == 'x' &&
				qsc_stringutils_is_hex(vers + QSC_STRINGUTILS_HEX_EXTENSION_SIZE, QSC_STRINGUTILS_HEX_BYTE_SIZE) == true;

			if (res == true)
			{
				root->version = qstp_version_from_string(vers + QSC_STRINGUTILS_HEX_EXTENSION_SIZE, QSC_STRINGUTILS_HEX_BYTE_SIZE);
			}
		}

#if defined(QSTP_EXTERNAL_SIGNED_ROOT)
		qsc_memutils_clear(prot, sizeof(prot));
		res = res == true && qstp_certificate_text_consume(&reader, QSTP_ROOT_CERTIFICATE_AUTHORITY_PREFIX, sizeof(QSTP_ROOT_CERTIFICATE_AUTHORITY_PREFIX) - 1U);
		res = res == true && qstp_certificate_text_read_line(&reader, root->authority, QSTP_CERTIFICATE_ISSUER_SIZE, &slen) &&
			qstp_certificate_name_valid(root->authority);
		res = res == true && qstp_certificate_text_consume(&reader, QSTP_ROOT_CERTIFICATE_AUTH_KEYID_PREFIX, sizeof(QSTP_ROOT_CERTIFICATE_AUTH_KEYID_PREFIX) - 1U);
		res = res == true && qstp_certificate_text_read_line(&reader, hex, sizeof(hex), &slen);

		if (res == true)
		{
			res = slen == (QSTP_CERTIFICATE_SERIAL_SIZE * 2U) && qsc_stringutils_is_hex(hex, slen) == true;

			if (res == true)
			{
				qsc_intutils_hex_to_bin(hex, root->keyid, QSTP_CERTIFICATE_SERIAL_SIZE);
			}
		}

		res = res == true && qstp_certificate_text_consume(&reader, QSTP_ROOT_CERTIFICATE_AUTHORITY_ALGORITHM_PREFIX, sizeof(QSTP_ROOT_CERTIFICATE_AUTHORITY_ALGORITHM_PREFIX) - 1U);
		res = res == true && qstp_certificate_text_read_line(&reader, prot, sizeof(prot), &slen);

		if (res == true)
		{
			root->scheme = qstp_signature_scheme_from_string(prot);
			res = root->scheme != qstp_signature_scheme_none;
		}
#endif

		res = res == true && qstp_certificate_text_consume(&reader, QSTP_ROOT_CERTIFICATE_ROOT_SIGNED_HASH_PREFIX, sizeof(QSTP_ROOT_CERTIFICATE_ROOT_SIGNED_HASH_PREFIX) - 1U);
		res = res == true && qstp_certificate_text_consume_newline(&reader);
		res = res == true && qstp_certificate_text_read_base64(&reader, root->csig, QSTP_CERTIFICATE_SIGNED_HASH_SIZE);
		res = res == true && qstp_certificate_text_consume(&reader, QSTP_ROOT_CERTIFICATE_PUBLICKEY_PREFIX, sizeof(QSTP_ROOT_CERTIFICATE_PUBLICKEY_PREFIX) - 1U);
		res = res == true && qstp_certificate_text_consume_newline(&reader);
		res = res == true && qstp_certificate_text_read_base64(&reader, root->verkey, QSTP_ASYMMETRIC_VERIFICATION_KEY_SIZE);
		res = res == true && qstp_certificate_text_consume(&reader, QSTP_ROOT_CERTIFICATE_FOOTER, sizeof(QSTP_ROOT_CERTIFICATE_FOOTER) - 1U);
		res = res == true && qstp_certificate_text_consume_newline(&reader);
		res = res == true && qstp_certificate_text_finish(&reader) && qstp_certificate_name_valid(root->issuer);

		if (res == false)
		{
			qsc_memutils_clear((uint8_t*)root, sizeof(qstp_root_certificate));
		}
	}

	return res;
}

void qstp_root_certificate_deserialize(qstp_root_certificate* root, const uint8_t input[QSTP_ROOT_CERTIFICATE_SIZE])
{
	QSTP_ASSERT(root != NULL);

	size_t pos;

	if (root != NULL && input != NULL)
	{
		qsc_memutils_copy(root->csig, input, QSTP_CERTIFICATE_SIGNED_HASH_SIZE);
		pos = QSTP_CERTIFICATE_SIGNED_HASH_SIZE;
		qsc_memutils_copy(root->verkey, input + pos, QSTP_ASYMMETRIC_VERIFICATION_KEY_SIZE);
		pos += QSTP_ASYMMETRIC_VERIFICATION_KEY_SIZE;
		qsc_memutils_copy(root->issuer, input + pos, QSTP_CERTIFICATE_ISSUER_SIZE);
		pos += QSTP_CERTIFICATE_ISSUER_SIZE;
		qsc_memutils_copy(root->serial, input + pos, QSTP_CERTIFICATE_SERIAL_SIZE);
		pos += QSTP_CERTIFICATE_SERIAL_SIZE;
		root->expiration.from = qsc_intutils_le8to64(input + pos);
		root->expiration.to = qsc_intutils_le8to64(input + pos + sizeof(uint64_t));
		pos += QSTP_CERTIFICATE_EXPIRATION_SIZE;
		root->algorithm = (qstp_configuration_sets)input[pos];
		pos += QSTP_CERTIFICATE_ALGORITHM_SIZE;
		root->version = (qstp_version_sets)input[pos];
#if defined(QSTP_EXTERNAL_SIGNED_ROOT)
		pos += QSTP_CERTIFICATE_VERSION_SIZE;
		qsc_memutils_copy(root->authority, input + pos, QSTP_CERTIFICATE_ISSUER_SIZE);
		pos += QSTP_CERTIFICATE_ISSUER_SIZE;
		qsc_memutils_copy(root->keyid, input + pos, QSTP_CERTIFICATE_SERIAL_SIZE);
		pos += QSTP_CERTIFICATE_SERIAL_SIZE;
		root->scheme = (qstp_signature_schemes)input[pos];
#endif
		if (!qstp_certificate_name_valid(root->issuer))
		{
			qsc_memutils_clear(root, sizeof(*root));
		}
	}
}

size_t qstp_root_certificate_encoded_size(void)
{
	size_t elen;
	size_t klen;

	elen = sizeof(QSTP_ROOT_CERTIFICATE_HEADER) - 1U;
	++elen;
	elen += sizeof(QSTP_ROOT_CERTIFICATE_ISSUER_PREFIX) - 1U;
	elen += QSTP_CERTIFICATE_ISSUER_SIZE;
	++elen;
	elen += sizeof(QSTP_ROOT_CERTIFICATE_SERIAL_PREFIX) - 1U;
	elen += (QSTP_CERTIFICATE_SERIAL_SIZE * 2U);
	++elen;
	elen += sizeof(QSTP_ROOT_CERTIFICATE_VALID_FROM_PREFIX) - 1U;
	elen += QSC_TIMESTAMP_STRING_SIZE + 1U;
	++elen;
	elen += sizeof(QSTP_ROOT_CERTIFICATE_EXPIRATION_TO_PREFIX) - 1U;
	elen += QSC_TIMESTAMP_STRING_SIZE + 1U;
	++elen;
	elen += sizeof(QSTP_ROOT_CERTIFICATE_PROTOCOL_PREFIX) - 1U;
	elen += sizeof(QSTP_PROTOCOL_SET_STRING);
	++elen;
	elen += sizeof(QSTP_ROOT_CERTIFICATE_VERSION_PREFIX) - 1U;
	elen += sizeof(QSTP_ACTIVE_VERSION_STRING);
	++elen;

#if defined(QSTP_EXTERNAL_SIGNED_ROOT)
	elen += sizeof(QSTP_ROOT_CERTIFICATE_AUTHORITY_PREFIX) - 1U;
	elen += QSTP_CERTIFICATE_ISSUER_SIZE;
	++elen;
	elen += sizeof(QSTP_ROOT_CERTIFICATE_AUTH_KEYID_PREFIX) - 1U;
	elen += (QSTP_CERTIFICATE_SERIAL_SIZE * 2U);
	++elen;
	elen += sizeof(QSTP_ROOT_CERTIFICATE_AUTHORITY_ALGORITHM_PREFIX) - 1U;
	elen += QSTP_PROTOCOL_SET_SIZE;
	++elen;
#endif

	elen += sizeof(QSTP_ROOT_CERTIFICATE_ROOT_SIGNED_HASH_PREFIX) - 1U;
	++elen;
	klen = qsc_encoding_base64_encoded_size(QSTP_CERTIFICATE_SIGNED_HASH_SIZE);
	elen += klen + (klen / QSTP_CERTIFICATE_LINE_LENGTH) + 1U;
	++elen;
	elen += sizeof(QSTP_ROOT_CERTIFICATE_PUBLICKEY_PREFIX) - 1U;
	++elen;
	klen = qsc_encoding_base64_encoded_size(QSTP_ASYMMETRIC_VERIFICATION_KEY_SIZE);
	elen += klen + (klen / QSTP_CERTIFICATE_LINE_LENGTH) + 1U;
	++elen;
	elen += sizeof(QSTP_ROOT_CERTIFICATE_FOOTER) - 1U;
	++elen;
	++elen;

	return elen;
}

size_t qstp_root_certificate_encode(char* enck, size_t enclen, const qstp_root_certificate* root)
{
	char from[QSC_TIMESTAMP_STRING_SIZE + 1U] = { 0 };
	char to[QSC_TIMESTAMP_STRING_SIZE + 1U] = { 0 };
	char hex[QSTP_CERTIFICATE_SERIAL_SIZE * 2U + 1U] = { 0 };
	size_t pos;
	bool res;

	if (enck == NULL || enclen == 0U)
	{
		return 0U;
	}

	enck[0U] = '\0';
	if (root == NULL || enclen < qstp_root_certificate_encoded_size() || root->version != QSTP_ACTIVE_VERSION ||
		root->algorithm != QSTP_CONFIGURATION_SET || !qstp_certificate_name_valid(root->issuer) ||
		!qstp_certificate_time_encode(root->expiration.from, from) || !qstp_certificate_time_encode(root->expiration.to, to))
	{
		return 0U;
	}

	pos = 0U;
	res = qstp_certificate_write_line(enck, enclen, &pos, QSTP_ROOT_CERTIFICATE_HEADER, "");
	res = res && qstp_certificate_write_line(enck, enclen, &pos, QSTP_ROOT_CERTIFICATE_ISSUER_PREFIX, root->issuer);
	qsc_intutils_bin_to_hex(root->serial, hex, QSTP_CERTIFICATE_SERIAL_SIZE);
	qsc_stringutils_to_uppercase(hex);
	res = res && qstp_certificate_write_line(enck, enclen, &pos, QSTP_ROOT_CERTIFICATE_SERIAL_PREFIX, hex);
	res = res && qstp_certificate_write_line(enck, enclen, &pos, QSTP_ROOT_CERTIFICATE_VALID_FROM_PREFIX, from);
	res = res && qstp_certificate_write_line(enck, enclen, &pos, QSTP_ROOT_CERTIFICATE_EXPIRATION_TO_PREFIX, to);
	res = res && qstp_certificate_write_line(enck, enclen, &pos, QSTP_ROOT_CERTIFICATE_PROTOCOL_PREFIX, QSTP_PROTOCOL_SET_STRING);
	res = res && qstp_certificate_write_line(enck, enclen, &pos, QSTP_ROOT_CERTIFICATE_VERSION_PREFIX, QSTP_ACTIVE_VERSION_STRING);
#if defined(QSTP_EXTERNAL_SIGNED_ROOT)
	res = res && qstp_certificate_name_valid(root->authority) && root->scheme == QSTP_ACTIVE_SIGNATURE_SCHEME;
	res = res && qstp_certificate_write_line(enck, enclen, &pos, QSTP_ROOT_CERTIFICATE_AUTHORITY_PREFIX, root->authority);
	qsc_intutils_bin_to_hex(root->keyid, hex, QSTP_CERTIFICATE_SERIAL_SIZE);
	qsc_stringutils_to_uppercase(hex);
	res = res && qstp_certificate_write_line(enck, enclen, &pos, QSTP_ROOT_CERTIFICATE_AUTH_KEYID_PREFIX, hex);
	res = res && qstp_certificate_write_line(enck, enclen, &pos, QSTP_ROOT_CERTIFICATE_AUTHORITY_ALGORITHM_PREFIX, qstp_signature_scheme_to_string(root->scheme));
#endif
	res = res && qstp_certificate_write_line(enck, enclen, &pos, QSTP_ROOT_CERTIFICATE_ROOT_SIGNED_HASH_PREFIX, "");
	res = res && qstp_certificate_write_base64(enck, enclen, &pos, root->csig, sizeof(root->csig));
	res = res && qstp_certificate_write_line(enck, enclen, &pos, QSTP_ROOT_CERTIFICATE_PUBLICKEY_PREFIX, "");
	res = res && qstp_certificate_write_base64(enck, enclen, &pos, root->verkey, sizeof(root->verkey));
	res = res && qstp_certificate_write_line(enck, enclen, &pos, QSTP_ROOT_CERTIFICATE_FOOTER, "");

	if (res == false)
	{
		enck[0U] = '\0';
		return 0U;
	}

	return pos + 1U;
}

/*! \brief Extract a self-signed root (unsigned in legacy external mode) certificate.
 * \param root: Caller-owned output, cleared on failure.
 * \param kset: Borrowed native signature key.
 * \return QSTP status, including generation or verification failures.
 * \note Synchronous; input and output must not overlap.
 */
qstp_errors qstp_root_certificate_extract_ex(qstp_root_certificate* root, const qstp_root_signature_key* kset)
{
	qstp_errors qerr;

	qerr = qstp_error_invalid_input;

	if (root != NULL)
	{
		qsc_memutils_clear(root, sizeof(*root));

		if (kset != NULL && kset->algorithm == QSTP_CONFIGURATION_SET &&
			kset->version == QSTP_ACTIVE_VERSION && kset->issuer[0U] != '\0' &&
			kset->expiration.from < kset->expiration.to)
		{
			qsc_memutils_copy(root->issuer, kset->issuer, QSTP_CERTIFICATE_ISSUER_SIZE);
			qsc_memutils_copy(root->serial, kset->serial, QSTP_CERTIFICATE_SERIAL_SIZE);
			qsc_memutils_copy(root->verkey, kset->verkey, QSTP_ASYMMETRIC_VERIFICATION_KEY_SIZE);
			root->expiration = kset->expiration;
			root->algorithm = kset->algorithm;
			root->version = kset->version;
#if !defined(QSTP_EXTERNAL_SIGNED_ROOT)
			uint8_t hash[QSTP_CERTIFICATE_HASH_SIZE] = { 0U };
			uint8_t recovered[QSTP_CERTIFICATE_HASH_SIZE] = { 0U };
			size_t slen;
			size_t mlen;

			slen = 0U;
			mlen = 0U;
			qstp_root_certificate_hash(hash, root);

			if (qstp_signature_sign(root->csig, &slen, hash, sizeof(hash), kset->sigkey, qsc_acp_generate) == false ||
				slen != QSTP_CERTIFICATE_SIGNED_HASH_SIZE)
			{
				qerr = qstp_error_signature_failure;
			}
			else if (qstp_signature_verify(recovered, &mlen, root->csig, slen, root->verkey) == false ||
				mlen != sizeof(hash) || qsc_memutils_are_equal(recovered, hash, sizeof(hash)) == false)
			{
				qerr = qstp_error_verify_failure;
			}
			else
			{
				qerr = qstp_error_none;
			}
#else
			qerr = qstp_error_none;
#endif
		}

		if (qerr != qstp_error_none)
		{
			qsc_memutils_clear(root, sizeof(*root));
		}
	}

	return qerr;
}

void qstp_root_certificate_extract(qstp_root_certificate* root, const qstp_root_signature_key* kset)
{
	(void)qstp_root_certificate_extract_ex(root, kset);
}

void qstp_root_certificate_hash(uint8_t output[QSTP_CERTIFICATE_HASH_SIZE], const qstp_root_certificate* root)
{
	QSTP_ASSERT(root != NULL);

	qsc_keccak_state kstate = { 0 };
	uint8_t nbuf[sizeof(uint64_t)] = { 0U };

	if (root != NULL)
	{
		qsc_sha3_initialize(&kstate);
		qsc_sha3_update(&kstate, qsc_keccak_rate_256, root->verkey, QSTP_ASYMMETRIC_VERIFICATION_KEY_SIZE);
		qsc_sha3_update(&kstate, qsc_keccak_rate_256, (const uint8_t*)root->issuer, QSTP_CERTIFICATE_ISSUER_SIZE);
		qsc_sha3_update(&kstate, qsc_keccak_rate_256, root->serial, QSTP_CERTIFICATE_SERIAL_SIZE);
		qsc_intutils_le64to8(nbuf, root->expiration.from);
		qsc_sha3_update(&kstate, qsc_keccak_rate_256, nbuf, QSTP_CERTIFICATE_TIMESTAMP_SIZE);
		qsc_intutils_le64to8(nbuf, root->expiration.to);
		qsc_sha3_update(&kstate, qsc_keccak_rate_256, nbuf, QSTP_CERTIFICATE_TIMESTAMP_SIZE);
		nbuf[0U] = (uint8_t)root->algorithm;
		qsc_sha3_update(&kstate, qsc_keccak_rate_256, nbuf, QSTP_CERTIFICATE_ALGORITHM_SIZE);
		nbuf[0U] = (uint8_t)root->version;
		qsc_sha3_update(&kstate, qsc_keccak_rate_256, nbuf, QSTP_CERTIFICATE_VERSION_SIZE);

#if defined(QSTP_EXTERNAL_SIGNED_ROOT)
		qsc_sha3_update(&kstate, qsc_keccak_rate_256, (const uint8_t*)root->authority, QSTP_CERTIFICATE_ISSUER_SIZE);
		qsc_sha3_update(&kstate, qsc_keccak_rate_256, root->keyid, QSTP_CERTIFICATE_SERIAL_SIZE);
		nbuf[0U] = (uint8_t)root->scheme;
		qsc_sha3_update(&kstate, qsc_keccak_rate_256, nbuf, sizeof(uint8_t));
#endif

		qsc_sha3_finalize(&kstate, qsc_keccak_rate_256, output);
	}
}

void qstp_root_certificate_serialize(uint8_t output[QSTP_ROOT_CERTIFICATE_SIZE], const qstp_root_certificate* root)
{
	QSTP_ASSERT(root != NULL);

	size_t pos;

	if (root != NULL)
	{
		qsc_memutils_copy(output, root->csig, QSTP_CERTIFICATE_SIGNED_HASH_SIZE);
		pos = QSTP_CERTIFICATE_SIGNED_HASH_SIZE;
		qsc_memutils_copy(output + pos, root->verkey, QSTP_ASYMMETRIC_VERIFICATION_KEY_SIZE);
		pos += QSTP_ASYMMETRIC_VERIFICATION_KEY_SIZE;
		qsc_memutils_copy(output + pos, root->issuer, QSTP_CERTIFICATE_ISSUER_SIZE);
		pos += QSTP_CERTIFICATE_ISSUER_SIZE;
		qsc_memutils_copy(output + pos, root->serial, QSTP_CERTIFICATE_SERIAL_SIZE);
		pos += QSTP_CERTIFICATE_SERIAL_SIZE;
		qsc_intutils_le64to8(output + pos, root->expiration.from);
		qsc_intutils_le64to8(output + pos + sizeof(uint64_t), root->expiration.to);
		pos += QSTP_CERTIFICATE_EXPIRATION_SIZE;
		output[pos] = (uint8_t)root->algorithm;
		pos += QSTP_CERTIFICATE_ALGORITHM_SIZE;
		output[pos] = (uint8_t)root->version;
#if defined(QSTP_EXTERNAL_SIGNED_ROOT)
		pos += QSTP_CERTIFICATE_VERSION_SIZE;
		qsc_memutils_copy(output + pos, root->authority, QSTP_CERTIFICATE_ISSUER_SIZE);
		pos += QSTP_CERTIFICATE_ISSUER_SIZE;
		qsc_memutils_copy(output + pos, root->keyid, QSTP_CERTIFICATE_SERIAL_SIZE);
		pos += QSTP_CERTIFICATE_SERIAL_SIZE;
		output[pos] = (uint8_t)root->scheme;
#endif
	}
}

bool qstp_root_certificate_to_file(const qstp_root_certificate* root, const char* fpath)
{
	QSTP_ASSERT(fpath != NULL);
	QSTP_ASSERT(root != NULL);

	uint8_t sroot[QSTP_ROOT_CERTIFICATE_SIZE] = { 0U };
	bool res;

	res = false;

	if (fpath != NULL && root != NULL)
	{
		qsc_memutils_clear(sroot, QSTP_ROOT_CERTIFICATE_SIZE);

		if (qsc_fileutils_exists(fpath) == true) 
		{
			qsc_fileutils_delete(fpath); 
		}

		qstp_root_certificate_serialize(sroot, root);
		res = qsc_fileutils_copy_stream_to_file(fpath, (const char*)sroot, QSTP_ROOT_CERTIFICATE_SIZE);
	}

	return res;
}

#if defined(QSTP_EXTERNAL_SIGNED_ROOT)
bool qstp_root_certificate_verify(const qstp_root_certificate* root, const uint8_t* verkey)
{
	/* signed by an external source */
	uint8_t hash1[QSTP_CERTIFICATE_HASH_SIZE] = { 0U };
	uint8_t hash2[QSTP_CERTIFICATE_HASH_SIZE] = { 0U };
	size_t mlen;
	bool res;

	res = false;
	mlen = 0U;

	if (root != NULL && verkey != NULL && root->scheme == QSTP_ACTIVE_SIGNATURE_SCHEME &&
		qstp_signature_verify(hash1, &mlen, root->csig, QSTP_CERTIFICATE_SIGNED_HASH_SIZE, verkey) == true)
	{
		if (mlen == QSTP_CERTIFICATE_HASH_SIZE)
		{
			qstp_root_certificate_hash(hash2, root);
			res = qsc_memutils_are_equal(hash1, hash2, sizeof(hash1));
		}
	}

	return res;
}
#else
bool qstp_root_certificate_verify(const qstp_root_certificate* root)
{
	/* self-signed certificate */
	uint8_t hash1[QSTP_CERTIFICATE_HASH_SIZE] = { 0U };
	uint8_t hash2[QSTP_CERTIFICATE_HASH_SIZE] = { 0U };
	size_t mlen;
	bool res;

	res = false;
	mlen = 0U;

	if (root != NULL && qstp_signature_verify(hash1, &mlen, root->csig, QSTP_CERTIFICATE_SIGNED_HASH_SIZE, root->verkey) == true)
	{
		if (mlen == QSTP_CERTIFICATE_HASH_SIZE)
		{
			qstp_root_certificate_hash(hash2, root);
			res = qsc_memutils_are_equal(hash1, hash2, sizeof(hash1));
		}
	}

	return res;
}
#endif

/*! \brief Verify possession of an attached-signature key using a local challenge.
 * \param sigkey: Borrowed QSTP_ASYMMETRIC_SIGNING_KEY_SIZE-byte private key.
 * \param verkey: Borrowed QSTP_ASYMMETRIC_VERIFICATION_KEY_SIZE-byte public key.
 * \return QSTP status for random generation, allocation, signing or verification;
 * qstp_error_none only when the recovered message equals the challenge.
 * \note No signature leaves this synchronous provisioning operation.
 */
static qstp_errors qstp_signature_key_match(const uint8_t* sigkey, const uint8_t* verkey)
{
	const char domain[] = "QSTP-Key-Match-v1";
	uint8_t challenge[sizeof(domain) - 1U + QSTP_CERTIFICATE_HASH_SIZE] = { 0U };
	uint8_t recovered[sizeof(challenge)] = { 0U };
	uint8_t* signedmsg;
	size_t slen;
	size_t mlen;
	size_t capacity;
	qstp_errors qerr;

	qerr = qstp_error_random_failure;
	capacity = QSTP_ASYMMETRIC_SIGNATURE_SIZE + sizeof(challenge);
	qsc_memutils_copy(challenge, domain, sizeof(domain) - 1U);

	if (qsc_acp_generate(challenge + sizeof(domain) - 1U, QSTP_CERTIFICATE_HASH_SIZE) == true)
	{
		qerr = qstp_error_memory_allocation;
		signedmsg = qsc_memutils_malloc(capacity);

		if (signedmsg != NULL)
		{
			slen = 0U;
			mlen = 0U;

			if (qstp_signature_sign(signedmsg, &slen, challenge, sizeof(challenge), sigkey, qsc_acp_generate) == false ||
				slen != capacity)
			{
				qerr = qstp_error_signature_failure;
			}
			else if (qstp_signature_verify(recovered, &mlen, signedmsg, slen, verkey) == false ||
				mlen != sizeof(challenge) || qsc_memutils_are_equal(recovered, challenge, sizeof(challenge)) == false)
			{
				qerr = qstp_error_verify_failure;
			}
			else
			{
				qerr = qstp_error_none;
			}

			qsc_memutils_secure_erase(signedmsg, capacity);
			qsc_memutils_alloc_free(signedmsg);
		}
	}

	qsc_memutils_secure_erase(challenge, sizeof(challenge));
	qsc_memutils_secure_erase(recovered, sizeof(recovered));

	return qerr;
}

/*! \brief Verify the root key's metadata, public key and private-key possession.
 * \param root: Borrowed native root certificate.
 * \param kset: Borrowed native root signature key.
 * \return QSTP status; qstp_error_none only on correspondence.
 */
qstp_errors qstp_root_certificate_key_match(const qstp_root_certificate* root, const qstp_root_signature_key* kset)
{
	qstp_errors qerr;

	qerr = (root == NULL || kset == NULL) ? qstp_error_invalid_input : qstp_error_key_mismatch;

	if (root != NULL && kset != NULL && root->algorithm == QSTP_CONFIGURATION_SET &&
		root->version == qstp_version_set_one_zero && root->algorithm == kset->algorithm &&
		root->version == kset->version && root->expiration.from < root->expiration.to &&
		root->expiration.from == kset->expiration.from && root->expiration.to == kset->expiration.to &&
		qsc_memutils_are_equal((const uint8_t*)root->issuer, (const uint8_t*)kset->issuer, QSTP_CERTIFICATE_ISSUER_SIZE) &&
		qsc_memutils_are_equal(root->serial, kset->serial, QSTP_CERTIFICATE_SERIAL_SIZE) &&
		qsc_memutils_are_equal(root->verkey, kset->verkey, QSTP_ASYMMETRIC_VERIFICATION_KEY_SIZE))
	{
		qerr = qstp_signature_key_match(kset->sigkey, root->verkey);
	}

	return qerr;
}

bool qstp_root_file_to_certificate(qstp_root_certificate* root, const char* fpath)
{
	QSTP_ASSERT(fpath != NULL);
	QSTP_ASSERT(root != NULL);

	uint8_t sroot[QSTP_ROOT_CERTIFICATE_SIZE] = { 0U };
	bool res;

	res = false;

	if (fpath != NULL && root != NULL && qsc_fileutils_exists(fpath) == true &&
		qsc_fileutils_get_size(fpath) == QSTP_ROOT_CERTIFICATE_SIZE)
	{
		qsc_memutils_clear(sroot, QSTP_ROOT_CERTIFICATE_SIZE);

		if (qsc_fileutils_copy_file_to_stream(fpath, (char*)sroot, QSTP_ROOT_CERTIFICATE_SIZE) == QSTP_ROOT_CERTIFICATE_SIZE)
		{
			qstp_root_certificate_deserialize(root, sroot);
			res = root->issuer[0U] != '\0';
		}
	}

	return res;
}

bool qstp_root_file_to_key(qstp_root_signature_key* kset, const char* fpath)
{
	QSTP_ASSERT(fpath != NULL);
	QSTP_ASSERT(kset != NULL);

	uint8_t skset[QSTP_ROOT_SIGNATURE_KEY_SIZE] = { 0U };
	bool res;

	res = false;

	if (fpath != NULL && kset != NULL && qsc_fileutils_exists(fpath) == true &&
		qsc_fileutils_get_size(fpath) == QSTP_ROOT_SIGNATURE_KEY_SIZE)
	{
		if (qsc_fileutils_copy_file_to_stream(fpath, (char*)skset, QSTP_ROOT_SIGNATURE_KEY_SIZE) == QSTP_ROOT_SIGNATURE_KEY_SIZE)
		{
			qstp_root_key_deserialize(kset, skset);
			res = true;
		}
	}

	qsc_memutils_secure_erase(skset, sizeof(skset));

	if (res == false && kset != NULL)
	{
		qsc_memutils_secure_erase(kset, sizeof(*kset));
	}

	return res;
}

void qstp_root_get_issuer(char issuer[QSTP_CERTIFICATE_ISSUER_SIZE])
{
	char domain[QSC_NETUTILS_DOMAIN_NAME_SIZE] = { 0 };
	char host[QSC_NETUTILS_HOSTS_NAME_SIZE] = { 0 };

	qsc_netutils_get_host_name(host);
	qsc_netutils_get_domain_name(domain);

	/* use the default domain name if domain not present */
	if (qsc_stringutils_string_contains(domain, host) == true)
	{
		qsc_stringutils_clear_string(domain);
		qsc_stringutils_copy_string(domain, QSC_NETUTILS_DOMAIN_NAME_SIZE, QSTP_CERTIFICATE_DEFAULT_DOMAIN);
	}

	qsc_memutils_clear(issuer, QSTP_CERTIFICATE_ISSUER_SIZE);
	qsc_stringutils_concat_strings(issuer, QSTP_CERTIFICATE_ISSUER_SIZE, domain);
	qsc_stringutils_concat_strings(issuer, QSTP_CERTIFICATE_ISSUER_SIZE, "_");
	qsc_stringutils_concat_strings(issuer, QSTP_CERTIFICATE_ISSUER_SIZE, host);
	qsc_stringutils_concat_strings(issuer, QSTP_CERTIFICATE_ISSUER_SIZE, QSTP_ROOT_CERTIFICATE_EXTENSION_NAME);
}

void qstp_root_key_deserialize(qstp_root_signature_key* kset, const uint8_t input[QSTP_ROOT_SIGNATURE_KEY_SIZE])
{
	QSTP_ASSERT(kset != NULL);

	size_t pos;

	if (kset != NULL)
	{
		qsc_memutils_copy(kset->issuer, input, QSTP_CERTIFICATE_ISSUER_SIZE);
		pos = QSTP_CERTIFICATE_ISSUER_SIZE;
		qsc_memutils_copy(kset->serial, input + pos, QSTP_CERTIFICATE_SERIAL_SIZE);
		pos += QSTP_CERTIFICATE_SERIAL_SIZE;
		qsc_memutils_copy(kset->sigkey, input + pos, QSTP_ASYMMETRIC_SIGNING_KEY_SIZE);
		pos += QSTP_ASYMMETRIC_SIGNING_KEY_SIZE;
		qsc_memutils_copy(kset->verkey, input + pos, QSTP_ASYMMETRIC_VERIFICATION_KEY_SIZE);
		pos += QSTP_ASYMMETRIC_VERIFICATION_KEY_SIZE;
		kset->expiration.from = qsc_intutils_le8to64(input + pos);
		kset->expiration.to = qsc_intutils_le8to64(input + pos + sizeof(uint64_t));
		pos += QSTP_CERTIFICATE_EXPIRATION_SIZE;
		kset->algorithm = input[pos];
		pos += QSTP_CERTIFICATE_ALGORITHM_SIZE;
		kset->version = input[pos];
	}
}

#if defined(QSC_SYSTEM_OS_WINDOWS)
/*! \brief Create an exclusive temporary key file with a protected effective-user DACL.
 * \param path Unique same-directory temporary pathname.
 * \return Owned file handle or INVALID_HANDLE_VALUE. Caller closes the handle.
 */
static HANDLE qstp_private_file_create(const char* path)
{
	SECURITY_ATTRIBUTES attributes = { 0 };
	SECURITY_DESCRIPTOR descriptor;
	HANDLE token;
	HANDLE file;
	DWORD size;
	/* These DWORD arrays supply aligned variable-length Win32 structures. */
	DWORD user[(sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE + sizeof(DWORD)) / sizeof(DWORD)];
	DWORD acl[(sizeof(ACL) + sizeof(ACCESS_ALLOWED_ACE) + SECURITY_MAX_SID_SIZE + sizeof(DWORD)) / sizeof(DWORD)];
	PTOKEN_USER identity;
	PACL access;

	file = INVALID_HANDLE_VALUE;
	token = NULL;
	identity = (PTOKEN_USER)user;
	access = (PACL)acl;

	if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token) == FALSE)
	{
		if (GetLastError() != ERROR_NO_TOKEN || OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token) == FALSE)
		{
			return file;
		}
	}

	if (GetTokenInformation(token, TokenUser, user, (DWORD)sizeof(user), &size) &&
		InitializeAcl(access, (DWORD)sizeof(acl), ACL_REVISION) &&
		AddAccessAllowedAce(access, ACL_REVISION, FILE_ALL_ACCESS, identity->User.Sid) &&
		InitializeSecurityDescriptor(&descriptor, SECURITY_DESCRIPTOR_REVISION) &&
		SetSecurityDescriptorDacl(&descriptor, TRUE, access, FALSE) &&
		SetSecurityDescriptorControl(&descriptor, SE_DACL_PROTECTED, SE_DACL_PROTECTED))
	{
		attributes.nLength = (DWORD)sizeof(attributes);
		attributes.lpSecurityDescriptor = &descriptor;
		file = CreateFileA(path, GENERIC_WRITE | FILE_READ_ATTRIBUTES, 0U, &attributes, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
	}

	(void)CloseHandle(token);
	return file;
}
#endif

/*! \brief Write a complete private key to a restricted temporary file and replace its destination.
 * \param path Caller-owned destination in an administrator-controlled directory.
 * \param data Borrowed serialized secret.
 * \param length Number of bytes to write.
 * \return True after complete write, flush, close and same-directory replacement.
 * \note Each concurrent writer publishes only a complete file. The caller coordinates credential pairs.
 */
static bool qstp_private_file_write(const char* path, const uint8_t* data, size_t length)
{
	uint8_t random[16U];
	char* temporary;
	size_t namesize;
	bool res;

	namesize = qsc_stringutils_string_size(path);
	res = false;

	if (namesize == 0U || !qsc_acp_generate(random, sizeof(random)))
	{
		return false;
	}

	/* Keep the temporary in the destination directory without extending its basename. */
	while (namesize != 0U && path[namesize - 1U] != '/')
	{
#if defined(QSC_SYSTEM_OS_WINDOWS)
		if (path[namesize - 1U] == '\\' || (namesize == 2U && path[1U] == ':'))
		{
			break;
		}
#endif
		--namesize;
	}

	if (namesize > SIZE_MAX - 34U)
	{
		return false;
	}

	temporary = qsc_memutils_malloc(namesize + 34U);

	if (temporary != NULL)
	{
		qsc_memutils_copy(temporary, path, namesize);
		temporary[namesize] = '.';
		qsc_intutils_bin_to_hex(random, temporary + namesize + 1U, sizeof(random));
		temporary[namesize + 33U] = '\0';
#if defined(QSC_SYSTEM_OS_WINDOWS)
		HANDLE file;
		DWORD flags;
		DWORD written;

		if (length <= UINT32_MAX)
		{
			file = qstp_private_file_create(temporary);

			if (file != INVALID_HANDLE_VALUE)
			{
				res = GetVolumeInformationByHandleW(file, NULL, 0U, NULL, NULL, &flags, NULL, 0U) &&
					(flags & FILE_PERSISTENT_ACLS) != 0U && WriteFile(file, data, (DWORD)length, &written, NULL) &&
					written == (DWORD)length && FlushFileBuffers(file);

				if (!CloseHandle(file))
				{
					res = false;
				}

				res = res && MoveFileExA(temporary, path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);

				if (res == false)
				{
					(void)DeleteFileA(temporary);
				}
			}
		}
#else
		int fd;
		size_t position;
		ssize_t count;

		fd = open(temporary, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, S_IRUSR | S_IWUSR);

		if (fd >= 0)
		{
			res = fchmod(fd, S_IRUSR | S_IWUSR) == 0;
			position = 0U;

			while (res && position < length)
			{
				count = write(fd, data + position, length - position);

				if (count > 0)
				{
					position += (size_t)count;
				}
				else if (count == 0 || errno != EINTR)
				{
					res = false;
				}
			}

			res = res && fsync(fd) == 0;

			if (close(fd) != 0)
			{
				res = false;
			}

			res = res && rename(temporary, path) == 0;

			if (res == false)
			{
				(void)unlink(temporary);
			}
		}
#endif
		qsc_memutils_alloc_free(temporary);
	}

	return res;
}

bool qstp_root_key_to_file(const qstp_root_signature_key* kset, const char* fpath)
{
	QSTP_ASSERT(fpath != NULL);
	QSTP_ASSERT(kset != NULL);

	uint8_t skset[QSTP_ROOT_SIGNATURE_KEY_SIZE] = { 0U };
	bool res;

	res = false;

	if (fpath != NULL && kset != NULL)
	{
		qstp_root_key_serialize(skset, kset);
		res = qstp_private_file_write(fpath, skset, QSTP_ROOT_SIGNATURE_KEY_SIZE);
	}

	qsc_memutils_secure_erase(skset, sizeof(skset));

	return res;
}

void qstp_root_key_serialize(uint8_t output[QSTP_ROOT_SIGNATURE_KEY_SIZE], const qstp_root_signature_key* kset)
{
	QSTP_ASSERT(kset != NULL);

	size_t pos;

	if (kset != NULL)
	{
		qsc_memutils_copy(output, kset->issuer, QSTP_CERTIFICATE_ISSUER_SIZE);
		pos = QSTP_CERTIFICATE_ISSUER_SIZE;
		qsc_memutils_copy(output + pos, kset->serial, QSTP_CERTIFICATE_SERIAL_SIZE);
		pos += QSTP_CERTIFICATE_SERIAL_SIZE;
		qsc_memutils_copy(output + pos, kset->sigkey, QSTP_ASYMMETRIC_SIGNING_KEY_SIZE);
		pos += QSTP_ASYMMETRIC_SIGNING_KEY_SIZE;
		qsc_memutils_copy(output + pos, kset->verkey, QSTP_ASYMMETRIC_VERIFICATION_KEY_SIZE);
		pos += QSTP_ASYMMETRIC_VERIFICATION_KEY_SIZE;
		qsc_intutils_le64to8(output + pos, kset->expiration.from);
		qsc_intutils_le64to8(output + pos + sizeof(uint64_t), kset->expiration.to);
		pos += QSTP_CERTIFICATE_EXPIRATION_SIZE;
		output[pos] = kset->algorithm;
		pos += QSTP_CERTIFICATE_ALGORITHM_SIZE;
		output[pos] = kset->version;
	}
}

bool qstp_server_certificate_compare(const qstp_server_certificate* a, const qstp_server_certificate* b)
{
	QSTP_ASSERT(a != NULL);
	QSTP_ASSERT(b != NULL);

	bool res;

	res = false;

	if (a != NULL && b != NULL)
	{
		if (a->algorithm == b->algorithm && 
			a->version == b->version && 
			a->expiration.from == b->expiration.from && 
			a->expiration.to == b->expiration.to)
		{
			if (qsc_memutils_are_equal((const uint8_t*)a->issuer, (const uint8_t*)b->issuer, QSTP_CERTIFICATE_ISSUER_SIZE) == true)
			{
				if (qsc_memutils_are_equal(a->serial, b->serial, QSTP_CERTIFICATE_SERIAL_SIZE) == true)
				{
					if (qsc_memutils_are_equal(a->csig, b->csig, QSTP_CERTIFICATE_SIGNED_HASH_SIZE) == true)
					{
						if (qsc_memutils_are_equal(a->rootser, b->rootser, QSTP_CERTIFICATE_SERIAL_SIZE) == true)
						{
							res = qsc_memutils_are_equal(a->verkey, b->verkey, QSTP_ASYMMETRIC_VERIFICATION_KEY_SIZE);
						}
					}
				}
			}
		}
	}

	return res;
}

bool qstp_server_certificate_decode(qstp_server_certificate* cert, const char* enck, size_t enclen)
{
	QSTP_ASSERT(cert != NULL);
	QSTP_ASSERT(enck != NULL);

	char dtm[QSC_TIMESTAMP_STRING_SIZE + 1U] = { 0 };
	char hex[(QSTP_CERTIFICATE_SERIAL_SIZE * 2U) + 1U] = { 0 };
	char prot[QSTP_PROTOCOL_SET_SIZE] = { 0 };
	char vers[QSTP_ROOT_ACTIVE_VERSION_STRING_SIZE] = { 0 };
	qstp_certificate_text_reader reader;
	size_t slen;
	bool res;

	reader.input = enck;
	reader.length = enclen;
	reader.position = 0U;
	slen = 0U;
	res = false;

	if (cert != NULL && enck != NULL && enclen != 0U)
	{
		qsc_memutils_clear((uint8_t*)cert, sizeof(qstp_server_certificate));
		res = qstp_certificate_text_consume(&reader, QSTP_CHILD_CERTIFICATE_HEADER, sizeof(QSTP_CHILD_CERTIFICATE_HEADER) - 1U);
		res = res == true && qstp_certificate_text_consume_newline(&reader);
		res = res == true && qstp_certificate_text_consume(&reader, QSTP_CHILD_CERTIFICATE_ISSUER_PREFIX, sizeof(QSTP_CHILD_CERTIFICATE_ISSUER_PREFIX) - 1U);
		res = res == true && qstp_certificate_text_read_line(&reader, cert->issuer, QSTP_CERTIFICATE_ISSUER_SIZE, &slen);
		res = res == true && qstp_certificate_text_consume(&reader, QSTP_CHILD_CERTIFICATE_SERIAL_PREFIX, sizeof(QSTP_CHILD_CERTIFICATE_SERIAL_PREFIX) - 1U);
		res = res == true && qstp_certificate_text_read_line(&reader, hex, sizeof(hex), &slen);

		if (res == true)
		{
			res = slen == (QSTP_CERTIFICATE_SERIAL_SIZE * 2U) && qsc_stringutils_is_hex(hex, slen) == true;

			if (res == true)
			{
				qsc_intutils_hex_to_bin(hex, cert->serial, QSTP_CERTIFICATE_SERIAL_SIZE);
			}
		}

		res = res == true && qstp_certificate_text_consume(&reader, QSTP_CHILD_CERTIFICATE_VALID_FROM_PREFIX, sizeof(QSTP_CHILD_CERTIFICATE_VALID_FROM_PREFIX) - 1U);
		res = res == true && qstp_certificate_text_read_line(&reader, dtm, sizeof(dtm), &slen);

		if (res == true)
		{
			res = qstp_certificate_time_decode(dtm, slen, &cert->expiration.from);
		}

		qsc_memutils_clear(dtm, sizeof(dtm));
		res = res == true && qstp_certificate_text_consume(&reader, QSTP_CHILD_CERTIFICATE_EXPIRATION_TO_PREFIX, sizeof(QSTP_CHILD_CERTIFICATE_EXPIRATION_TO_PREFIX) - 1U);
		res = res == true && qstp_certificate_text_read_line(&reader, dtm, sizeof(dtm), &slen);

		if (res == true)
		{
			res = qstp_certificate_time_decode(dtm, slen, &cert->expiration.to);
		}

		res = res == true && qstp_certificate_text_consume(&reader, QSTP_CHILD_CERTIFICATE_PROTOCOL_PREFIX, sizeof(QSTP_CHILD_CERTIFICATE_PROTOCOL_PREFIX) - 1U);
		res = res == true && qstp_certificate_text_read_line(&reader, prot, sizeof(prot), &slen);

		if (res == true)
		{
			cert->algorithm = qstp_configuration_from_string(prot);
			res = cert->algorithm != qstp_configuration_set_none;
		}

		res = res == true && qstp_certificate_text_consume(&reader, QSTP_CHILD_CERTIFICATE_VERSION_PREFIX, sizeof(QSTP_CHILD_CERTIFICATE_VERSION_PREFIX) - 1U);
		res = res == true && qstp_certificate_text_read_line(&reader, vers, sizeof(vers), &slen);

		if (res == true)
		{
			res = slen == (sizeof(QSTP_ACTIVE_VERSION_STRING) - 1U) && vers[0U] == '0' && vers[1U] == 'x' &&
				qsc_stringutils_is_hex(vers + QSC_STRINGUTILS_HEX_EXTENSION_SIZE, QSC_STRINGUTILS_HEX_BYTE_SIZE) == true;

			if (res == true)
			{
				cert->version = qstp_version_from_string(vers + QSC_STRINGUTILS_HEX_EXTENSION_SIZE, QSC_STRINGUTILS_HEX_BYTE_SIZE);
			}
		}

		res = res == true && qstp_certificate_text_consume(&reader, QSTP_CHILD_CERTIFICATE_ROOT_SERIAL_PREFIX, sizeof(QSTP_CHILD_CERTIFICATE_ROOT_SERIAL_PREFIX) - 1U);
		res = res == true && qstp_certificate_text_read_line(&reader, hex, sizeof(hex), &slen);

		if (res == true)
		{
			res = slen == (QSTP_CERTIFICATE_SERIAL_SIZE * 2U) && qsc_stringutils_is_hex(hex, slen) == true;

			if (res == true)
			{
				qsc_intutils_hex_to_bin(hex, cert->rootser, QSTP_CERTIFICATE_SERIAL_SIZE);
			}
		}

		res = res == true && qstp_certificate_text_consume(&reader, QSTP_CHILD_CERTIFICATE_ROOT_SIGNED_HASH_PREFIX, sizeof(QSTP_CHILD_CERTIFICATE_ROOT_SIGNED_HASH_PREFIX) - 1U);
		res = res == true && qstp_certificate_text_consume_newline(&reader);
		res = res == true && qstp_certificate_text_read_base64(&reader, cert->csig, QSTP_CERTIFICATE_SIGNED_HASH_SIZE);
		res = res == true && qstp_certificate_text_consume(&reader, QSTP_CHILD_CERTIFICATE_SIGNATURE_KEY_PREFIX, sizeof(QSTP_CHILD_CERTIFICATE_SIGNATURE_KEY_PREFIX) - 1U);
		res = res == true && qstp_certificate_text_consume_newline(&reader);
		res = res == true && qstp_certificate_text_read_base64(&reader, cert->verkey, QSTP_ASYMMETRIC_VERIFICATION_KEY_SIZE);
		res = res == true && qstp_certificate_text_consume(&reader, QSTP_CHILD_CERTIFICATE_FOOTER, sizeof(QSTP_CHILD_CERTIFICATE_FOOTER) - 1U);
		res = res == true && qstp_certificate_text_consume_newline(&reader);
		res = res == true && qstp_certificate_text_finish(&reader) && qstp_certificate_name_valid(cert->issuer);

		if (res == false)
		{
			qsc_memutils_clear((uint8_t*)cert, sizeof(qstp_server_certificate));
		}
	}

	return res;
}

void qstp_server_certificate_deserialize(qstp_server_certificate* cert, const uint8_t input[QSTP_SERVER_CERTIFICATE_SIZE])
{
	QSTP_ASSERT(cert != NULL);

	size_t pos;

	if (cert != NULL && input != NULL)
	{
		qsc_memutils_copy(cert->csig, input, QSTP_CERTIFICATE_SIGNED_HASH_SIZE);
		pos = QSTP_CERTIFICATE_SIGNED_HASH_SIZE;
		qsc_memutils_copy(cert->verkey, input + pos, QSTP_ASYMMETRIC_VERIFICATION_KEY_SIZE);
		pos += QSTP_ASYMMETRIC_VERIFICATION_KEY_SIZE;
		qsc_memutils_copy(cert->issuer, input + pos, QSTP_CERTIFICATE_ISSUER_SIZE);
		pos += QSTP_CERTIFICATE_ISSUER_SIZE;
		qsc_memutils_copy(cert->serial, input + pos, QSTP_CERTIFICATE_SERIAL_SIZE);
		pos += QSTP_CERTIFICATE_SERIAL_SIZE;
		qsc_memutils_copy(cert->rootser, input + pos, QSTP_CERTIFICATE_SERIAL_SIZE);
		pos += QSTP_CERTIFICATE_SERIAL_SIZE;
		cert->expiration.from = qsc_intutils_le8to64(input + pos);
		cert->expiration.to = qsc_intutils_le8to64(input + pos + sizeof(uint64_t));
		pos += QSTP_CERTIFICATE_EXPIRATION_SIZE;
		cert->algorithm = (qstp_configuration_sets)input[pos];
		pos += QSTP_CERTIFICATE_ALGORITHM_SIZE;
		cert->version = (qstp_version_sets)input[pos];
		if (!qstp_certificate_name_valid(cert->issuer))
		{
			qsc_memutils_clear(cert, sizeof(*cert));
		}
	}
}

size_t qstp_server_certificate_encoded_size(void)
{
	size_t elen;
	size_t klen;

	elen = sizeof(QSTP_CHILD_CERTIFICATE_HEADER);
	++elen;
	elen += sizeof(QSTP_CHILD_CERTIFICATE_ISSUER_PREFIX);
	elen += QSTP_CERTIFICATE_ISSUER_SIZE;
	++elen;
	elen += sizeof(QSTP_CHILD_CERTIFICATE_SERIAL_PREFIX);
	elen += (QSTP_CERTIFICATE_SERIAL_SIZE * 2U);
	++elen;
	elen += sizeof(QSTP_CHILD_CERTIFICATE_VALID_FROM_PREFIX);
	elen += QSC_TIMESTAMP_STRING_SIZE - 1U;
	++elen;
	elen += sizeof(QSTP_CHILD_CERTIFICATE_EXPIRATION_TO_PREFIX);
	elen += QSC_TIMESTAMP_STRING_SIZE - 1U;
	++elen;
	elen += sizeof(QSTP_CHILD_CERTIFICATE_PROTOCOL_PREFIX);
	elen += sizeof(QSTP_PROTOCOL_SET_STRING);
	++elen;
	elen += sizeof(QSTP_CHILD_CERTIFICATE_VERSION_PREFIX);
	elen += sizeof(QSTP_ACTIVE_VERSION_STRING);
	++elen;
	elen += sizeof(QSTP_CHILD_CERTIFICATE_ROOT_SERIAL_PREFIX);
	elen += (QSTP_CERTIFICATE_SERIAL_SIZE * 2U);
	++elen;
	elen += sizeof(QSTP_CHILD_CERTIFICATE_ROOT_SIGNED_HASH_PREFIX);
	++elen;
	klen = qsc_encoding_base64_encoded_size(QSTP_CERTIFICATE_SIGNED_HASH_SIZE);
	elen += klen + (klen / QSTP_CERTIFICATE_LINE_LENGTH) + 1U;
	++elen;
	elen += sizeof(QSTP_CHILD_CERTIFICATE_SIGNATURE_KEY_PREFIX);
	klen = qsc_encoding_base64_encoded_size(QSTP_ASYMMETRIC_VERIFICATION_KEY_SIZE);
	elen += klen + (klen / QSTP_CERTIFICATE_LINE_LENGTH) + 1U;
	++elen;
	elen += sizeof(QSTP_CHILD_CERTIFICATE_FOOTER);
	++elen;
	++elen;

	return elen;
}

size_t qstp_server_certificate_encode(char* enck, size_t enclen, const qstp_server_certificate* cert)
{
	char from[QSC_TIMESTAMP_STRING_SIZE + 1U] = { 0 };
	char to[QSC_TIMESTAMP_STRING_SIZE + 1U] = { 0 };
	char hex[QSTP_CERTIFICATE_SERIAL_SIZE * 2U + 1U] = { 0 };
	size_t pos;
	bool res;

	if (enck == NULL || enclen == 0U)
	{
		return 0U;
	}

	enck[0U] = '\0';
	if (cert == NULL || enclen < qstp_server_certificate_encoded_size() || cert->version != QSTP_ACTIVE_VERSION ||
		cert->algorithm != QSTP_CONFIGURATION_SET || !qstp_certificate_name_valid(cert->issuer) ||
		!qstp_certificate_time_encode(cert->expiration.from, from) || !qstp_certificate_time_encode(cert->expiration.to, to))
	{
		return 0U;
	}

	pos = 0U;
	res = qstp_certificate_write_line(enck, enclen, &pos, QSTP_CHILD_CERTIFICATE_HEADER, "");
	res = res && qstp_certificate_write_line(enck, enclen, &pos, QSTP_CHILD_CERTIFICATE_ISSUER_PREFIX, cert->issuer);
	qsc_intutils_bin_to_hex(cert->serial, hex, QSTP_CERTIFICATE_SERIAL_SIZE);
	qsc_stringutils_to_uppercase(hex);
	res = res && qstp_certificate_write_line(enck, enclen, &pos, QSTP_CHILD_CERTIFICATE_SERIAL_PREFIX, hex);
	res = res && qstp_certificate_write_line(enck, enclen, &pos, QSTP_CHILD_CERTIFICATE_VALID_FROM_PREFIX, from);
	res = res && qstp_certificate_write_line(enck, enclen, &pos, QSTP_CHILD_CERTIFICATE_EXPIRATION_TO_PREFIX, to);
	res = res && qstp_certificate_write_line(enck, enclen, &pos, QSTP_CHILD_CERTIFICATE_PROTOCOL_PREFIX, QSTP_PROTOCOL_SET_STRING);
	res = res && qstp_certificate_write_line(enck, enclen, &pos, QSTP_CHILD_CERTIFICATE_VERSION_PREFIX, QSTP_ACTIVE_VERSION_STRING);
	qsc_intutils_bin_to_hex(cert->rootser, hex, QSTP_CERTIFICATE_SERIAL_SIZE);
	qsc_stringutils_to_uppercase(hex);
	res = res && qstp_certificate_write_line(enck, enclen, &pos, QSTP_CHILD_CERTIFICATE_ROOT_SERIAL_PREFIX, hex);
	res = res && qstp_certificate_write_line(enck, enclen, &pos, QSTP_CHILD_CERTIFICATE_ROOT_SIGNED_HASH_PREFIX, "");
	res = res && qstp_certificate_write_base64(enck, enclen, &pos, cert->csig, sizeof(cert->csig));
	res = res && qstp_certificate_write_line(enck, enclen, &pos, QSTP_CHILD_CERTIFICATE_SIGNATURE_KEY_PREFIX, "");
	res = res && qstp_certificate_write_base64(enck, enclen, &pos, cert->verkey, sizeof(cert->verkey));
	res = res && qstp_certificate_write_line(enck, enclen, &pos, QSTP_CHILD_CERTIFICATE_FOOTER, "");

	if (res == false)
	{
		enck[0U] = '\0';
		return 0U;
	}

	return pos + 1U;
}

/*! \brief Extract a new unsigned server certificate.
 * \param cert: Caller-owned output, cleared on failure.
 * \param kset: Borrowed native signature key.
 * \return QSTP status, including generation or verification failures.
 * \note Synchronous; input and output must not overlap.
 */
qstp_errors qstp_server_certificate_extract_ex(qstp_server_certificate* cert, const qstp_server_signature_key* kset)
{
	qstp_errors qerr;

	qerr = qstp_error_invalid_input;

	if (cert != NULL)
	{
		qsc_memutils_clear(cert, sizeof(*cert));

		if (kset != NULL && kset->algorithm == QSTP_CONFIGURATION_SET &&
			kset->version == QSTP_ACTIVE_VERSION && kset->issuer[0U] != '\0' &&
			kset->expiration.from < kset->expiration.to)
		{
			qsc_memutils_copy(cert->issuer, kset->issuer, QSTP_CERTIFICATE_ISSUER_SIZE);
			qsc_memutils_copy(cert->serial, kset->serial, QSTP_CERTIFICATE_SERIAL_SIZE);
			qsc_memutils_copy(cert->verkey, kset->verkey, QSTP_ASYMMETRIC_VERIFICATION_KEY_SIZE);
			cert->expiration = kset->expiration;
			cert->algorithm = kset->algorithm;
			cert->version = kset->version;
			qerr = qstp_error_none;
		}

		if (qerr != qstp_error_none)
		{
			qsc_memutils_clear(cert, sizeof(*cert));
		}
	}

	return qerr;
}

void qstp_server_certificate_extract(qstp_server_certificate* cert, const qstp_server_signature_key* kset)
{
	(void)qstp_server_certificate_extract_ex(cert, kset);
}

void qstp_server_certificate_hash(uint8_t output[QSTP_CERTIFICATE_HASH_SIZE], const qstp_server_certificate* cert)
{
	QSTP_ASSERT(cert != NULL);

	qsc_keccak_state kstate = { 0 };
	uint8_t nbuf[sizeof(uint64_t)] = { 0U };

	if (cert != NULL)
	{
		qsc_sha3_initialize(&kstate);
		qsc_sha3_update(&kstate, qsc_keccak_rate_256, cert->verkey, QSTP_ASYMMETRIC_VERIFICATION_KEY_SIZE);
		qsc_sha3_update(&kstate, qsc_keccak_rate_256, (const uint8_t*)cert->issuer, QSTP_CERTIFICATE_ISSUER_SIZE);
		qsc_sha3_update(&kstate, qsc_keccak_rate_256, cert->serial, QSTP_CERTIFICATE_SERIAL_SIZE);
		qsc_sha3_update(&kstate, qsc_keccak_rate_256, cert->rootser, QSTP_CERTIFICATE_SERIAL_SIZE);
		qsc_intutils_le64to8(nbuf, cert->expiration.from);
		qsc_sha3_update(&kstate, qsc_keccak_rate_256, nbuf, sizeof(uint64_t));
		qsc_intutils_le64to8(nbuf, cert->expiration.to);
		qsc_sha3_update(&kstate, qsc_keccak_rate_256, nbuf, sizeof(uint64_t));
		nbuf[0U] = (uint8_t)cert->algorithm;
		qsc_sha3_update(&kstate, qsc_keccak_rate_256, nbuf, sizeof(uint8_t));
		nbuf[0U] = (uint8_t)cert->version;
		qsc_sha3_update(&kstate, qsc_keccak_rate_256, nbuf, sizeof(uint8_t));
		qsc_sha3_finalize(&kstate, qsc_keccak_rate_256, output);
	}
}

void qstp_server_root_certificate_hash(uint8_t rshash[QSTP_CERTIFICATE_HASH_SIZE], const qstp_root_certificate* root, const qstp_server_certificate* cert)
{
	qsc_keccak_state kstate = { 0 };
	uint8_t rhash[QSTP_CERTIFICATE_HASH_SIZE] = { 0U };
	uint8_t shash[QSTP_CERTIFICATE_HASH_SIZE] = { 0U };

	qstp_root_certificate_hash(rhash, root);
	qstp_server_certificate_hash(shash, cert);

	qsc_sha3_initialize(&kstate);
	qsc_sha3_update(&kstate, qsc_keccak_rate_256, rhash, QSTP_CERTIFICATE_HASH_SIZE);
	qsc_sha3_update(&kstate, qsc_keccak_rate_256, shash, QSTP_CERTIFICATE_HASH_SIZE);
	qsc_sha3_finalize(&kstate, qsc_keccak_rate_256, rshash);
}

/*! \brief Sign a server certificate and check root private-key correspondence.
 * \param cert: Certificate to populate; its signature is cleared on signing failure.
 * \param root: Borrowed root certificate.
 * \param rsigkey: Borrowed native root signing key of the compiled suite.
 * \return QSTP status on signing and verification.
 */
qstp_errors qstp_server_root_certificate_sign_ex(qstp_server_certificate* cert, const qstp_root_certificate* root, const uint8_t* rsigkey)
{
	uint8_t hash[QSTP_CERTIFICATE_HASH_SIZE] = { 0U };
	uint8_t recovered[QSTP_CERTIFICATE_HASH_SIZE] = { 0U };
	size_t slen;
	size_t mlen;
	qstp_errors qerr;

	qerr = qstp_error_invalid_input;
	slen = 0U;
	mlen = 0U;

	if (cert != NULL)
	{
		qsc_memutils_clear(cert->csig, sizeof(cert->csig));

		if (root != NULL && rsigkey != NULL &&
			cert->algorithm == QSTP_CONFIGURATION_SET && root->algorithm == QSTP_CONFIGURATION_SET &&
			cert->version == QSTP_ACTIVE_VERSION && root->version == QSTP_ACTIVE_VERSION)
		{
			if (cert->expiration.to > root->expiration.to)
			{
				cert->expiration.to = root->expiration.to;
			}

			qerr = qstp_error_certificate_period;

			if (root->expiration.from < root->expiration.to && cert->expiration.from >= root->expiration.from &&
				cert->expiration.from < cert->expiration.to)
			{
				qsc_memutils_copy(cert->rootser, root->serial, QSTP_CERTIFICATE_SERIAL_SIZE);
				qstp_server_certificate_hash(hash, cert);

				if (qstp_signature_sign(cert->csig, &slen, hash, sizeof(hash), rsigkey, qsc_acp_generate) == false ||
					slen != QSTP_CERTIFICATE_SIGNED_HASH_SIZE)
				{
					qerr = qstp_error_signature_failure;
				}
				else if (qstp_signature_verify(recovered, &mlen, cert->csig, slen, root->verkey) == false ||
					mlen != sizeof(hash) || qsc_memutils_are_equal(recovered, hash, sizeof(hash)) == false)
				{
					qerr = qstp_error_verify_failure;
				}
				else
				{
					qerr = qstp_error_none;
				}
			}
		}

		if (qerr != qstp_error_none)
		{
			qsc_memutils_clear(cert->csig, sizeof(cert->csig));
			qsc_memutils_clear(cert->rootser, sizeof(cert->rootser));
		}
	}

	return qerr;
}

size_t qstp_server_root_certificate_sign(qstp_server_certificate* cert, const qstp_root_certificate* root, const uint8_t* rsigkey)
{
	return qstp_server_root_certificate_sign_ex(cert, root, rsigkey) == qstp_error_none ? QSTP_CERTIFICATE_SIGNED_HASH_SIZE : 0U;
}

bool qstp_server_root_certificate_verify(const qstp_root_certificate* root, const qstp_server_certificate* cert)
{
	QSTP_ASSERT(cert != NULL);
	QSTP_ASSERT(root != NULL);

	uint64_t ctime;
	size_t mlen;
	bool res;

	res = false;
	mlen = 0U;

	if (cert != NULL && root != NULL)
	{
		ctime = qsc_timestamp_datetime_utc();

		/* validate the root certificate validity period */
		if (root->expiration.from <= ctime && root->expiration.to > ctime && root->expiration.from < root->expiration.to)
		{
			/* validate the server certificate validity period */
			if (cert->expiration.from <= ctime && cert->expiration.to > ctime && cert->expiration.from < cert->expiration.to &&
				cert->expiration.from >= root->expiration.from && cert->expiration.to <= root->expiration.to)
			{
				/* verify the issuing root serial number */
				if (qsc_memutils_are_equal(cert->rootser, root->serial, QSTP_CERTIFICATE_SERIAL_SIZE) == true)
				{
					/* verify the protocol version and algorithm configuration */
					if (cert->version == qstp_version_set_one_zero && root->version == qstp_version_set_one_zero &&
						cert->algorithm == QSTP_CONFIGURATION_SET && root->algorithm == QSTP_CONFIGURATION_SET)
					{
						uint8_t msg[QSTP_CERTIFICATE_HASH_SIZE] = { 0U };

						res = qstp_signature_verify(msg, &mlen, cert->csig, QSTP_CERTIFICATE_SIGNED_HASH_SIZE, root->verkey);

						if (res == true && mlen == QSTP_CERTIFICATE_HASH_SIZE)
						{
							uint8_t hash[QSTP_CERTIFICATE_HASH_SIZE] = { 0U };

							qstp_server_certificate_hash(hash, cert);
							res = qsc_memutils_are_equal(msg, hash, QSTP_CERTIFICATE_HASH_SIZE);
						}
						else
						{
							res = false;
						}
					}
				}
			}
		}
	}

	return res;
}

qstp_errors qstp_server_certificate_key_match(const qstp_server_certificate* cert, const qstp_server_signature_key* kset)
{
	qstp_errors qerr;

	qerr = (cert == NULL || kset == NULL) ? qstp_error_invalid_input : qstp_error_key_mismatch;

	if (cert != NULL && kset != NULL && cert->algorithm == QSTP_CONFIGURATION_SET &&
		cert->version == qstp_version_set_one_zero && cert->algorithm == kset->algorithm &&
		cert->version == kset->version && cert->expiration.from < cert->expiration.to &&
		cert->expiration.from == kset->expiration.from && cert->expiration.to <= kset->expiration.to &&
		qsc_memutils_are_equal((const uint8_t*)cert->issuer, (const uint8_t*)kset->issuer, QSTP_CERTIFICATE_ISSUER_SIZE) &&
		qsc_memutils_are_equal(cert->serial, kset->serial, QSTP_CERTIFICATE_SERIAL_SIZE) &&
		qsc_memutils_are_equal(cert->verkey, kset->verkey, QSTP_ASYMMETRIC_VERIFICATION_KEY_SIZE))
	{
		qerr = qstp_signature_key_match(kset->sigkey, cert->verkey);
	}

	return qerr;
}

void qstp_server_certificate_serialize(uint8_t output[QSTP_SERVER_CERTIFICATE_SIZE], const qstp_server_certificate* cert)
{
	QSTP_ASSERT(cert != NULL);

	size_t pos;

	if (cert != NULL)
	{
		qsc_memutils_copy(output, cert->csig, QSTP_CERTIFICATE_SIGNED_HASH_SIZE);
		pos = QSTP_CERTIFICATE_SIGNED_HASH_SIZE;
		qsc_memutils_copy(output + pos, cert->verkey, QSTP_ASYMMETRIC_VERIFICATION_KEY_SIZE);
		pos += QSTP_ASYMMETRIC_VERIFICATION_KEY_SIZE;
		qsc_memutils_copy(output + pos, cert->issuer, QSTP_CERTIFICATE_ISSUER_SIZE);
		pos += QSTP_CERTIFICATE_ISSUER_SIZE;
		qsc_memutils_copy(output + pos, cert->serial, QSTP_CERTIFICATE_SERIAL_SIZE);
		pos += QSTP_CERTIFICATE_SERIAL_SIZE;
		qsc_memutils_copy(output + pos, cert->rootser, QSTP_CERTIFICATE_SERIAL_SIZE);
		pos += QSTP_CERTIFICATE_SERIAL_SIZE;
		qsc_intutils_le64to8(output + pos, cert->expiration.from);
		qsc_intutils_le64to8(output + pos + sizeof(uint64_t), cert->expiration.to);
		pos += QSTP_CERTIFICATE_EXPIRATION_SIZE;
		output[pos] = (uint8_t)cert->algorithm;
		pos += QSTP_CERTIFICATE_ALGORITHM_SIZE;
		output[pos] = (uint8_t)cert->version;
	}
}

bool qstp_server_certificate_to_file(const qstp_server_certificate* cert, const char* fpath)
{
	QSTP_ASSERT(fpath != NULL);
	QSTP_ASSERT(cert != NULL);

	uint8_t scert[QSTP_SERVER_CERTIFICATE_SIZE] = { 0U };
	bool res;

	res = false;

	if (fpath != NULL && cert != NULL)
	{
		if (qsc_fileutils_exists(fpath) == true) 
		{ 
			qsc_fileutils_delete(fpath); 
		}

		qstp_server_certificate_serialize(scert, cert);
		res = qsc_fileutils_copy_stream_to_file(fpath, (const char*)scert, QSTP_SERVER_CERTIFICATE_SIZE);
	}

	return res;
}

bool qstp_server_file_to_certificate(qstp_server_certificate* cert, const char* fpath)
{
	QSTP_ASSERT(fpath != NULL);
	QSTP_ASSERT(cert != NULL);

	uint8_t scert[QSTP_SERVER_CERTIFICATE_SIZE] = { 0U };
	bool res;

	res = false;

	if (fpath != NULL && cert != NULL && qsc_fileutils_exists(fpath) == true &&
		qsc_fileutils_get_size(fpath) == QSTP_SERVER_CERTIFICATE_SIZE)
	{
		if (qsc_fileutils_copy_file_to_stream(fpath, (char*)scert, QSTP_SERVER_CERTIFICATE_SIZE) == QSTP_SERVER_CERTIFICATE_SIZE)
		{
			qstp_server_certificate_deserialize(cert, scert);
			res = cert->issuer[0U] != '\0';
		}
	}

	return res;
}

bool qstp_server_file_to_key(qstp_server_signature_key* kset, const char* fpath)
{
	QSTP_ASSERT(fpath != NULL);
	QSTP_ASSERT(kset != NULL);

	uint8_t skset[QSTP_SERVER_SIGNATURE_KEY_SIZE] = { 0U };
	bool res;

	res = false;

	if (fpath != NULL && kset != NULL && qsc_fileutils_exists(fpath) == true &&
		qsc_fileutils_get_size(fpath) == QSTP_SERVER_SIGNATURE_KEY_SIZE)
	{
		if (qsc_fileutils_copy_file_to_stream(fpath, (char*)skset, QSTP_SERVER_SIGNATURE_KEY_SIZE) == QSTP_SERVER_SIGNATURE_KEY_SIZE)
		{
			qstp_server_key_deserialize(kset, skset);
			res = true;
		}
	}

	qsc_memutils_secure_erase(skset, sizeof(skset));

	if (res == false && kset != NULL)
	{
		qsc_memutils_secure_erase(kset, sizeof(*kset));
	}

	return res;
}

void qstp_server_get_issuer(char issuer[QSTP_CERTIFICATE_ISSUER_SIZE])
{
	char domain[QSC_NETUTILS_DOMAIN_NAME_SIZE] = { 0 };
	char host[QSC_NETUTILS_HOSTS_NAME_SIZE] = { 0 };

	qsc_netutils_get_domain_name(domain);
	qsc_netutils_get_host_name(host);

	if (qsc_stringutils_string_contains(host, domain) == true)
	{
		/* use the default domain name if domain not present */
		qsc_stringutils_clear_string(domain);
		qsc_stringutils_copy_string(domain, QSC_NETUTILS_DOMAIN_NAME_SIZE, QSTP_CERTIFICATE_DEFAULT_DOMAIN);
	}

	qsc_memutils_clear(issuer, QSTP_CERTIFICATE_ISSUER_SIZE);
	qsc_stringutils_concat_strings(issuer, QSTP_CERTIFICATE_ISSUER_SIZE, domain);
	qsc_stringutils_concat_strings(issuer, QSTP_CERTIFICATE_ISSUER_SIZE, "_");
	qsc_stringutils_concat_strings(issuer, QSTP_CERTIFICATE_ISSUER_SIZE, host);
	qsc_stringutils_concat_strings(issuer, QSTP_CERTIFICATE_ISSUER_SIZE, QSTP_SERVER_CERTIFICATE_EXTENSION_NAME);
}

void qstp_server_key_deserialize(qstp_server_signature_key* kset, const uint8_t input[QSTP_SERVER_SIGNATURE_KEY_SIZE])
{
	QSTP_ASSERT(kset != NULL);

	size_t pos;

	if (kset != NULL)
	{
		qsc_memutils_copy(kset->issuer, input, QSTP_CERTIFICATE_ISSUER_SIZE);
		pos = QSTP_CERTIFICATE_ISSUER_SIZE;
		qsc_memutils_copy(kset->schash, input + pos, QSTP_CERTIFICATE_HASH_SIZE);
		pos += QSTP_CERTIFICATE_HASH_SIZE;
		qsc_memutils_copy(kset->serial, input + pos, QSTP_CERTIFICATE_SERIAL_SIZE);
		pos += QSTP_CERTIFICATE_SERIAL_SIZE;
		qsc_memutils_copy(kset->sigkey, input + pos, QSTP_ASYMMETRIC_SIGNING_KEY_SIZE);
		pos += QSTP_ASYMMETRIC_SIGNING_KEY_SIZE;
		qsc_memutils_copy(kset->verkey, input + pos, QSTP_ASYMMETRIC_VERIFICATION_KEY_SIZE);
		pos += QSTP_ASYMMETRIC_VERIFICATION_KEY_SIZE;
		kset->expiration.from = qsc_intutils_le8to64(input + pos);
		kset->expiration.to = qsc_intutils_le8to64(input + pos + sizeof(uint64_t));
		pos += QSTP_CERTIFICATE_EXPIRATION_SIZE;
		kset->algorithm = input[pos];
		pos += QSTP_CERTIFICATE_ALGORITHM_SIZE;
		kset->version = input[pos];
	}
}

bool qstp_server_key_to_file(const qstp_server_signature_key* kset, const char* fpath)
{
	QSTP_ASSERT(fpath != NULL);
	QSTP_ASSERT(kset != NULL);

	uint8_t skset[QSTP_SERVER_SIGNATURE_KEY_SIZE] = { 0U };
	bool res;

	res = false;

	if (fpath != NULL && kset != NULL)
	{
		qstp_server_key_serialize(skset, kset);
		res = qstp_private_file_write(fpath, skset, QSTP_SERVER_SIGNATURE_KEY_SIZE);
	}

	qsc_memutils_secure_erase(skset, sizeof(skset));

	return res;
}

void qstp_server_key_serialize(uint8_t output[QSTP_SERVER_SIGNATURE_KEY_SIZE], const qstp_server_signature_key* kset)
{
	QSTP_ASSERT(kset != NULL);

	size_t pos;

	if (kset != NULL)
	{
		qsc_memutils_copy(output, kset->issuer, QSTP_CERTIFICATE_ISSUER_SIZE);
		pos = QSTP_CERTIFICATE_ISSUER_SIZE;
		qsc_memutils_copy(output + pos, kset->schash, QSTP_CERTIFICATE_HASH_SIZE);
		pos += QSTP_CERTIFICATE_HASH_SIZE;
		qsc_memutils_copy(output + pos, kset->serial, QSTP_CERTIFICATE_SERIAL_SIZE);
		pos += QSTP_CERTIFICATE_SERIAL_SIZE;
		qsc_memutils_copy(output + pos, kset->sigkey, QSTP_ASYMMETRIC_SIGNING_KEY_SIZE);
		pos += QSTP_ASYMMETRIC_SIGNING_KEY_SIZE;
		qsc_memutils_copy(output + pos, kset->verkey, QSTP_ASYMMETRIC_VERIFICATION_KEY_SIZE);
		pos += QSTP_ASYMMETRIC_VERIFICATION_KEY_SIZE;
		qsc_intutils_le64to8(output + pos, kset->expiration.from);
		qsc_intutils_le64to8(output + pos + sizeof(uint64_t), kset->expiration.to);
		pos += QSTP_CERTIFICATE_EXPIRATION_SIZE;
		output[pos] = kset->algorithm;
		pos += QSTP_CERTIFICATE_ALGORITHM_SIZE;
		output[pos] = kset->version;
	}
}

qstp_errors qstp_set_network_timeout(const qsc_socket* sock, int32_t timeout)
{
	qstp_errors qerr;

	qerr = qstp_error_none;

	if (qsc_socket_set_option(sock, qsc_socket_protocol_socket, qsc_socket_option_receive_time_out, timeout) != qsc_socket_exception_success)
	{
		qerr = qstp_error_connection_failure;
	}

	return qerr;
}

qstp_signature_schemes qstp_signature_scheme_from_string(const char* scheme)
{
	if (scheme != NULL)
	{
		for (uint32_t i = qstp_signature_scheme_dilithium1; i <= qstp_signature_scheme_sphincsplus5; ++i)
		{
			if (qsc_stringutils_strings_equal(scheme, qstp_signature_scheme_to_string((qstp_signature_schemes)i)))
			{
				return (qstp_signature_schemes)i;
			}
		}
	}

	return qstp_signature_scheme_none;
}

const char* qstp_signature_scheme_to_string(qstp_signature_schemes escheme)
{
	const char* pstr;

	switch (escheme)
	{
	case qstp_signature_scheme_dilithium1:
	{
		pstr = "dilithium-s1";
		break;
	}
	case qstp_signature_scheme_dilithium3:
	{
		pstr = "dilithium-s3";
		break;
	}
	case qstp_signature_scheme_dilithium5:
	{
		pstr = "dilithium-s5";
		break;
	}
	case qstp_signature_scheme_sphincsplus1:
		return "sphincs-s1";
	case qstp_signature_scheme_sphincsplus3:
		return "sphincs-s3";
	case qstp_signature_scheme_sphincsplus5:
		return "sphincs-s5";
	default:
		pstr = "unknown signature scheme";
	}

	return pstr;
}

qsc_socket_exceptions qstp_socket_wait_read(const qsc_socket* sock, int32_t timeout)
{
	int32_t result;

	if (sock == NULL || sock->connection == QSC_UNINITIALIZED_SOCKET || timeout < -1)
	{
		return qsc_socket_invalid_input;
	}

#if defined(QSC_SYSTEM_OS_WINDOWS)
	fd_set reads;
	fd_set errors;
	struct timeval tv;
	struct timeval* wait;

	FD_ZERO(&reads);
	FD_ZERO(&errors);
	FD_SET(sock->connection, &reads);
	FD_SET(sock->connection, &errors);
	wait = NULL;

	if (timeout >= 0)
	{
		tv.tv_sec = timeout / 1000;
		tv.tv_usec = (timeout % 1000) * 1000;
		wait = &tv;
	}

	result = select(0, &reads, NULL, &errors, wait);

	if (result > 0 && FD_ISSET(sock->connection, &reads) == 0)
	{
		return qsc_socket_exception_error;
	}
#else
	struct pollfd fd;

	fd.fd = sock->connection;
	fd.events = POLLIN;
	fd.revents = 0;
	result = poll(&fd, 1U, timeout);

	if (result > 0 && (fd.revents & POLLNVAL) != 0)
	{
		return qsc_socket_exception_descriptor_not_socket;
	}
#endif

	if (result > 0)
	{
		return qsc_socket_exception_success;
	}

	return result == 0 ? qsc_socket_exception_would_block : qsc_socket_get_last_error();
}

bool qstp_socket_error_is_fatal(qsc_socket_exceptions error)
{
	bool res;

	switch (error)
	{
	case qsc_socket_exception_circuit_reset:
	case qsc_socket_exception_circuit_terminated:
	case qsc_socket_exception_circuit_timeout:
	case qsc_socket_exception_dropped_connection:
	case qsc_socket_exception_network_failure:
	case qsc_socket_exception_shut_down:
	{
		res = true;
		break;
	}
	default:
	{
		res = false;
		break;
	}
	}

	return res;
}

uint8_t qstp_version_from_string(const char* sver, size_t sverlen)
{
	QSTP_ASSERT(sver != NULL);

	uint8_t res;

	res = 0U;

	if (sver != NULL)
	{
		if (sver != NULL && sverlen > 0U)
		{
			if (qsc_stringutils_is_hex(sver, sverlen) == true)
			{
				res = qsc_stringutils_hex_to_byte(sver);
			}
		}
	}

	return res;
}

void qstp_version_to_string(char* sver, uint8_t version)
{
	QSTP_ASSERT(sver != NULL);

	if (sver != NULL)
	{
		qsc_stringutils_byte_to_hex(sver, version);
	}
}

#if defined(QSTP_DEBUG_MODE)
bool qstp_test_root_certificate_encoding(const qstp_root_certificate* root)
{
	QSTP_ASSERT(root != NULL);

	qstp_root_certificate rcpy = { 0 };
	char* enck;
	size_t elen;
	size_t slen;
	bool res;

	res = false;

	if (root != NULL)
	{
		elen = qstp_root_certificate_encoded_size();
		enck = qsc_memutils_malloc(elen);

		if (enck != NULL)
		{
			slen = qstp_root_certificate_encode(enck, elen, root);

			if (slen <= elen)
			{
				if (qstp_root_certificate_decode(&rcpy, enck, slen) == true)
				{
					res = qstp_root_certificate_compare(root, &rcpy);
				}
			}

			qsc_memutils_alloc_free(enck);
		}
	}

	return res;
}

bool qstp_test_root_certificate_serialization(const qstp_root_certificate* root)
{
	qstp_root_certificate rcopy = { 0U };
	uint8_t rser[QSTP_ROOT_CERTIFICATE_SIZE] = { 0U };
	bool res;

	qstp_root_certificate_serialize(rser, root);
	qstp_root_certificate_deserialize(&rcopy, rser);
	res = qstp_root_certificate_compare(root, &rcopy);

	return res;
}

bool qstp_test_server_certificate_encoding(const qstp_server_certificate* cert)
{
	QSTP_ASSERT(cert != NULL);

	qstp_server_certificate ccpy = { 0 };
	char* enck;
	size_t elen;
	size_t slen;
	bool res;

	res = false;

	if (cert != NULL)
	{
		elen = qstp_server_certificate_encoded_size();
		enck = qsc_memutils_malloc(elen);

		if (enck != NULL)
		{
			slen = qstp_server_certificate_encode(enck, elen, cert);

			if (slen <= elen)
			{
				if (qstp_server_certificate_decode(&ccpy, enck, slen) == true)
				{
					res = qstp_server_certificate_compare(cert, &ccpy);
				}
			}

			qsc_memutils_alloc_free(enck);
		}
	}

	return res;
}

bool qstp_test_server_certificate_serialization(const qstp_server_certificate* cert)
{
	qstp_server_certificate ccopy = { 0U };
	uint8_t cser[QSTP_SERVER_CERTIFICATE_SIZE] = { 0U };
	bool res;

	qstp_server_certificate_serialize(cser, cert);
	qstp_server_certificate_deserialize(&ccopy, cser);
	res = qstp_server_certificate_compare(cert, &ccopy);

	return res;
}
#endif
