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

#ifndef QSTP_TRANSPORT_H
/*! \brief Internal transport header include guard. */
#define QSTP_TRANSPORT_H

#include "qstp.h"
#include "async.h"

/*! \file transport.h
 * \brief Internal exact-I/O hooks for controlled SDK operations.
 * \note Not part of the public SDK ABI. The caller exclusively owns the
 * applicable I/O direction and provides a synchronous context valid until
 * the call returns.
 */

/*! \brief Transmit an exact byte range or report a socket failure.
 * \param context: Borrowed transport context.
 * \param sock: Borrowed connected socket, with blocking mode governed by the hook.
 * \param input: Readable length-byte input.
 * \param length: Number of bytes to send.
 * \param progress: Receives number of bytes sent, including on failure.
 * \return Success only for a complete transfer; otherwise socket exception.
 */
typedef qsc_socket_exceptions (*qstp_transport_send_fn)(void* context, const qsc_socket* sock,
	const uint8_t* input, size_t length, size_t* progress);

/*! \brief Receive an exact byte range or report a socket failure.
 * \param context: Borrowed transport context.
 * \param sock: Borrowed connected socket, with blocking mode governed by the hook.
 * \param output: Writable length-byte buffer.
 * \param length: Number of bytes to receive.
 * \param progress: Receives number of bytes read, including on failure.
 * \return Success only for a complete transfer; otherwise socket exception.
 */
typedef qsc_socket_exceptions (*qstp_transport_receive_fn)(void* context, const qsc_socket* sock,
	uint8_t* output, size_t length, size_t* progress);

/*! \brief Borrowed synchronous transport hooks; NULL selects existing blocking I/O. */
typedef struct qstp_transport
{
	void* context; /*!< Caller-owned operation context. */
	qstp_transport_send_fn send; /*!< Exact send hook, required for send operations. */
	qstp_transport_receive_fn receive; /*!< Exact receive hook, required for receive operations. */
} qstp_transport;

/*! \brief Receive exact bytes while a caller-owned atomic flag stays active.
 * \param sock: Borrowed connected socket; only one thread may receive.
 * \param output: Writable length-byte buffer.
 * \param length: Exact byte count.
 * \param progress: Receives actual bytes read, including on failure.
 * \param flag: Borrowed atomic flag, valid for the duration of the operation.
 * \param active: Flag value permitting continued reception.
 * \param started: Optional start of the total handshake budget; NULL selects idle timeout only.
 * \return Socket status; cancellation interrupts even a partial record.
 * \note Preserves configured receive idle timeouts without changing blocking
 * mode. A readiness polling interval is not an idle connection timeout.
 */
qsc_socket_exceptions qstp_receive_exact_while(const qsc_socket* sock, uint8_t* output, size_t length,
	size_t* progress, volatile bool* flag, bool active, const uint64_t* started);

/*! \brief Remaining admission budget callback.
 * \param context Borrowed operation context.
 * \return Remaining milliseconds, zero when expired, UINT32_MAX when permanently unrestricted.
 */
typedef uint32_t (*qstp_transport_budget_fn)(void* context);

/*! \brief Receive exact bytes with an additional absolute admission budget.
 * \param sock: Borrowed connected socket; only one thread may receive.
 * \param output: Writable length-byte buffer.
 * \param length: Exact byte count.
 * \param progress: Receives actual bytes read, including on failure.
 * \param flag: Borrowed atomic flag, valid for the duration of the operation.
 * \param active: Flag value permitting continued reception.
 * \param started: Optional start of the total handshake budget; NULL selects idle timeout only.
 * \param budget Optional remaining-budget callback, invoked on the receiver thread.
 * \param context Borrowed callback context valid for the operation.
 * \return Socket status; cancellation interrupts even a partial record.
 * \note Preserves configured receive idle timeouts without changing blocking
 * mode. A readiness polling interval is not an idle connection timeout.
 */
qsc_socket_exceptions qstp_receive_exact_guarded(const qsc_socket* sock, uint8_t* output, size_t length,
	size_t* progress, volatile bool* flag, bool active, const uint64_t* started, qstp_transport_budget_fn budget, void* context);

/*! \brief Read one bounded established-session record using exact receive I/O.
 * \param sock: Borrowed connected socket; only one receiver may use it.
 * \param packet: Writable parsed packet; payload borrows frame on success.
 * \param frame: Writable serialized header and payload storage.
 * \param capacity: Total writable frame capacity in bytes.
 * \param transport: Borrowed synchronous receive hook, or NULL for blocking I/O.
 * \return Complete record, boundary EOF, or input, framing or receive error.
 * \note Authenticate completed records before use. Close after any read failure;
 * incomplete records cannot be resumed through this function.
 */
qstp_errors qstp_receive_packet_transport(const qsc_socket* sock, qstp_network_packet* packet,
	uint8_t* frame, size_t capacity, const qstp_transport* transport);

/*! \brief Send a synchronous ratchet using the selected transport.
 * \param cns: Exclusively owned established connection; both directions quiescent.
 * \param transport: Borrowed exact I/O hooks, or NULL for legacy blocking I/O.
 * \return True only after transmission and local key transition; close on failure.
 */
bool qstp_send_symmetric_ratchet_request_transport(qstp_connection_state* cns, const qstp_transport* transport);

/*! \brief Optionally transmit a close record, then release the socket.
 * \param cns: Exclusively owned connection.
 * \param err: Existing wire error to send.
 * \param notify: True to send the close record.
 * \param transport: Borrowed exact I/O hooks, or NULL for legacy blocking I/O.
 * \return True if the requested notification was sent (or not requested);
 * the socket is closed even if notification fails.
 */
bool qstp_connection_close_transport(qstp_connection_state* cns, qstp_errors err, bool notify, const qstp_transport* transport);

/*! \brief Send a protocol close notification without closing the socket.
 * \param cns: Exclusively owned connection and both cipher directions.
 * \param err: Existing wire status.
 * \param transport: Borrowed exact I/O hooks, or NULL for legacy blocking I/O.
 * \return True only when notification was transmitted. Caller owns final close.
 */
bool qstp_connection_notify_transport(qstp_connection_state* cns, qstp_errors err, const qstp_transport* transport);

/*! \brief Establish ownership of one callback session following a successful handshake.
 * \param state Live native state, borrowed until detach.
 * \param cipher Owner's per-session cipher mutex, valid until detach.
 * \return Owner reference or NULL on allocation failure.
 */
qstp_session_handle* qstp_session_attach(qstp_connection_state* state, qsc_mutex cipher);

/*! \brief Retire the handle before closing or recycling its state, draining admitted sends.
 * \param session Owner reference. Retired workers continue to see a closed handle.
 * \param notify_default Whether owner-initiated successful return normally sends a close.
 * \return Final local close reason, or qstp_error_none when no worker requested closure.
 */
qstp_errors qstp_session_detach(qstp_session_handle* session, bool notify_default);

/*! \brief Find the optional session mutex for a borrowed callback state during the callback.
 * \param cns Borrowed session state.
 * \return Borrowed mutex valid for this callback, or NULL for independent owners.
 */
qsc_mutex qstp_session_callback_mutex(const qstp_connection_state* cns);

/*! \brief Encrypt a record with independent TX ownership.
 * \param cns: Connection with exclusive TX ownership; shared exflag must remain immutable.
 * \param packetout: Writable packet, payload capacity for msglen plus MAC.
 * \param message: Borrowed readable plaintext.
 * \param msglen: Plaintext bytes.
 * \return Core status. On failure the owning SDK must terminate the session.
 * \note Does not write the shared exflag on transform failure. The legacy
 * qstp_encrypt_packet API retains its original invalidation behavior.
 */
qstp_errors qstp_encrypt_packet_direction(qstp_connection_state* cns, qstp_network_packet* packetout, const uint8_t* message, size_t msglen);

#endif
