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

#ifndef QSTP_SERVER_H
#define QSTP_SERVER_H

#include "qstp.h"
#include "rcs.h"
#include "socketserver.h"

/**
 * \file server.h
 * \brief QSTP Server functions
 *
 * \details
 * This header declares functions that implement the server-side operations in the Quantum Secure Messaging Protocol (QSTP).
 * The functions defined here manage the server's lifecycle and connection handling, including key expiration checks,
 * key generation, pausing/resuming the server, and starting the multi-threaded server for both IPv4 and IPv6 networks.
 * These operations ensure that the server can properly authenticate itself, manage its connections, and handle client
 * communications according to the protocol requirements.
 *
 * \note These functions are internal and non-exportable.
 */

/*!
 * \def QSTP_SERVER_PAUSE_INTERVAL
 * \brief The pause interval (in milliseconds) used by the server pause function.
 */
#define QSTP_SERVER_PAUSE_INTERVAL 100U

/**
 * \note The legacy server is a singleton. A second concurrent listener is
 * rejected. Receive and terminal callbacks can run on different workers;
 * the listener invokes the terminal callback if worker creation fails.
 * Connection state and plaintext are borrowed only until callback return;
 * do not retain them, close the socket, dispose or reset the state, or
 * manipulate the pool. Callbacks must return promptly, including on shutdown.
 * Ratchets require both directions to be quiescent.
 */

/*! \typedef qstp_server_admission_callback
 * \brief The optional pre-key-exchange peer admission callback.
 *
 * \param source: [const struct] The accepted peer socket, borrowed during the callback.
 * \note Invoked on the listener thread; return promptly and do not close the socket.
 *
 * \return Returns true when QSTP may continue with key exchange after slot reservation; otherwise the accepted socket is closed immediately.
 */
typedef bool (*qstp_server_admission_callback)(const qsc_socket* source);

/*! \brief Optional absolute admission budget queried by the owning worker.
 * \param source Borrowed peer socket; instance is the nonzero listener generation.
 * \return Remaining milliseconds, zero when expired, UINT32_MAX when permanently unrestricted.
 * \note Must be thread-safe, return promptly and never close or retain the socket.
 */
typedef uint32_t (*qstp_server_admission_budget_callback)(const qsc_socket* source);

/**
 * \brief Notify a host after the listener socket is bound and listening.
 *
 * \param context: [void*] The caller-supplied lifecycle context.
 * \param source: [struct] The active listener socket, borrowed during the callback.
 * \note Invoked on the listener thread. Do not retain, modify or close the socket.
 */
typedef void (*qstp_server_ready_callback)(void* context,
	qsc_socket* source);

/**
 * \brief Check the expiration status of a server key.
 *
 * \details
 * This function examines the expiration time of a given QSTP server signature key to determine if the key is still valid.
 *
 * \param kset: A pointer to the QSTP server signature key to be checked.
 *
 * \return Returns true if the key is valid (i.e., not expired); otherwise, returns false.
 */
QSTP_EXPORT_API bool qstp_server_expiration_check(const qstp_server_signature_key* kset);

/**
 * \brief Print the server certificate.
 *
 * \details
 * This function prints the details of the QSTP server certificate to the standard output or to a designated
 * logging stream. It is typically used for debugging or verification of the server certificate information.
 *
 * \param cert: [const] A pointer to the QSTP server certificate.
 */
QSTP_EXPORT_API void qstp_server_certificate_print(const qstp_server_certificate* cert);

/**
 * \brief Generate a new signature key for the server.
 *
 * \details
 * This function generates a new QSTP signature key for the server. It fills in the provided server signature key structure
 * using the specified issuer name and expiration period (in days). The generated key will be used for signing operations
 * in the key exchange and authentication processes.
 *
 * \param kset: A pointer to the QSTP server signature key structure to be generated.
 * \param issuer: [const] A pointer to the issuer string; its length must match QSTP_CERTIFICATE_ISSUER_SIZE.
 * \param exp: The expiration period (in days) for which the key will be valid.
 * \note Legacy entry point; output is cleared on failure. Use the checked variant to obtain failure status.
 */
QSTP_EXPORT_API void qstp_server_key_generate(qstp_server_signature_key* kset, const char issuer[QSTP_CERTIFICATE_ISSUER_SIZE], uint32_t exp);

/*!
 * \brief Generate a native server key with checked failure reporting.
 * \param kset: Caller-owned output; securely cleared on every failure.
 * \param issuer: Borrowed QSTP_CERTIFICATE_ISSUER_SIZE-byte issuer field.
 * \param exp: Requested validity in days, within the QSTP limits.
 * \return qstp_error_none on success; invalid input, invalid period, random
 * failure or key-generation failure otherwise (including RNG failure within the signature generator).
 * \note Synchronous; inputs must not overlap output. The caller must keep inputs stable.
 */
QSTP_EXPORT_API qstp_errors qstp_server_key_generate_ex(qstp_server_signature_key* kset, const char issuer[QSTP_CERTIFICATE_ISSUER_SIZE], uint32_t exp);

/**
 * \brief Pause the server, suspending new connection joins.
 *
 * \details
 * This function temporarily suspends the server's listener, preventing new clients from joining.
 * Existing connections are maintained while the server is paused.
 */
QSTP_EXPORT_API void qstp_server_pause(void);

/**
 * \brief Quit the server, closing all active connections.
 *
 * \details
 * This function atomically requests shutdown; it does not close a socket.
 * The listener stops accepting, wakes blocked worker socket I/O, joins every
 * worker and releases the pool and listener. Invoke after the readiness callback.
 * Shutdown does not preempt application callbacks; they must return promptly.
 *
 * \param source: The listener socket associated with the server. The parameter is
 * retained for API compatibility and is not modified by this function.
 */
QSTP_EXPORT_API void qstp_server_quit(qsc_socket* source);

/**
 * \brief Resume the server listener function from a paused state.
 *
 * \details
 * This function resumes the server's listener after it has been paused, allowing new client connections to be accepted.
 */
QSTP_EXPORT_API void qstp_server_resume(void);

/**
 * \brief Start the IPv4 multi-threaded server.
 *
 * \details
 * This function starts the QSTP server on an IPv4 network interface using a multi-threaded model.
 * It listens for incoming client connections on the specified listener socket and uses the provided QSTP
 * private key for authentication and key exchange. The function also accepts callback functions to process
 * incoming data and handle disconnect events.
 *
 * \param source: A pointer to the listener server socket.
 * \param address: [const] A pointer to the IPv4 address used by the listener.
 * \param port: The TCP port used by the listener.
 * \param kset: [const] A pointer to the QSTP server signature key (private key) used for authentication.
 * \param admission_callback: An optional callback invoked after accept and before key exchange.
 * \param receive_callback: Plaintext callback on the connection worker; state and message are borrowed for the call.
 * \param disconnect_callback: Terminal callback for each reserved connection slot, including handshake failure.
 *
 * \return Returns a value of type \c qstp_errors indicating the outcome of starting the IPv4 server.
 */
QSTP_EXPORT_API qstp_errors qstp_server_start_ipv4(qsc_socket* source,
	const qsc_ipinfo_ipv4_address* address,
	uint16_t port,
	const qstp_server_signature_key* kset,
	qstp_server_admission_callback admission_callback,
	void (*receive_callback)(qstp_connection_state*, const char*, size_t),
	void (*disconnect_callback)(qstp_connection_state*));

/**
 * \brief Start the IPv4 server with a listener-readiness callback.
 *
 * The readiness callback is invoked only after socket creation, binding,
 * listening, connection-state initialization, and server-run initialization
 * have completed. It permits service hosts to publish an accurate running
 * state and to request shutdown without racing listener creation.
 *
 * \param source: A pointer to the listener server socket.
 * \param address: [const] A pointer to the IPv4 listener address.
 * \param port: The TCP listener port.
 * \param kset: [const] The QSTP server signing key.
 * \param admission_callback: Optional pre-key-exchange admission callback.
 * \param receive_callback: Plaintext receive callback.
 * \param disconnect_callback: Connection-disconnect callback.
 * \param ready_callback: Optional listener-readiness callback.
 * \param ready_context: Caller context supplied to the readiness callback.
 *
 * \return Returns the QSTP server status.
 */
QSTP_EXPORT_API qstp_errors qstp_server_start_ipv4_ex(qsc_socket* source,
	const qsc_ipinfo_ipv4_address* address,
	uint16_t port,
	const qstp_server_signature_key* kset,
	qstp_server_admission_callback admission_callback,
	void (*receive_callback)(qstp_connection_state*, const char*, size_t),
	void (*disconnect_callback)(qstp_connection_state*),
	qstp_server_ready_callback ready_callback,
	void* ready_context);

/*! \brief Start the IPv4 server with a generation-qualified admission budget.
 * \param source Writable listener socket, owned by the calling listener.
 * \param address Borrowed listener address.
 * \param port TCP listener port.
 * \param kset Borrowed server signing key, valid until workers join.
 * \param admission_callback Optional admission callback after slot allocation.
 * \param budget_callback Optional absolute pre-authentication budget callback.
 * \param receive_callback Required plaintext callback, borrowed data.
 * \param disconnect_callback Terminal callback once per admitted connection.
 * \param ready_callback Optional listener readiness callback.
 * \param ready_context Borrowed readiness context.
 * \return Listener status; individual peer failures do not stop the listener.
 */
QSTP_EXPORT_API qstp_errors qstp_server_start_ipv4_guarded(qsc_socket* source,
	const qsc_ipinfo_ipv4_address* address,
	uint16_t port,
	const qstp_server_signature_key* kset,
	qstp_server_admission_callback admission_callback,
	qstp_server_admission_budget_callback budget_callback,
	void (*receive_callback)(qstp_connection_state*, const char*, size_t),
	void (*disconnect_callback)(qstp_connection_state*),
	qstp_server_ready_callback ready_callback,
	void* ready_context);

/**
 * \brief Start the IPv6 multi-threaded server.
 *
 * \details
 * This function starts the QSTP server on an IPv6 network interface using a multi-threaded model.
 * It listens for incoming client connections on the specified listener socket and uses the provided QSTP
 * private key for authentication and key exchange. The function also accepts callback functions to process
 * incoming data and handle disconnect events.
 *
 * \param source: A pointer to the listener server socket.
 * \param address: [const] A pointer to the IPv6 address used by the listener.
 * \param port: The TCP port used by the listener.
 * \param kset: [const] A pointer to the QSTP server signature key (private key) used for authentication.
 * \param admission_callback: An optional callback invoked after accept and before key exchange.
 * \param receive_callback: Plaintext callback on the connection worker; state and message are borrowed for the call.
 * \param disconnect_callback: Terminal callback for each reserved connection slot, including handshake failure.
 *
 * \return Returns a value of type \c qstp_errors indicating the outcome of starting the IPv6 server.
 */
QSTP_EXPORT_API qstp_errors qstp_server_start_ipv6(qsc_socket* source,
	const qsc_ipinfo_ipv6_address* address,
	uint16_t port,
	const qstp_server_signature_key* kset,
	qstp_server_admission_callback admission_callback,
	void (*receive_callback)(qstp_connection_state*, const char*, size_t),
	void (*disconnect_callback)(qstp_connection_state*));

/** Start the IPv6 server with a listener-readiness callback. */
QSTP_EXPORT_API qstp_errors qstp_server_start_ipv6_ex(qsc_socket* source,
	const qsc_ipinfo_ipv6_address* address,
	uint16_t port,
	const qstp_server_signature_key* kset,
	qstp_server_admission_callback admission_callback,
	void (*receive_callback)(qstp_connection_state*, const char*, size_t),
	void (*disconnect_callback)(qstp_connection_state*),
	qstp_server_ready_callback ready_callback,
	void* ready_context);

/*! \brief Start the IPv6 server with a generation-qualified admission budget.
 * \param source Writable listener socket, owned by the calling listener.
 * \param address Borrowed listener address.
 * \param port TCP listener port.
 * \param kset Borrowed server signing key, valid until workers join.
 * \param admission_callback Optional admission callback after slot allocation.
 * \param budget_callback Optional absolute pre-authentication budget callback.
 * \param receive_callback Required plaintext callback, borrowed data.
 * \param disconnect_callback Terminal callback once per admitted connection.
 * \param ready_callback Optional listener readiness callback.
 * \param ready_context Borrowed readiness context.
 * \return Listener status; individual peer failures do not stop the listener.
 */
QSTP_EXPORT_API qstp_errors qstp_server_start_ipv6_guarded(qsc_socket* source,
	const qsc_ipinfo_ipv6_address* address,
	uint16_t port,
	const qstp_server_signature_key* kset,
	qstp_server_admission_callback admission_callback,
	qstp_server_admission_budget_callback budget_callback,
	void (*receive_callback)(qstp_connection_state*, const char*, size_t),
	void (*disconnect_callback)(qstp_connection_state*),
	qstp_server_ready_callback ready_callback,
	void* ready_context);

#endif
