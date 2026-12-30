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

/*! \file peer.c
 * \brief One side of the public Linux profile 03 process-pair contract check.
 * \details A single thread owns both endpoints. The isolated controller
 * supplies two connected TCP descriptors and a local provisioning socket.
 * Only public certificates cross the latter. All credentials are disposable.
 */
#include "client.h"
#include "kex.h"
#include "logger.h"
#include "memutils.h"
#include "root.h"
#include "server.h"
#include "socketbase.h"
#include "transport.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

#if !defined(QSC_SYSTEM_OS_LINUX)
#	error The isolated peer harness requires Linux inherited sockets.
#endif

/*! \brief Initialize a fresh single-owner state using an inherited Linux descriptor.
 * \param cns Writable zeroed connection. Receives ownership on success.
 * \param text Borrowed decimal argument with a terminating zero.
 * \param client True for the receive role used by the native client.
 * \return True for a connected descriptor above the standard streams.
 */
static bool peer_open(qstp_connection_state* cns, const char* text, bool client)
{
	char* end;
	long fd;
	bool res;

	errno = 0;
	fd = strtol(text, &end, 10);
	res = errno == 0 && end != text && *end == '\0' && fd > 2L && fd <= INT32_MAX;

	if (res == true)
	{
		cns->receiver = client;
		cns->target.connection = (socket_t)fd;
		cns->target.connection_status = qsc_socket_state_connected;
		cns->target.socket_protocol = qsc_socket_protocol_tcp;
		cns->target.socket_transport = qsc_socket_transport_stream;
		cns->target.address_family = qsc_socket_address_family_ipv4;
		res = qsc_socket_is_connected(&cns->target);
	}

	return res;
}

/*! \brief Generate disposable credentials on the server and transfer public fields over a separate inherited socket.
 * \param channel Borrowed provisioning socket, exclusive to the two peers.
 * \param client True to import the issued public certificates.
 * \param root Writable public root.
 * \param cert Writable public server certificate.
 * \param key Caller-owned temporary server key, unused by the client.
 * \return True when the public credential pair verifies on this endpoint.
 */
static bool peer_enroll(const qsc_socket* channel, bool client, qstp_root_certificate* root, qstp_server_certificate* cert, qstp_server_signature_key* key)
{
	uint8_t wire[QSTP_ROOT_CERTIFICATE_SIZE + QSTP_SERVER_CERTIFICATE_SIZE] = { 0U };
	bool res;

	if (client == true)
	{
		res = qsc_socket_receive_all(channel, wire, sizeof(wire), qsc_socket_receive_flag_none) == sizeof(wire);

		if (res == true)
		{
			qstp_root_certificate_deserialize(root, wire);
			qstp_server_certificate_deserialize(cert, wire + QSTP_ROOT_CERTIFICATE_SIZE);
		}
	}
	else
	{
		qstp_root_signature_key authority = { 0 };
		const char issuer[QSTP_CERTIFICATE_ISSUER_SIZE] = "QSTP PA02 peer";

		res = qstp_root_key_generate_ex(&authority, issuer, 3U) == qstp_error_none &&
			qstp_root_certificate_extract_ex(root, &authority) == qstp_error_none &&
			qstp_server_key_generate_ex(key, issuer, 2U) == qstp_error_none &&
			qstp_server_certificate_extract_ex(cert, key) == qstp_error_none &&
			qstp_server_root_certificate_sign_ex(cert, root, authority.sigkey) == qstp_error_none;
		qsc_memutils_secure_erase(&authority, sizeof(authority));

		if (res == true)
		{
			qstp_server_root_certificate_hash(key->schash, root, cert);
			qstp_root_certificate_serialize(wire, root);
			qstp_server_certificate_serialize(wire + QSTP_ROOT_CERTIFICATE_SIZE, cert);
			res = qsc_socket_send_all(channel, wire, sizeof(wire), qsc_socket_send_flag_none) == sizeof(wire);
		}
	}

	return res && qstp_server_root_certificate_verify(root, cert);
}

/*! \brief Establish one native stream with the provisioned identity.
 * \param cns Exclusive initialized state, disposed by the driver on any failure.
 * \param root Borrowed provisioned root.
 * \param cert Borrowed trusted server certificate.
 * \param key Borrowed server key, unused on the client.
 * \return True only after both handshake counters reach two.
 */
static bool peer_establish(qstp_connection_state* cns, const qstp_root_certificate* root, const qstp_server_certificate* cert, const qstp_server_signature_key* key)
{
	qstp_errors err;

	if (cns->receiver == true)
	{
		qstp_kex_client_state state = { 0 };

		qstp_server_root_certificate_hash(state.schash, root, cert);
		qsc_memutils_copy(state.serial, cert->serial, sizeof(state.serial));
		qsc_memutils_copy(state.verkey, cert->verkey, sizeof(state.verkey));
		state.expiration = cert->expiration.to;
		err = qstp_kex_client_key_exchange(&state, cns);
	}
	else
	{
		qstp_kex_server_state state = { 0 };

		qsc_memutils_copy(state.schash, key->schash, sizeof(state.schash));
		qsc_memutils_copy(state.serial, key->serial, sizeof(state.serial));
		qsc_memutils_copy(state.sigkey, key->sigkey, sizeof(state.sigkey));
		qsc_memutils_copy(state.verkey, key->verkey, sizeof(state.verkey));
		state.expiration = key->expiration.to;
		err = qstp_kex_server_key_exchange(&state, cns);
	}

	printf("KEX status=%u tx=%llu rx=%llu\n", (unsigned int)err, (unsigned long long)cns->txseq, (unsigned long long)cns->rxseq);

	return err == qstp_error_none && cns->exflag == qstp_flag_session_established && cns->txseq == 2U && cns->rxseq == 2U;
}

/*! \brief Send or authenticate an eight-byte channel-specific application marker.
 * \param cns Exclusive established connection.
 * \param stream Public channel label A or B.
 * \param step Public exchange generation.
 * \param send True for transmit, false for receive and comparison.
 * \return True on exact native transfer and a matching application marker.
 * \note Emit only the public header and synthetic marker for independent decoding.
 */
static bool peer_record(qstp_connection_state* cns, char stream, uint8_t step, bool send)
{
	qstp_network_packet pkt = { 0 };
	const char origin = (send == cns->receiver) ? 'C' : 'S';
	const uint8_t data[8U] = { (uint8_t)stream, 0U, (uint8_t)origin, 0xFFU, step, 0x93U, 0x11U, 0U };
	uint8_t wire[QSTP_PACKET_HEADER_SIZE + sizeof(data) + QSTP_MACTAG_SIZE] = { 0U };
	uint8_t output[sizeof(data)] = { 0U };
	size_t length;
	bool res;

	pkt.pmessage = wire + QSTP_PACKET_HEADER_SIZE;
	length = 0U;

	if (send == true)
	{
		res = qstp_encrypt_packet(cns, &pkt, data, sizeof(data)) == qstp_error_none;

		if (res == true)
		{
			qstp_packet_header_serialize(&pkt, wire);
			res = qsc_socket_send_all(&cns->target, wire, sizeof(wire), qsc_socket_send_flag_none) == sizeof(wire);
		}
	}
	else
	{
		res = qsc_socket_receive_all(&cns->target, wire, sizeof(wire), qsc_socket_receive_flag_none) == sizeof(wire);

		if (res == true)
		{
			qstp_packet_header_deserialize(wire, &pkt);
			pkt.pmessage = wire + QSTP_PACKET_HEADER_SIZE;
			res = pkt.msglen == sizeof(data) + QSTP_MACTAG_SIZE &&
				qstp_decrypt_packet(cns, output, &length, &pkt) == qstp_error_none &&
				length == sizeof(data) && qsc_memutils_are_equal(data, output, sizeof(data));
		}
	}

	if (res == true)
	{
		printf("RECORD %s %c %u ", send ? "TX" : "RX", stream, (unsigned int)step);

		for (size_t i = 0U; i < QSTP_PACKET_HEADER_SIZE; ++i)
		{
			printf("%02x", (unsigned int)wire[i]);
		}

		printf(" ");

		for (size_t i = 0U; i < sizeof(data); ++i)
		{
			printf("%02x", (unsigned int)(send ? data[i] : output[i]));
		}

		printf("\n");
	}
	else
	{
		printf("[FAIL] RECORD %c %s generation %u\n", stream, send ? "TX" : "RX", (unsigned int)step);
	}

	return res;
}

/*! \brief Verify overlapping native connections with opposite reply order.
 * \param a First live connection, borrowed exclusively.
 * \param b Second live connection, borrowed exclusively.
 * \return True when each connection independently delivers both markers.
 */
static bool peer_overlap_test(qstp_connection_state* a, qstp_connection_state* b)
{
	bool res;

	if (a->receiver == true)
	{
		res = peer_record(a, 'A', 1U, true) && peer_record(b, 'B', 1U, true) &&
			peer_record(b, 'B', 1U, false) && peer_record(a, 'A', 1U, false);
	}
	else
	{
		res = peer_record(a, 'A', 1U, false) && peer_record(b, 'B', 1U, false) &&
			peer_record(b, 'B', 1U, true) && peer_record(a, 'A', 1U, true);
	}

	return res && a->rxseq == 3U && a->txseq == 3U && b->rxseq == 3U && b->txseq == 3U;
}

/*! \brief Apply one coordinated update on connection A.
 * \param a Exclusive connection in the initial traffic epoch.
 * \return True for a complete send or authenticated receive at ordinal four.
 */
static bool peer_update_test(qstp_connection_state* a)
{
	bool res;

	if (a->receiver == true)
	{
		res = qstp_send_symmetric_ratchet_request_transport(a, NULL) && a->txseq == 4U;
	}
	else
	{
		uint8_t wire[QSTP_PACKET_HEADER_SIZE + QSTP_RTOK_SIZE + QSTP_MACTAG_SIZE] = { 0U };
		qstp_network_packet pkt = { 0 };

		res = qsc_socket_receive_all(&a->target, wire, sizeof(wire), qsc_socket_receive_flag_none) == sizeof(wire);

		if (res == true)
		{
			qstp_packet_header_deserialize(wire, &pkt);
			pkt.pmessage = wire + QSTP_PACKET_HEADER_SIZE;
			res = qstp_receive_symmetric_ratchet_request(a, &pkt) && a->rxseq == 4U;
		}
	}

	return res;
}

/*! \brief Model an application cancelling its own write before any bytes are sent.
 * \param context Borrowed pointer to the local operation flag.
 * \param sock Unused borrowed socket.
 * \param input Unused borrowed serialized record of length bytes.
 * \param length Offered transfer size.
 * \param progress Writable count set to zero.
 * \return Local transport error. The single-threaded hook performs no I/O.
 */
static qsc_socket_exceptions peer_cancel(void* context, const qsc_socket* sock, const uint8_t* input, size_t length, size_t* progress)
{
	(void)sock;
	(void)input;
	*(bool*)context = length == QSTP_PACKET_HEADER_SIZE + QSTP_RTOK_SIZE + QSTP_MACTAG_SIZE;
	*progress = 0U;

	return qsc_socket_exception_error;
}

/*! \brief Retire stream B after a locally cancelled update and observe EOF at the peer.
 * \param b Exclusive stream, closed here on the client.
 * \return True if cancellation is terminal with no sequence advance or if the server observed orderly EOF.
 */
static bool peer_cancel_test(qstp_connection_state* b)
{
	bool res;

	if (b->receiver == true)
	{
		qstp_transport transport = { 0 };
		bool called;

		called = false;
		transport.context = &called;
		transport.send = peer_cancel;
		res = qstp_send_symmetric_ratchet_request_transport(b, &transport) == false &&
			called && b->txseq == 3U && b->exflag == qstp_flag_none;
		res = qsc_socket_close_socket(&b->target) == qsc_socket_exception_success && res;
	}
	else
	{
		uint8_t byte;

		res = recv(b->target.connection, &byte, sizeof(byte), 0) == 0 && b->rxseq == 3U;
	}

	return res;
}

/*! \brief Confirm channel A in both directions after the other channel retires.
 * \param a Exclusive updated connection.
 * \return True if complementary post-update traffic and counters agree.
 */
static bool peer_continuity_test(qstp_connection_state* a)
{
	bool res;

	res = peer_record(a, 'A', 2U, a->receiver) && peer_record(a, 'A', 2U, !a->receiver);

	return res && a->txseq == (a->receiver ? 5U : 4U) && a->rxseq == (a->receiver ? 4U : 5U);
}

/*! \brief Exchange authenticated close notifications over the updated connection.
 * \param a Exclusive updated connection, retained for driver cleanup.
 * \return True for a sent notification and verified peer status.
 */
static bool peer_close_test(qstp_connection_state* a)
{
	uint8_t wire[QSTP_PACKET_HEADER_SIZE + QSTP_MACTAG_SIZE + 1U] = { 0U };
	qstp_errors cause;
	bool res;

	cause = qstp_error_invalid_input;
	res = qstp_connection_notify_transport(a, qstp_error_none, NULL) &&
		qsc_socket_receive_all(&a->target, wire, sizeof(wire), qsc_socket_receive_flag_none) == sizeof(wire) &&
		qstp_decrypt_error_message(&cause, a, wire) && cause == qstp_error_none;

	return res && a->txseq == (a->receiver ? 6U : 5U) && a->rxseq == (a->receiver ? 5U : 6U);
}

/*! \brief Check reference lifetime and one public marker in the production file logger.
 * \param path Absolute disposable file path owned by the controller.
 * \return True if nested acquisition, one append and final deactivation succeed.
 */
static bool peer_logger_test(const char* path)
{
	bool res;

	res = qstp_logger_initialize_ex(path);

	if (res == true)
	{
		size_t prior;

		prior = qstp_logger_size();
		res = prior > 0U && qstp_logger_initialize_ex(path);

		if (res == true)
		{
			qstp_logger_dispose();
			res = qstp_logger_exists() && qstp_logger_write("QSTP public peer complete") && qstp_logger_size() > prior;
		}

		qstp_logger_dispose();
		res = res && !qstp_logger_exists();
	}

	return res;
}

/*! \brief Run a single Linux endpoint with disposable identities.
 * \param argc Six arguments including the executable.
 * \param argv Borrowed role, two TCP descriptors, provisioning descriptor and log file path.
 * \return Zero only when each phase succeeds. No blocking console input.
 */
int main(int argc, char** argv)
{
	qstp_connection_state a = { 0 };
	qstp_connection_state b = { 0 };
	qstp_connection_state channel = { 0 };
	qstp_root_certificate root = { 0 };
	qstp_server_certificate cert = { 0 };
	qstp_server_signature_key key = { 0 };
	bool client;
	bool res;

	if (argc != 6 || (argv[1][0] != 'C' && argv[1][0] != 'S') || argv[1][1] != '\0')
	{
		return EXIT_FAILURE;
	}

	client = argv[1][0] == 'C';
	a.target.connection = QSC_UNINITIALIZED_SOCKET;
	b.target.connection = QSC_UNINITIALIZED_SOCKET;
	channel.target.connection = QSC_UNINITIALIZED_SOCKET;
	printf("QSTP public peer %c pid=%ld profile=%s\n", argv[1][0], (long)getpid(), QSTP_PROTOCOL_SET_STRING);
	res = QSTP_CONFIGURATION_SET == 3U && peer_open(&a, argv[2], client) && peer_open(&b, argv[3], client) &&
		peer_open(&channel, argv[4], client) && peer_enroll(&channel.target, client, &root, &cert, &key) &&
		peer_establish(&a, &root, &cert, &key) && peer_establish(&b, &root, &cert, &key);
	qsc_memutils_secure_erase(&key, sizeof(key));

	if (res == false)
	{
		printf("[FAIL] SETUP profile, enrollment or overlapping handshakes\n");
	}
	else if (peer_overlap_test(&a, &b) == true)
	{
		printf("[PASS] AT-07 independent overlapping streams\n");
	}
	else
	{
		printf("[FAIL] AT-07 application markers or counters\n");
		res = false;
	}

	if (res == true)
	{
		if (peer_update_test(&a) == true)
		{
			printf("[PASS] AT-08-A ordered update\n");
		}
		else
		{
			printf("[FAIL] AT-08-A update delivery or counter\n");
			res = false;
		}
	}

	if (res == true)
	{
		if (peer_cancel_test(&b) == true)
		{
			printf("[PASS] AT-08-B local cancellation and peer retirement\n");
		}
		else
		{
			printf("[FAIL] AT-08-B cancellation outcome or EOF\n");
			res = false;
		}
	}

	if (res == true)
	{
		if (peer_continuity_test(&a) == true)
		{
			printf("[PASS] AT-15-A authenticated post-update data\n");
		}
		else
		{
			printf("[FAIL] AT-15-A post-update delivery or counter\n");
			res = false;
		}
	}

	if (res == true)
	{
		if (peer_close_test(&a) == true)
		{
			printf("[PASS] AT-15-B reciprocal authenticated close\n");
		}
		else
		{
			printf("[FAIL] AT-15-B peer status or final counter\n");
			res = false;
		}
	}

	if (channel.target.connection != QSC_UNINITIALIZED_SOCKET)
	{
		(void)qsc_socket_close_socket(&channel.target);
	}

	if (a.target.connection != QSC_UNINITIALIZED_SOCKET)
	{
		(void)qsc_socket_close_socket(&a.target);
	}

	if (b.target.connection != QSC_UNINITIALIZED_SOCKET)
	{
		(void)qsc_socket_close_socket(&b.target);
	}

	qstp_connection_state_dispose(&a);
	qstp_connection_state_dispose(&b);

	if (peer_logger_test(argv[5]) == true)
	{
		printf("[PASS] SR-04 isolated production logger lifetime\n");
	}
	else
	{
		printf("[FAIL] SR-04 logger acquire, append or release\n");
		res = false;
	}

	printf("Peer summary %s\n", res ? "PASS 6/6" : "FAIL");

	return res ? EXIT_SUCCESS : EXIT_FAILURE;
}
