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


/*! \file ownership.c
 * \brief Local resource ownership contracts for the public Linux build.
 * \details This GNU link-time fixture uses one thread. Each setup failure
 * is consumed once. No peer sends data and no handshake worker is launched.
 */
#include "async.h"
#include "connections.h"
#include "ipinfo.h"
#include "logger.h"
#include "memutils.h"
#include "server.h"
#include "socketbase.h"
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>

/*! \brief Original QSC mutex constructor, available through GNU ld.
 * \return An owned mutex or NULL on failure.
 */
extern qsc_mutex __real_qsc_async_mutex_create(void);

/*! \brief Original QSC aligned allocator.
 * \param align Byte alignment.
 * \param length Requested bytes.
 * \return Owned aligned storage or NULL.
 */
extern void* __real_qsc_memutils_aligned_alloc(int32_t align, size_t length);

/*! \brief Original QSC allocator.
 * \param length Requested bytes.
 * \return Owned ordinary storage or NULL.
 */
extern void* __real_qsc_memutils_malloc(size_t length);

/*! \brief One-shot mutex setup failure on the driver thread. */
static bool m_mutex;
/*! \brief One-shot state allocation failure on the driver thread. */
static bool m_states;
/*! \brief One-shot reservation map failure on the driver thread. */
static bool m_flags;
/*! \brief One-shot receiver allocation failure set by the listener. */
static bool m_receiver;
/*! \brief Number of launch requests declined by the fixture. */
static size_t m_launches;
/*! \brief Number of individual admission decisions. */
static size_t m_decisions;
/*! \brief Number of terminal callbacks for admitted connections. */
static size_t m_terminals;
/*! \brief Last nonzero socket generation observed at admission. */
static uint32_t m_generation;
/*! \brief Listener-only callback invariant, false on any contract mismatch. */
static bool m_valid;
/*! \brief Single listener owned by the driver. */
static qsc_socket m_listener;
/*! \brief Three local endpoints held until the listener returns. */
static qsc_socket m_local[3U];

/*! \brief Decline one pool mutex creation, forwarding all other requests.
 * \return Owned original mutex or NULL for the selected failure.
 */
qsc_mutex __wrap_qsc_async_mutex_create(void)
{
	if (m_mutex == true)
	{
		m_mutex = false;
		return NULL;
	}

	return __real_qsc_async_mutex_create();
}

/*! \brief Decline one aligned state allocation in the seven-slot fixture.
 * \param align Requested alignment in bytes.
 * \param length Requested size in bytes.
 * \return NULL on the selected allocation or the original owned result.
 */
void* __wrap_qsc_memutils_aligned_alloc(int32_t align, size_t length)
{
	if (m_states && align == 64 && length == 7U * sizeof(qstp_connection_state))
	{
		m_states = false;
		return NULL;
	}

	return __real_qsc_memutils_aligned_alloc(align, length);
}

/*! \brief Decline the reservation map or the receiver allocation immediately after admission.
 * \param length Requested size in bytes.
 * \return NULL on a selected failure or the original owned result.
 */
void* __wrap_qsc_memutils_malloc(size_t length)
{
	if (m_flags && length == 7U * sizeof(bool))
	{
		m_flags = false;
		return NULL;
	}

	if (m_receiver == true)
	{
		m_receiver = false;
		return NULL;
	}

	return __real_qsc_memutils_malloc(length);
}

/*! \brief Reproduce an unavailable listener worker without launching a thread.
 * \param func Unused entry point, never invoked.
 * \param state Borrowed startup context, retained by the listener for cleanup.
 * \return The QSC null thread value.
 */
qsc_thread __wrap_qsc_async_thread_create(void (*func)(void*), void* state)
{
	(void)func;
	(void)state;
	++m_launches;

	return (qsc_thread)0;
}

/*! \brief Check the externally visible state after a failed setup.
 * \return True when the one-shot request was consumed and no pool is published.
 * \note Only the driver owns the pool during initialization and disposal.
 */
static bool ownership_unpublished(void)
{
	bool res;

	res = !qstp_connections_initialize(7U) && !m_mutex && !m_states && !m_flags &&
		qstp_connections_size() == 0U && qstp_connections_available() == 0U &&
		qstp_connections_next() == NULL && qstp_connections_index(0U) == NULL;
	qstp_connections_dispose();

	return res;
}

/*! \brief Check failed mutex creation before any pool storage exists.
 * \return True if the failed setup published no pool.
 */
static bool ownership_mutex_test(void)
{
	m_mutex = true;

	return ownership_unpublished();
}

/*! \brief Check failed creation of the aligned state array.
 * \return True if the failed setup published no pool.
 */
static bool ownership_states_test(void)
{
	m_states = true;

	return ownership_unpublished();
}

/*! \brief Check failed creation of the reservation map after state allocation.
 * \return True if the failed setup published no pool.
 */
static bool ownership_map_test(void)
{
	m_flags = true;

	return ownership_unpublished();
}

/*! \brief Verify recovery, full occupancy and the exclusive release of one slot.
 * \return True for a complete reservation cycle and clean disposal.
 * \note No sockets or keys are used. The driver is the sole pool owner.
 */
static bool ownership_capacity_test(void)
{
	qstp_connection_state* selected;
	bool res;

	selected = NULL;
	res = qstp_connections_initialize(QSTP_CONNECTIONS_MAX);

	for (uint32_t i = 0U; i < QSTP_CONNECTIONS_MAX && res; ++i)
	{
		qstp_connection_state* slot;

		slot = qstp_connections_next();
		res = slot != NULL && slot->cid == i && slot == qstp_connections_get(i) &&
			qstp_connections_active(i) && slot == qstp_connections_index(i);

		if (res && i == QSTP_CONNECTIONS_MAX / 2U)
		{
			selected = slot;
			selected->txseq = 11U;
			selected->rxseq = 12U;
		}
	}

	res = res && selected != NULL && qstp_connections_size() == QSTP_CONNECTIONS_MAX &&
		qstp_connections_full() && qstp_connections_next() == NULL && qstp_connections_available() == 0U;

	if (res == true)
	{
		const uint32_t cid = selected->cid;
		qstp_connection_state* fresh;

		qstp_connections_reset(cid);
		res = !qstp_connections_full() && qstp_connections_available() == 1U &&
			qstp_connections_get(cid) == NULL && !qstp_connections_active(cid);
		fresh = qstp_connections_next();
		res = res && fresh != NULL && fresh->cid == cid && fresh->txseq == 0U && fresh->rxseq == 0U &&
			fresh->target.connection == QSC_UNINITIALIZED_SOCKET && qstp_connections_full();
	}

	qstp_connections_clear();
	res = res && qstp_connections_available() == QSTP_CONNECTIONS_MAX;
	qstp_connections_dispose();

	return res && qstp_connections_size() == 0U;
}

/*! \brief Establish three local TCP connections after successful listen.
 * \param context Borrowed address of the selected host-order port.
 * \param source Listener owned by the driver, used only to request termination on error.
 */
static void ownership_ready(void* context, qsc_socket* source)
{
	qsc_ipinfo_ipv4_address address;

	address = qsc_ipinfo_ipv4_address_loopback();

	for (size_t i = 0U; i < 3U && m_valid; ++i)
	{
		m_valid = qsc_socket_create(&m_local[i], qsc_socket_address_family_ipv4,
			qsc_socket_transport_stream, qsc_socket_protocol_tcp) == qsc_socket_exception_success &&
			qsc_socket_connect_ipv4(&m_local[i], &address, *(const uint16_t*)context) == qsc_socket_exception_success;
	}

	if (m_valid == false)
	{
		qstp_server_quit(source);
	}
}

/*! \brief Check slot recycling between two setup failures and a policy refusal.
 * \param peer Borrowed endpoint, valid only until the callback returns.
 * \return True to admit the first two peers. The third ends the observation.
 */
static bool ownership_admit(const qsc_socket* peer)
{
	m_valid = m_valid && m_decisions == m_terminals && peer->instance != 0U &&
		peer->instance != m_generation && qstp_connections_available() == QSTP_CONNECTIONS_MAX - 1U;
	m_generation = peer->instance;
	++m_decisions;

	if (m_decisions == 1U)
	{
		m_receiver = true;
	}
	else if (m_decisions == 3U)
	{
		qstp_server_quit(&m_listener);
		return false;
	}

	return true;
}

/*! \brief Account for one terminal callback before its slot is released.
 * \param state Borrowed admission state, never retained.
 */
static void ownership_terminal(qstp_connection_state* state)
{
	++m_terminals;
	m_valid = m_valid && !m_receiver && m_terminals == m_decisions &&
		m_launches == m_terminals - 1U && state->target.instance == m_generation &&
		qstp_connections_get(state->cid) == state;
}

/*! \brief Mark an unexpected application delivery in this pre-handshake fixture.
 * \param state Unused borrowed connection.
 * \param data Unused borrowed application data.
 * \param length Data length in bytes.
 */
static void ownership_delivery(qstp_connection_state* state, const char* data, size_t length)
{
	(void)state;
	(void)data;
	(void)length;
	m_valid = false;
}

/*! \brief Verify cleanup before worker launch, distinct admissions and policy refusal.
 * \param port Unprivileged local port selected by the hosted controller.
 * \return True for two terminal callbacks, three peer closures and no remaining pool.
 * \note The nonzero public hash is a fixture sentinel. No signing operation or key exchange occurs.
 */
static bool ownership_listener_test(uint16_t port)
{
	qstp_server_signature_key key = { 0 };
	qsc_ipinfo_ipv4_address address;
	qstp_errors status;
	bool res;

	key.schash[0U] = 1U;
	m_valid = true;
	address = qsc_ipinfo_ipv4_address_loopback();

	for (size_t i = 0U; i < 3U; ++i)
	{
		qsc_socket_clear_socket(&m_local[i]);
	}

	status = qstp_server_start_ipv4_ex(&m_listener, &address, port, &key, ownership_admit,
		ownership_delivery, ownership_terminal, ownership_ready, &port);
	res = status == qstp_error_none && m_valid && m_decisions == 3U && m_terminals == 2U &&
		m_launches == 1U && qstp_connections_size() == 0U && m_listener.connection == QSC_UNINITIALIZED_SOCKET;

	for (size_t i = 0U; i < 3U; ++i)
	{
		if (m_local[i].connection != QSC_UNINITIALIZED_SOCKET)
		{
			uint8_t byte;

			res = recv(m_local[i].connection, &byte, sizeof(byte), 0) == 0 && res;
			res = qsc_socket_close_socket(&m_local[i]) == qsc_socket_exception_success && res;
		}
		else
		{
			res = false;
		}
	}

	printf("Listener status=%u decisions=%zu terminal=%zu launch=%zu valid=%d\n",
		(unsigned int)status, m_decisions, m_terminals, m_launches, m_valid);

	return res;
}

/*! \brief Run the single-owner resource cases in explicit order.
 * \param argc Three arguments including the executable.
 * \param argv Borrowed executable name, local port and absolute temporary logger path.
 * \return EXIT_SUCCESS only after five passing cases and final logger release.
 */
int main(int argc, char** argv)
{
	char* end;
	unsigned long port;
	size_t passed;

	printf("QSTP Linux profile 03 resource ownership\n");

	if (argc != 3 || QSTP_CONFIGURATION_SET != 3U)
	{
		return EXIT_FAILURE;
	}

	port = strtoul(argv[1], &end, 10);

	if (*end != '\0' || port < 1024UL || port > UINT16_MAX || !qstp_logger_initialize_ex(argv[2]))
	{
		return EXIT_FAILURE;
	}

	passed = 0U;

	if (ownership_mutex_test() == true)
	{
		printf("[PASS] OWN-01A mutex unavailable before allocation\n");
		++passed;
	}
	else
	{
		printf("[FAIL] OWN-01A expected no published pool after mutex refusal\n");
	}

	if (ownership_states_test() == true)
	{
		printf("[PASS] OWN-01B aligned storage unavailable\n");
		++passed;
	}
	else
	{
		printf("[FAIL] OWN-01B expected no published pool after state allocation refusal\n");
	}

	if (ownership_map_test() == true)
	{
		printf("[PASS] OWN-01C reservation map unavailable\n");
		++passed;
	}
	else
	{
		printf("[FAIL] OWN-01C expected no published pool after map allocation refusal\n");
	}

	if (ownership_capacity_test() == true)
	{
		printf("[PASS] OWN-02 full capacity and clean middle slot reuse\n");
		++passed;
	}
	else
	{
		printf("[FAIL] OWN-02 occupancy, slot identity or retirement\n");
	}

	if (ownership_listener_test((uint16_t)port) == true)
	{
		printf("[PASS] OWN-03 admission, two startup failures and local cleanup\n");
		++passed;
	}
	else
	{
		printf("[FAIL] OWN-03 generation, terminal count, recycle or closure\n");
	}

	qstp_logger_dispose();
	printf("Summary %zu/5\n", passed);

	return (passed == 5U && !qstp_logger_exists()) ? EXIT_SUCCESS : EXIT_FAILURE;
}
