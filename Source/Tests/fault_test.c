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

#include "sdk.h"
#include "client.h"
#include "connections.h"
#include "server.h"
#include "kex.h"
#include "pki.h"
#include "logger.h"
#include "qstp.h"
#include "async.h"
#include "memutils.h"
#include "fileutils.h"
#include <dirent.h>
#include <pthread.h>
#include <stdio.h>
#include <arpa/inet.h>

/*! \brief Finite per-operation fault-test timeout (milliseconds). */
#define TEST_HANDSHAKE_MS 5000
/*! \brief TCP test endpoint. */
static const qsc_ipinfo_ipv4_address TEST_LOOPBACK = { { 127U, 0U, 0U, 1U } };
/*! \brief Binary record fixture. */
static const uint8_t TEST_MESSAGE[8U] = { 0U, 1U, 2U, 3U, 4U, 5U, 0U, 0xFFU };
/*! \brief Expected unchanged output on receive failure. */
static const uint8_t TEST_SENTINEL[8U] = { 0xA5U, 0xA5U, 0xA5U, 0xA5U, 0xA5U, 0xA5U, 0xA5U, 0xA5U };
/*! \brief Capacity of the test-side allocation ledger. */
#define TEST_LEDGER_MAX 512U

/*! \brief One-shot fault target, scoped to the calling test thread. */
typedef enum test_fault
{
	test_fault_none = 0, /*!< No injected failure. */
	test_fault_malloc = 1, /*!< QSTP ordinary allocation. */
	test_fault_aligned = 2, /*!< QSTP aligned allocation. */
	test_fault_mutex = 3, /*!< QSTP mutex creation. */
	test_fault_thread = 4 /*!< QSTP worker creation. */
} test_fault;

/*! \brief Current thread's armed fault. */
static _Thread_local test_fault m_fault;
/*! \brief Matching calls remaining before the injected failure. */
static _Thread_local size_t m_remaining;
/*! \brief True after the selected call actually failed. */
static _Thread_local bool m_hit;
/*! \brief Test-owned allocation ledger lock. */
static pthread_mutex_t m_ledger_lock = PTHREAD_MUTEX_INITIALIZER;
/*! \brief Successfully created QSTP-owned allocations or mutexes, tracked until released. */
static void* m_ledger[TEST_LEDGER_MAX];
/*! \brief True if resource tracking capacity or invariants fail. */
static bool m_ledger_failed;

/*! \brief Arm one failure at a specified matching call.
 * \param kind: Fault category.
 * \param ordinal: One-based occurrence.
 */
static void test_arm(test_fault kind, size_t ordinal)
{
	m_fault = kind;
	m_remaining = ordinal;
	m_hit = false;
}

/*! \brief Disarm and observe whether the requested failure was actually injected.
 * \return True if the target was reached.
 */
static bool test_disarm(void)
{
	bool hit;

	hit = m_hit;
	m_fault = test_fault_none;
	m_remaining = 0U;
	m_hit = false;

	return hit;
}

/*! \brief Test whether this QSTP dependency call is the selected failure.
 * \param kind: Current call category.
 * \return True on selected occurrence only.
 */
static bool test_fail(test_fault kind)
{
	bool res;

	res = false;

	if (m_fault == kind && m_remaining != 0U)
	{
		--m_remaining;

		if (m_remaining == 0U)
		{
			m_hit = true;
			res = true;
		}
	}

	return res;
}

/*! \brief Add a successful test-observed allocation to the synchronized ledger.
 * \param ptr: Returned allocation or heap-backed mutex, NULL ignored.
 */
static void test_track(void* ptr)
{
	size_t i;

	if (ptr != NULL)
	{
		(void)pthread_mutex_lock(&m_ledger_lock);

		for (i = 0U; i < TEST_LEDGER_MAX; ++i)
		{
			if (m_ledger[i] == NULL)
			{
				m_ledger[i] = ptr;
				break;
			}
		}

		if (i == TEST_LEDGER_MAX)
		{
			m_ledger_failed = true;
		}

		(void)pthread_mutex_unlock(&m_ledger_lock);
	}
}

/*! \brief Remove a tracked pointer before releasing it; foreign allocations are not tracked.
 * \param ptr: Allocation to release.
 */
static void test_untrack(void* ptr)
{
	if (ptr != NULL)
	{
		(void)pthread_mutex_lock(&m_ledger_lock);

		for (size_t i = 0U; i < TEST_LEDGER_MAX; ++i)
		{
			if (m_ledger[i] == ptr)
			{
				m_ledger[i] = NULL;
				break;
			}
		}

		(void)pthread_mutex_unlock(&m_ledger_lock);
	}
}

/*! \brief Count live tracked allocations/mutexes after joining relevant workers.
 * \return Count, or SIZE_MAX if the ledger overflowed.
 */
static size_t test_live(void)
{
	size_t count;

	count = 0U;
	(void)pthread_mutex_lock(&m_ledger_lock);

	for (size_t i = 0U; i < TEST_LEDGER_MAX; ++i)
	{
		if (m_ledger[i] != NULL)
		{
			++count;
		}
	}

	if (m_ledger_failed == true)
	{
		count = SIZE_MAX;
	}

	(void)pthread_mutex_unlock(&m_ledger_lock);

	return count;
}

/*! \brief Test replacement for QSTP's ordinary allocator only.
 * \param length: Allocation length in bytes.
 * \return Real allocation or injected NULL.
 */
void* q03_fault_malloc(size_t length)
{
	void* ptr;

	ptr = test_fail(test_fault_malloc) ? NULL : qsc_memutils_malloc(length);
	test_track(ptr);

	return ptr;
}

/*! \brief Test replacement for QSTP's aligned allocator only.
 * \param align: Requested alignment.
 * \param length: Allocation length in bytes.
 * \return Real allocation or injected NULL.
 */
void* q03_fault_aligned_alloc(int32_t align, size_t length)
{
	void* ptr;

	ptr = test_fail(test_fault_aligned) ? NULL : qsc_memutils_aligned_alloc(align, length);
	test_track(ptr);

	return ptr;
}

/*! \brief Release an ordinary allocation through the real QSC allocator.
 * \param ptr: Owned allocation or NULL.
 */
void q03_fault_free(void* ptr)
{
	test_untrack(ptr);
	qsc_memutils_alloc_free(ptr);
}

/*! \brief Release an aligned allocation through the real QSC allocator.
 * \param ptr: Owned aligned allocation or NULL.
 */
void q03_fault_aligned_free(void* ptr)
{
	test_untrack(ptr);
	qsc_memutils_aligned_free(ptr);
}

/*! \brief Test replacement for QSTP mutex creation.
 * \return Real QSC mutex or injected NULL.
 */
qsc_mutex q03_fault_mutex_create(void)
{
	qsc_mutex mutex;

	mutex = test_fail(test_fault_mutex) ? NULL : qsc_async_mutex_create();
	test_track(mutex);

	return mutex;
}

/*! \brief Destroy a QSTP-owned mutex through QSC.
 * \param mutex: Owned, unlocked mutex.
 * \return Real QSC destroy result.
 */
bool q03_fault_mutex_destroy(qsc_mutex mutex)
{
	bool res;

	test_untrack(mutex);
	res = qsc_async_mutex_destroy(mutex);

	if (res == false)
	{
		(void)pthread_mutex_lock(&m_ledger_lock);
		m_ledger_failed = true;
		(void)pthread_mutex_unlock(&m_ledger_lock);
	}

	return res;
}

/*! \brief Test replacement for QSTP worker creation.
 * \param func: Thread entry function.
 * \param state: Borrowed worker context.
 * \return Real joinable handle or injected zero.
 */
qsc_thread q03_fault_thread_create(void (*func)(void*), void* state)
{
	return test_fail(test_fault_thread) ? (qsc_thread)0 : qsc_async_thread_create(func, state);
}

/*! \brief Test-owned native credentials, reusable listener and expected certificate. */
typedef struct test_fixture
{
	qstp_sdk_authority* authority; /*!< Owned root. */
	qstp_sdk_server* server; /*!< Owned server/listener. */
	qstp_sdk_client* client; /*!< Owned client. */
	qstp_root_certificate root; /*!< Public native root for raw-peer tests. */
	qstp_server_certificate cert; /*!< Public server certificate. */
} test_fixture;

/*! \brief Worker accept context; caller reads results only after join. */
typedef struct test_accept_context
{
	qstp_sdk_server* server; /*!< Borrowed listener, exclusive worker owner. */
	qstp_sdk_session* session; /*!< Returned owned session. */
	qstp_sdk_status status; /*!< Result. */
	test_fault fault; /*!< Optional accept-worker fault. */
	size_t ordinal; /*!< Matching call to fail. */
	bool hit; /*!< Whether injection actually occurred. */
} test_accept_context;

/*! \brief Report status mismatch.
 * \param name: Test step.
 * \param actual: Observed status.
 * \param expected: Required status.
 * \return True on equality.
 */
static bool test_status(const char* name, qstp_sdk_status actual, qstp_sdk_status expected)
{
	if (actual != expected)
	{
		printf("  %s: received %d (%s), expected %d\n", name, (int)actual, qstp_sdk_status_string(actual), (int)expected);
		return false;
	}

	return true;
}

/*! \brief Report a violated test invariant.
 * \param name: Test step.
 * \param condition: Required condition.
 * \return Condition.
 */
static bool test_check(const char* name, bool condition)
{
	if (condition == false)
	{
		printf("  %s: invariant failed\n", name);
	}

	return condition;
}

/*! \brief Generate a loopback fixture without creating private credential files.
 * \param fixture: Zero-initialized writable fixture, disposed by caller.
 * \param address: Numeric local address.
 * \return True on success.
 */
static bool test_fixture_open(test_fixture* fixture, const char* address)
{
	uint8_t root[QSTP_ROOT_CERTIFICATE_SIZE] = { 0U };
	uint8_t cert[QSTP_SERVER_CERTIFICATE_SIZE] = { 0U };
	size_t length;
	bool res;

	res = test_status("authority create", qstp_sdk_authority_create(&fixture->authority, "Fault root", 2U), QSTP_SDK_OK);
	res = res && test_status("server create", qstp_sdk_server_create(&fixture->server, "Fault server", 2U), QSTP_SDK_OK);
	res = res && test_status("server sign", qstp_sdk_authority_sign_server(fixture->authority, fixture->server), QSTP_SDK_OK);
	res = res && test_status("root export", qstp_sdk_authority_export_certificate(fixture->authority, root, sizeof(root), &length), QSTP_SDK_OK);
	res = res && test_status("server export", qstp_sdk_server_export_certificate(fixture->server, cert, sizeof(cert), &length), QSTP_SDK_OK);
	res = res && test_status("client import", qstp_sdk_client_import(&fixture->client, cert, sizeof(cert)), QSTP_SDK_OK);
	res = res && test_status("listen", qstp_sdk_server_listen(fixture->server, fixture->authority, address, 0U), QSTP_SDK_OK);

	if (res == true)
	{
		qstp_root_certificate_deserialize(&fixture->root, root);
		qstp_server_certificate_deserialize(&fixture->cert, cert);
	}

	return res;
}

/*! \brief Release all fixture handles after operations have returned.
 * \param fixture: Owned fixture.
 */
static void test_fixture_close(test_fixture* fixture)
{
	qstp_sdk_client_destroy(fixture->client);
	qstp_sdk_server_destroy(fixture->server);
	qstp_sdk_authority_destroy(fixture->authority);
}

/*! \brief Accept an authenticated session on a test worker.
 * \param state: Borrowed test accept context, exclusive until join.
 */
static void test_accept_worker(void* state)
{
	test_accept_context* ctx;

	ctx = (test_accept_context*)state;
	test_arm(ctx->fault, ctx->ordinal);
	ctx->status = qstp_sdk_server_accept_ex(ctx->server, &ctx->session, TEST_HANDSHAKE_MS, NULL);
	ctx->hit = test_disarm();
}

/*! \brief Connect two SDK endpoints; hand off both sessions after join.
 * \param fixture: Reusable listener and credentials.
 * \param address: Numeric loopback address.
 * \param client: Receives owned outbound session or NULL.
 * \param server: Receives owned accepted session or NULL.
 * \return True when both sides authenticated.
 */
static bool test_connect_pair(test_fixture* fixture, const char* address, qstp_sdk_session** client, qstp_sdk_session** server)
{
	test_accept_context ctx = { 0 };
	qsc_thread thread;
	uint16_t port;
	bool res;

	*client = NULL;
	*server = NULL;
	ctx.server = fixture->server;
	port = qstp_sdk_server_port(fixture->server);
	thread = qsc_async_thread_create(&test_accept_worker, &ctx);

	if (test_check("accept thread", thread != (qsc_thread)0) == false)
	{
		return false;
	}

	res = test_status("controlled connect", qstp_sdk_client_connect_ex(fixture->client, fixture->authority, address, port, client,
		TEST_HANDSHAKE_MS, NULL), QSTP_SDK_OK);
	qsc_async_thread_wait(thread);
	*server = ctx.session;

	return test_status("controlled accept", ctx.status, QSTP_SDK_OK) && res;
}

/*! \brief Create a raw loopback connection; socket subsystem already started.
 * \param sock: Receives owned socket or invalid descriptor.
 * \param port: TCP destination.
 * \return True on success.
 */
static bool test_raw_connect(qsc_socket* sock, uint16_t port)
{
	qsc_socket_clear_socket(sock);

	return test_check("raw TCP connection", qsc_socket_create(sock, qsc_socket_address_family_ipv4, qsc_socket_transport_stream,
		qsc_socket_protocol_tcp) == qsc_socket_exception_success &&
		qsc_socket_connect_ipv4(sock, &TEST_LOOPBACK, port) == qsc_socket_exception_success);
}

/*! \brief Authenticate a raw core client to a controlled SDK listener.
 * \param fixture: Reusable IPv4 listener and credentials.
 * \param raw: Caller-owned aligned raw state, disposed by caller.
 * \param session: Receives owned accepted session or NULL.
 * \return True on success.
 */
static bool test_raw_session(test_fixture* fixture, qstp_connection_state* raw, qstp_sdk_session** session)
{
	test_accept_context ctx = { 0 };
	qstp_kex_client_state kcs = { 0 };
	qsc_thread thread;
	bool res;

	*session = NULL;
	qsc_memutils_clear(raw, sizeof(*raw));
	qsc_socket_clear_socket(&raw->target);
	ctx.server = fixture->server;
	thread = qsc_async_thread_create(&test_accept_worker, &ctx);

	if (test_check("raw-session accept thread", thread != (qsc_thread)0) == false)
	{
		return false;
	}

	res = test_raw_connect(&raw->target, qstp_sdk_server_port(fixture->server));

	if (res == true)
	{
		qstp_server_root_certificate_hash(kcs.schash, &fixture->root, &fixture->cert);
		qsc_memutils_copy(kcs.serial, fixture->cert.serial, sizeof(kcs.serial));
		qsc_memutils_copy(kcs.verkey, fixture->cert.verkey, sizeof(kcs.verkey));
		kcs.expiration = fixture->cert.expiration.to;
		raw->receiver = true;
		res = test_status("raw client KEX", qstp_kex_client_key_exchange(&kcs, raw), qstp_error_none);
	}

	qsc_async_thread_wait(thread);
	*session = ctx.session;
	qsc_memutils_secure_erase(&kcs, sizeof(kcs));

	return test_status("raw peer accepted", ctx.status, QSTP_SDK_OK) && res;
}

/*! \brief Require the selected one-shot fault and resource baseline to be observed.
 * \param baseline: Previously observed live allocation/mutex count.
 * \return True on the specified injection and resource balance.
 */
static bool test_injected(size_t baseline)
{
	bool res;

	res = test_check("injection reached", test_disarm());
	res = test_check("allocation ledger restored", test_live() == baseline) && res;

	return res;
}

/*! \brief Test constructor failure and independent pool initialization rollback.
 * \return True when all failures leave no published handle or pool.
 */
static bool test_constructors(void)
{
	qstp_sdk_authority* authority = NULL;
	qstp_sdk_server* server = NULL;
	qstp_sdk_cancel* cancel = NULL;
	bool res;

	test_arm(test_fault_aligned, 1U);
	res = test_status("authority allocation", qstp_sdk_authority_create(&authority, "Fault authority", 2U), QSTP_SDK_ERROR_MEMORY_ALLOCATION);
	res = test_check("authority output NULL", authority == NULL) && res;
	res = test_injected(0U) && res;
	qstp_sdk_authority_destroy(authority);
	test_arm(test_fault_aligned, 1U);
	res = test_status("server allocation", qstp_sdk_server_create(&server, "Fault server", 2U), QSTP_SDK_ERROR_MEMORY_ALLOCATION) && res;
	res = test_check("server output NULL", server == NULL) && res;
	res = test_injected(0U) && res;
	qstp_sdk_server_destroy(server);
	test_arm(test_fault_malloc, 1U);
	res = test_status("cancel allocation", qstp_sdk_cancel_create(&cancel), QSTP_SDK_ERROR_MEMORY_ALLOCATION) && res;
	res = test_check("cancel output NULL", cancel == NULL) && res;
	res = test_injected(0U) && res;
	qstp_sdk_cancel_destroy(cancel);

	test_arm(test_fault_mutex, 1U);
	res = test_check("pool mutex failure", qstp_connections_initialize(3U) == false) && res;
	res = test_injected(0U) && res;
	test_arm(test_fault_aligned, 1U);
	res = test_check("pool state allocation failure", qstp_connections_initialize(3U) == false) && res;
	res = test_injected(0U) && res;
	test_arm(test_fault_malloc, 1U);
	res = test_check("pool reservation allocation failure", qstp_connections_initialize(3U) == false) && res;
	res = test_injected(0U) && res;
	res = test_check("no partial pool", qstp_connections_size() == 0U) && res;
	res = test_check("pool initializes after faults", qstp_connections_initialize(3U) == true) && res;
	qstp_connections_dispose();
	res = test_check("pool disposal", qstp_connections_size() == 0U && test_live() == 0U) && res;

	return res;
}

/*! \brief Exchange a verified binary record over a fresh or recovered pair.
 * \param client: Borrowed sender.
 * \param server: Borrowed receiver.
 * \return True on exact authenticated content.
 */
static bool test_exchange(qstp_sdk_session* client, qstp_sdk_session* server)
{
	uint8_t data[sizeof(TEST_MESSAGE)];
	size_t length;
	bool res;

	res = test_status("recovery send", qstp_sdk_session_send_ex(client, TEST_MESSAGE, sizeof(TEST_MESSAGE),
		TEST_HANDSHAKE_MS, NULL), QSTP_SDK_OK);
	res = res && test_status("recovery receive", qstp_sdk_session_receive_ex(server, data, sizeof(data), &length,
		TEST_HANDSHAKE_MS, NULL), QSTP_SDK_OK);
	res = res && test_check("recovery plaintext", length == sizeof(data) && qsc_memutils_are_equal(data, TEST_MESSAGE, sizeof(data)));

	return res;
}

/*! \brief Inject a KEX allocation failure at either endpoint and prove recoverability.
 * \param fixture: Reusable SDK listener.
 * \param serverfault: True faults accepted endpoint; false faults outbound endpoint.
 * \param ordinal: Ordinary QSTP allocation occurrence during KEX.
 * \return True when both exchanges fail, the selected endpoint reports memory failure, and cleanup succeeds.
 */
static bool test_kex_fault(test_fixture* fixture, bool serverfault, size_t ordinal)
{
	test_accept_context ctx = { 0 };
	qstp_sdk_session* client = NULL;
	qsc_thread thread;
	qstp_sdk_status status;
	size_t baseline;
	bool hit;
	bool res;

	baseline = test_live();
	ctx.server = fixture->server;

	if (serverfault == true)
	{
		ctx.fault = test_fault_malloc;
		ctx.ordinal = ordinal;
	}

	thread = qsc_async_thread_create(&test_accept_worker, &ctx);
	res = test_check("KEX accept worker", thread != (qsc_thread)0);

	if (res == true)
	{
		if (serverfault == false)
		{
			test_arm(test_fault_malloc, ordinal);
		}

		status = qstp_sdk_client_connect_ex(fixture->client, fixture->authority, "127.0.0.1",
			qstp_sdk_server_port(fixture->server), &client, TEST_HANDSHAKE_MS, NULL);
		hit = test_disarm();
		qsc_async_thread_wait(thread);
		res = test_check("KEX allocation reached", serverfault ? ctx.hit : hit);
		res = test_status("faulted KEX endpoint", serverfault ? ctx.status : status, QSTP_SDK_ERROR_MEMORY_ALLOCATION) && res;
		res = test_check("both handshakes fail without session", status != QSTP_SDK_OK && ctx.status != QSTP_SDK_OK &&
			client == NULL && ctx.session == NULL) && res;
	}

	qstp_sdk_session_destroy(client);
	qstp_sdk_session_destroy(ctx.session);
	res = test_check("KEX allocation rollback", test_live() == baseline) && res;

	if (res == false)
	{
		printf("  KEX fault: %s allocation %zu\n", serverfault ? "server" : "client", ordinal);
	}

	return res;
}

/*! \brief Test handle creation, all six KEX allocation points, and listener reuse.
 * \param fixture: Reusable SDK credentials/listener.
 * \return True after successful clean reconnect.
 */
static bool test_handshake_allocations(test_fixture* fixture)
{
	qstp_sdk_session* client = NULL;
	qstp_sdk_session* server = NULL;
	qsc_socket raw;
	size_t baseline;
	bool res;

	baseline = test_live();
	qsc_socket_clear_socket(&raw);
	test_arm(test_fault_aligned, 1U);
	res = test_status("outbound session allocation", qstp_sdk_client_connect_ex(fixture->client, fixture->authority,
		"127.0.0.1", qstp_sdk_server_port(fixture->server), &client, TEST_HANDSHAKE_MS, NULL), QSTP_SDK_ERROR_MEMORY_ALLOCATION);
	res = test_check("no outbound session", client == NULL) && res;
	res = test_injected(baseline) && res;

	/* Acceptance allocates before consuming the pending socket. Drain it after closing the raw peer. */
	res = test_raw_connect(&raw, qstp_sdk_server_port(fixture->server)) && res;
	test_arm(test_fault_aligned, 1U);
	res = test_status("accepted session allocation", qstp_sdk_server_accept_ex(fixture->server, &server,
		TEST_HANDSHAKE_MS, NULL), QSTP_SDK_ERROR_MEMORY_ALLOCATION) && res;
	res = test_check("no accepted session", server == NULL) && res;
	res = test_injected(baseline) && res;
	(void)qsc_socket_close_socket(&raw);
	res = test_check("drain closed pending peer", qstp_sdk_server_accept_ex(fixture->server, &server, TEST_HANDSHAKE_MS, NULL) !=
		QSTP_SDK_OK && server == NULL) && res;
	qstp_sdk_session_destroy(client);
	qstp_sdk_session_destroy(server);
	res = test_check("drain resource balance", test_live() == baseline) && res;

	for (size_t i = 1U; i <= 2U; ++i)
	{
		res = test_kex_fault(fixture, false, i) && res;
	}

	for (size_t i = 1U; i <= 4U; ++i)
	{
		res = test_kex_fault(fixture, true, i) && res;
	}

	res = test_connect_pair(fixture, "127.0.0.1", &client, &server) && res;
	res = res && test_exchange(client, server);
	qstp_sdk_session_destroy(client);
	qstp_sdk_session_destroy(server);

	return test_check("handshake resource balance", test_live() == baseline) && res;
}

/*! \brief Verify allocation faults before TX progress are retryable.
 * \param fixture: Reusable listener.
 * \return True after gate-allocation and send-allocation failures followed by valid traffic.
 */
static bool test_transmit_allocation(test_fixture* fixture)
{
	qstp_sdk_session* client = NULL;
	qstp_sdk_session* server = NULL;
	size_t baseline;
	size_t live;
	bool res;

	baseline = test_live();
	res = test_connect_pair(fixture, "127.0.0.1", &client, &server);

	if (res == true)
	{
		live = test_live();
		test_arm(test_fault_mutex, 1U);
		res = test_status("duplex gate allocation", qstp_sdk_session_enable_full_duplex(client), QSTP_SDK_ERROR_MEMORY_ALLOCATION);
		res = test_injected(live) && res;
		res = test_check("gate failure leaves open session", qstp_sdk_session_is_open(client) == 1U) && res;
		test_arm(test_fault_malloc, 1U);
		res = test_status("synchronous TX allocation", qstp_sdk_session_send_ex(client, TEST_MESSAGE, sizeof(TEST_MESSAGE),
			TEST_HANDSHAKE_MS, NULL), QSTP_SDK_ERROR_MEMORY_ALLOCATION) && res;
		res = test_injected(live) && res;
		res = test_check("TX allocation failure leaves open session", qstp_sdk_session_is_open(client) == 1U) && res;
		res = test_exchange(client, server) && res;
		res = test_status("enable duplex after failed gate", qstp_sdk_session_enable_full_duplex(client), QSTP_SDK_OK) && res;
		live = test_live();
		test_arm(test_fault_malloc, 1U);
		res = test_status("duplex TX allocation", qstp_sdk_session_send_ex(client, TEST_MESSAGE, sizeof(TEST_MESSAGE),
			TEST_HANDSHAKE_MS, NULL), QSTP_SDK_ERROR_MEMORY_ALLOCATION) && res;
		res = test_injected(live) && res;
		res = test_exchange(client, server) && res;
	}

	qstp_sdk_session_destroy(client);
	qstp_sdk_session_destroy(server);

	return test_check("TX recovery resource balance", test_live() == baseline) && res;
}

/*! \brief Verify allocation failures after receipt progress close without publishing plaintext.
 * \param fixture: Reusable listener.
 * \return True for both frame and plaintext allocation failures in both modes.
 */
static bool test_receive_allocations(test_fixture* fixture)
{
	qstp_sdk_session* client;
	qstp_sdk_session* server;
	uint8_t data[sizeof(TEST_MESSAGE)];
	size_t length;
	size_t baseline;
	bool res;
	bool passed;

	baseline = test_live();
	res = true;

	for (size_t mode = 0U; mode < 2U; ++mode)
	{
		for (size_t ordinal = 1U; ordinal <= 2U; ++ordinal)
		{
			passed = test_connect_pair(fixture, "127.0.0.1", &client, &server);

			if (passed == true && mode == 1U)
			{
				passed = test_status("receive duplex enable", qstp_sdk_session_enable_full_duplex(server), QSTP_SDK_OK);
			}

			if (passed == true)
			{
				qsc_memutils_copy(data, TEST_SENTINEL, sizeof(data));
				passed = test_status("send record for RX allocation fault", qstp_sdk_session_send_ex(client, TEST_MESSAGE,
					sizeof(TEST_MESSAGE), TEST_HANDSHAKE_MS, NULL), QSTP_SDK_OK);
				test_arm(test_fault_malloc, ordinal);
				passed = test_status("RX allocation failure", qstp_sdk_session_receive_ex(server, data, sizeof(data), &length,
					TEST_HANDSHAKE_MS, NULL), QSTP_SDK_ERROR_MEMORY_ALLOCATION) && passed;
				passed = test_check("RX fault reached", test_disarm()) && passed;
				passed = test_check("RX no plaintext and closed", length == 0U && qstp_sdk_session_is_open(server) == 0U &&
					qsc_memutils_are_equal(data, TEST_SENTINEL, sizeof(data))) && passed;
			}

			qstp_sdk_session_destroy(client);
			qstp_sdk_session_destroy(server);
			passed = test_check("RX allocation rollback", test_live() == baseline) && passed;

			if (passed == false)
			{
				printf("  RX mode %zu allocation %zu\n", mode, ordinal);
			}

			res = passed && res;
		}
	}

	return res;
}

/*! \brief Abort incomplete native handshakes at TCP frame boundaries.
 * \param fixture: Reusable listener.
 * \return True if no failed attempt publishes a session and a later handshake succeeds.
 */
static bool test_interrupted_handshakes(test_fixture* fixture)
{
	qstp_sdk_session* client = NULL;
	qstp_sdk_session* server = NULL;
	qstp_network_packet packet = { 0 };
	qsc_socket raw;
	uint8_t frame[QSTP_PACKET_HEADER_SIZE + 1U] = { 0U };
	size_t baseline;
	size_t count;
	bool res;

	baseline = test_live();
	res = true;
	qstp_header_create(&packet, qstp_flag_connect_request, 0U, QSTP_CERTIFICATE_SERIAL_SIZE + QSTP_PROTOCOL_SET_SIZE);
	qstp_packet_header_serialize(&packet, frame);

	for (size_t i = 0U; i < 3U; ++i)
	{
		qsc_socket_clear_socket(&raw);
		res = test_raw_connect(&raw, qstp_sdk_server_port(fixture->server)) && res;
		count = i == 0U ? 0U : (i == 1U ? QSTP_PACKET_HEADER_SIZE - 1U : sizeof(frame));

		if (count != 0U)
		{
			res = test_check("send truncated KEX", qsc_socket_send_all(&raw, frame, count, qsc_socket_send_flag_none) == count) && res;
		}

		(void)qsc_socket_close_socket(&raw);
		res = test_check("no session on incomplete handshake",
			qstp_sdk_server_accept_ex(fixture->server, &server, TEST_HANDSHAKE_MS, NULL) != QSTP_SDK_OK && server == NULL) && res;
		qstp_sdk_session_destroy(server);
		server = NULL;
		res = test_check("incomplete KEX resource balance", test_live() == baseline) && res;
	}

	res = test_connect_pair(fixture, "127.0.0.1", &client, &server) && res;
	res = res && test_exchange(client, server);
	qstp_sdk_session_destroy(client);
	qstp_sdk_session_destroy(server);

	return test_check("listener reusable after interrupted KEX", test_live() == baseline) && res;
}

/*! \brief Send a malformed header; no claimed payload is needed for immediate rejection.
 * \param fixture: Reusable listener.
 * \param flag: Record type under test.
 * \param length: Claimed body length.
 * \param delta: Sequence delta from the raw peer's current TX counter.
 * \param expected: Required receive error.
 * \return True on rejection, no plaintext and clean teardown.
 */
static bool test_header_fault(test_fixture* fixture, qstp_flags flag, uint32_t length, uint64_t delta, qstp_sdk_status expected)
{
	qstp_connection_state raw = { 0 };
	qstp_sdk_session* server = NULL;
	qstp_network_packet packet = { 0 };
	uint8_t header[QSTP_PACKET_HEADER_SIZE];
	uint8_t output[sizeof(TEST_MESSAGE)];
	size_t actual;
	size_t baseline;
	bool res;

	baseline = test_live();
	res = test_raw_session(fixture, &raw, &server);

	if (res == true)
	{
		qstp_header_create(&packet, flag, raw.txseq + delta, length);
		qstp_packet_header_serialize(&packet, header);
		qsc_memutils_copy(output, TEST_SENTINEL, sizeof(output));
		res = test_check("send malformed header", qsc_socket_send_all(&raw.target, header, sizeof(header),
			qsc_socket_send_flag_none) == sizeof(header));
		res = test_status("malformed record rejected before body", qstp_sdk_session_receive_ex(server, output, sizeof(output),
			&actual, TEST_HANDSHAKE_MS, NULL), expected) && res;
		res = test_check("malformed record produces no plaintext", actual == 0U &&
			qsc_memutils_are_equal(output, TEST_SENTINEL, sizeof(output)) && qstp_sdk_session_is_open(server) == 0U) && res;
	}

	(void)qsc_socket_close_socket(&raw.target);
	qstp_connection_state_dispose(&raw);
	qstp_sdk_session_destroy(server);

	return test_check("malformed record resource balance", test_live() == baseline) && res;
}

/*! \brief Exercise malformed sequence, type, size and control-record length boundaries.
 * \param fixture: Reusable listener.
 * \return True when all distinct cases fail closed.
 */
static bool test_malformed_records(test_fixture* fixture)
{
	bool res;

	res = test_header_fault(fixture, qstp_flag_encrypted_message, QSTP_MACTAG_SIZE + 1U, 0U, QSTP_SDK_ERROR_PACKET_UNSEQUENCED);
	res = test_header_fault(fixture, qstp_flag_encrypted_message, QSTP_MACTAG_SIZE + 1U, 2U, QSTP_SDK_ERROR_PACKET_UNSEQUENCED) && res;
	res = test_header_fault(fixture, qstp_flag_connect_request, QSTP_MACTAG_SIZE + 1U, 1U, QSTP_SDK_ERROR_INVALID_REQUEST) && res;
	res = test_header_fault(fixture, qstp_flag_encrypted_message, QSTP_MACTAG_SIZE, 1U, QSTP_SDK_ERROR_INVALID_REQUEST) && res;
	res = test_header_fault(fixture, qstp_flag_encrypted_message, QSTP_PACKET_MESSAGE_MAX + 1U, 1U, QSTP_SDK_ERROR_INVALID_REQUEST) && res;
	res = test_header_fault(fixture, qstp_flag_encrypted_message, UINT32_MAX, 1U, QSTP_SDK_ERROR_INVALID_REQUEST) && res;
	res = test_header_fault(fixture, qstp_flag_error_condition, QSTP_MACTAG_SIZE + 2U, 1U, QSTP_SDK_ERROR_INVALID_REQUEST) && res;
	res = test_header_fault(fixture, qstp_flag_symmetric_ratchet_request, QSTP_RTOK_SIZE + QSTP_MACTAG_SIZE + 1U, 1U,
		QSTP_SDK_ERROR_INVALID_REQUEST) && res;

	return res;
}

/*! \brief Replay an authenticated record or disconnect after a partial encrypted record.
 * \param fixture: Reusable listener.
 * \param replay: True sends an identical valid frame twice; false truncates it at TCP EOF.
 * \return True on correct rejection without duplicate or partial plaintext.
 */
static bool test_record_failure(test_fixture* fixture, bool replay)
{
	qstp_connection_state raw = { 0 };
	qstp_sdk_session* server = NULL;
	qstp_network_packet packet = { 0 };
	uint8_t frame[QSTP_PACKET_HEADER_SIZE + QSTP_MACTAG_SIZE + sizeof(TEST_MESSAGE)];
	uint8_t output[sizeof(TEST_MESSAGE)];
	size_t actual;
	size_t baseline;
	size_t count;
	bool res;

	baseline = test_live();
	res = test_raw_session(fixture, &raw, &server);

	if (res == true)
	{
		packet.pmessage = frame + QSTP_PACKET_HEADER_SIZE;
		res = test_status("construct record", qstp_encrypt_packet(&raw, &packet, TEST_MESSAGE, sizeof(TEST_MESSAGE)), qstp_error_none);

		if (res == true)
		{
			qstp_packet_header_serialize(&packet, frame);
			count = replay ? sizeof(frame) : sizeof(frame) - 1U;
			res = test_check("send record", qsc_socket_send_all(&raw.target, frame, count, qsc_socket_send_flag_none) == count);

			if (replay == true)
			{
				res = test_status("first authentic record", qstp_sdk_session_receive_ex(server, output, sizeof(output), &actual,
					TEST_HANDSHAKE_MS, NULL), QSTP_SDK_OK) && res;
				res = test_check("first content correct", actual == sizeof(output) &&
					qsc_memutils_are_equal(output, TEST_MESSAGE, sizeof(output))) && res;
				res = test_check("reproduce identical frame", qsc_socket_send_all(&raw.target, frame, sizeof(frame),
					qsc_socket_send_flag_none) == sizeof(frame)) && res;
			}
			else
			{
				(void)qsc_socket_close_socket(&raw.target);
			}

			qsc_memutils_copy(output, TEST_SENTINEL, sizeof(output));
			res = test_status("terminal record failure", qstp_sdk_session_receive_ex(server, output, sizeof(output), &actual,
				TEST_HANDSHAKE_MS, NULL), replay ? QSTP_SDK_ERROR_PACKET_UNSEQUENCED : QSTP_SDK_ERROR_RECEIVE_FAILURE) && res;
			res = test_check("no duplicate or partial plaintext", actual == 0U &&
				qsc_memutils_are_equal(output, TEST_SENTINEL, sizeof(output)) && qstp_sdk_session_is_open(server) == 0U) && res;
		}
	}

	(void)qsc_socket_close_socket(&raw.target);
	qstp_connection_state_dispose(&raw);
	qstp_sdk_session_destroy(server);

	return test_check("record failure resource balance", test_live() == baseline) && res;
}

/*! \brief Reject replay of a previously authenticated application record.
 * \param fixture: Reusable listener.
 * \return True on replay rejection.
 */
static bool test_replay(test_fixture* fixture)
{
	return test_record_failure(fixture, true);
}

/*! \brief Reject incomplete authenticated record content at unexpected TCP EOF.
 * \param fixture: Reusable listener.
 * \return True on terminal receive failure.
 */
static bool test_truncated_record(test_fixture* fixture)
{
	return test_record_failure(fixture, false);
}

/*! \brief Inject all eight QSTP allocations in the file-based PQ root signing path.
 * \param fixture: Generated native root.
 * \param signer: Test-only signer certificate DER.
 * \param anchor: Test-only trusted root DER.
 * \param key: Test-only signer key DER.
 * \return True when no failed signing publishes a proof and a later proof verifies.
 */
static bool test_pki_allocations(test_fixture* fixture, const char* signer, const char* anchor, const char* key)
{
	const char* chain[2U] = { signer, anchor };
	size_t baseline;
	bool res;
	bool passed;

	baseline = test_live();
	res = test_check("fresh PKI test filenames", qsc_fileutils_exists("q03-root.qrr") == false &&
		qsc_fileutils_exists("q03-root.qrp") == false);
	res = res && test_status("save public root", qstp_sdk_authority_save(fixture->authority, "q03-root.qrr", NULL), QSTP_SDK_OK);

	for (size_t i = 1U; i <= 8U && res == true; ++i)
	{
		test_arm(test_fault_malloc, i);
		passed = test_status("PKI allocation failure", qstp_sdk_sign_root_certificate("q03-root.qrr", key, "q03-root.qrp", chain, 2U),
			QSTP_SDK_ERROR_SIGNATURE_FAILURE);
		passed = test_injected(baseline) && passed;
		passed = test_check("failed proof not published", qsc_fileutils_exists("q03-root.qrp") == false) && passed;

		if (passed == false)
		{
			printf("  PKI allocation %zu\n", i);
		}

		res = passed && res;
	}

	res = res && test_status("PKI signing after failures", qstp_sdk_sign_root_certificate("q03-root.qrr", key, "q03-root.qrp", chain, 2U), QSTP_SDK_OK);
	res = res && test_check("recovered proof verifies", qstp_pki_root_verify_file(&fixture->root, "q03-root.qrp", chain, 2U, true));

	return test_check("PKI resource balance", test_live() == baseline) && res;
}

/*! \brief Legacy server lifetime state, retained until the listener joins. */
typedef struct test_listener
{
	qsc_socket source; /*!< Listener-owned socket. */
	const qstp_server_signature_key* key; /*!< Borrowed private record. */
	uint16_t port; /*!< Loopback port. */
	volatile bool ready; /*!< Atomic readiness indicator. */
	volatile bool done; /*!< Atomic completion indicator. */
	qstp_errors status; /*!< Listener result after join. */
	test_fault fault; /*!< Fault armed after readiness. */
	bool hit; /*!< Injection result, read after join. */
} test_listener;

/*! \brief Counts TCP admission callbacks for one listener lifetime. */
static volatile int32_t m_admitted = 0;
/*! \brief Counts terminal worker callbacks for one listener lifetime. */
static volatile int32_t m_disconnected = 0;
/*! \brief Records a callback failure in one listener lifetime. */
static volatile bool m_echo_failed = false;

/*! \brief Count one incoming socket.
 * \param source: Borrowed accepted socket, valid only in callback.
 * \return True to admit.
 */
static bool test_admit(const qsc_socket* source)
{
	(void)source;
	(void)qsc_async_atomic_int32_increment(&m_admitted);

	return true;
}

/*! \brief Count one returning worker.
 * \param state: Borrowed connection; never retained.
 */
static void test_disconnect(qstp_connection_state* state)
{
	(void)state;
	(void)qsc_async_atomic_int32_increment(&m_disconnected);
}

/*! \brief Echo one complete authenticated record from its owning worker.
 * \param state: Borrowed worker connection, exclusive to callback.
 * \param message: Borrowed authenticated plaintext.
 * \param length: Plaintext bytes.
 */
static void test_echo(qstp_connection_state* state, const char* message, size_t length)
{
	qstp_network_packet packet = { 0 };
	uint8_t* frame;
	size_t size;
	bool res;

	size = QSTP_PACKET_HEADER_SIZE + QSTP_MACTAG_SIZE + length;
	frame = qsc_memutils_malloc(size);
	res = false;

	if (frame != NULL)
	{
		packet.pmessage = frame + QSTP_PACKET_HEADER_SIZE;

		if (qstp_encrypt_packet(state, &packet, (const uint8_t*)message, length) == qstp_error_none)
		{
			qstp_packet_header_serialize(&packet, frame);
			res = qsc_socket_send_all(&state->target, frame, size, qsc_socket_send_flag_none) == size;
		}

		qsc_memutils_alloc_free(frame);
	}

	if (res == false)
	{
		qsc_async_atomic_bool_store(&m_echo_failed, true);
	}
}

/*! \brief Publish listener readiness.
 * \param input: Borrowed listener context.
 * \param source: Borrowed listener socket.
 */
static void test_ready(void* input, qsc_socket* source)
{
	test_listener* ctx;

	ctx = (test_listener*)input;
	(void)source;
	test_arm(ctx->fault, 1U);
	qsc_async_atomic_bool_store(&ctx->ready, true);
}

/*! \brief Execute one complete legacy listener lifecycle.
 * \param input: Borrowed context, valid until join.
 */
static void test_listener_run(void* input)
{
	test_listener* ctx;

	ctx = (test_listener*)input;
	ctx->status = qstp_server_start_ipv4_ex(&ctx->source, &TEST_LOOPBACK, ctx->port, ctx->key,
		&test_admit, &test_echo, &test_disconnect, &test_ready, ctx);
	ctx->hit = test_disarm();
	qsc_async_atomic_bool_store(&ctx->done, true);
}

/*! \brief Obtain a free loopback port for the legacy nonzero-port API.
 * \return OS-assigned port, or zero on failure.
 */
static uint16_t test_port(void)
{
	qsc_socket source;
	struct sockaddr_in local;
	socklen_t length;
	uint16_t port;

	port = 0U;
	qsc_socket_clear_socket(&source);

	if (qsc_socket_create(&source, qsc_socket_address_family_ipv4, qsc_socket_transport_stream, qsc_socket_protocol_tcp) ==
		qsc_socket_exception_success && qsc_socket_bind_ipv4(&source, &TEST_LOOPBACK, 0U) == qsc_socket_exception_success)
	{
		qsc_memutils_clear(&local, sizeof(local));
		length = (socklen_t)sizeof(local);

		if (getsockname(source.connection, (struct sockaddr*)&local, &length) == 0)
		{
			port = ntohs(local.sin_port);
		}
	}

	(void)qsc_socket_close_socket(&source);

	return port;
}

/*! \brief Wait for a bounded atomic count change.
 * \param counter: Borrowed atomic counter.
 * \param count: Required minimum.
 * \return True when observed.
 */
static bool test_wait_count(volatile int32_t* counter, int32_t count)
{
	for (size_t i = 0U; i < TEST_HANDSHAKE_MS / 10U; ++i)
	{
		if (qsc_async_atomic_int32_load(counter) >= count)
		{
			return true;
		}

		qsc_async_thread_sleep(10U);
	}

	return false;
}

/*! \brief Wait until the listener is ready or has completed.
 * \param ctx: Borrowed running listener.
 * \return True if ready within the budget.
 */
static bool test_wait_ready(test_listener* ctx)
{
	for (size_t i = 0U; i < TEST_HANDSHAKE_MS / 10U; ++i)
	{
		if (qsc_async_atomic_bool_load(&ctx->ready) == true)
		{
			return true;
		}

		if (qsc_async_atomic_bool_load(&ctx->done) == true)
		{
			break;
		}

		qsc_async_thread_sleep(10U);
	}

	return false;
}

/*! \brief Inject a legacy worker startup failure, then authenticate another peer on the same listener.
 * \param fixture: Borrowed credentials.
 * \param key: Borrowed server signing record.
 * \param fault: Ordinary allocation or thread creation fault.
 * \return True after exact terminal callbacks, recovery and listener cleanup.
 */
static bool test_worker_fault(test_fixture* fixture, const qstp_server_signature_key* key, test_fault fault)
{
	test_listener ctx = { 0 };
	qsc_socket raw;
	qstp_sdk_session* session = NULL;
	qsc_thread thread;
	uint8_t output[sizeof(TEST_MESSAGE)];
	size_t length;
	size_t baseline;
	bool res;

	baseline = test_live();
	qsc_socket_clear_socket(&raw);
	qsc_async_atomic_int32_store(&m_admitted, 0);
	qsc_async_atomic_int32_store(&m_disconnected, 0);
	qsc_async_atomic_bool_store(&m_echo_failed, false);
	ctx.key = key;
	ctx.fault = fault;
	ctx.port = test_port();
	thread = (qsc_thread)0;
	res = test_check("legacy test port", ctx.port != 0U);

	if (res == true)
	{
		thread = qsc_async_thread_create(&test_listener_run, &ctx);
		res = test_check("listener worker", thread != (qsc_thread)0) && test_check("listener ready", test_wait_ready(&ctx));
	}

	if (res == true)
	{
		res = test_raw_connect(&raw, ctx.port);
		res = res && test_check("failed worker terminal callback", test_wait_count(&m_disconnected, 1));
		(void)qsc_socket_close_socket(&raw);
		res = res && test_status("recover listener after failed worker", qstp_sdk_client_connect_ex(fixture->client, fixture->authority,
			"127.0.0.1", ctx.port, &session, TEST_HANDSHAKE_MS, NULL), QSTP_SDK_OK);
		res = res && test_status("recovery echo send", qstp_sdk_session_send_ex(session, TEST_MESSAGE,
			sizeof(TEST_MESSAGE), TEST_HANDSHAKE_MS, NULL), QSTP_SDK_OK);
		res = res && test_status("recovery echo read", qstp_sdk_session_receive_ex(session, output, sizeof(output),
			&length, TEST_HANDSHAKE_MS, NULL), QSTP_SDK_OK);
		res = res && test_check("recovery echo payload", length == sizeof(output) &&
			qsc_memutils_are_equal(output, TEST_MESSAGE, sizeof(output)));
	}

	qstp_sdk_session_destroy(session);

	if (thread != (qsc_thread)0)
	{
		if (qsc_async_atomic_bool_load(&ctx.ready) == true)
		{
			qstp_server_quit(&ctx.source);
		}

		qsc_async_thread_wait(thread);
		res = test_check("listener normal result", ctx.status == qstp_error_none) && res;
		res = test_check("worker fault reached", ctx.hit) && res;
		res = test_check("exact terminal callbacks", qsc_async_atomic_int32_load(&m_admitted) == 2 &&
			qsc_async_atomic_int32_load(&m_disconnected) == 2) && res;
		res = test_check("no echo failure", qsc_async_atomic_bool_load(&m_echo_failed) == false) && res;
	}

	return test_check("legacy worker resource balance", qstp_connections_size() == 0U && test_live() == baseline) && res;
}

/*! \brief Test legacy worker-allocation and thread-creation rollback.
 * \param fixture: Borrowed provisioned SDK configuration.
 * \return True after both independent failures recover.
 */
static bool test_legacy_workers(test_fixture* fixture)
{
	qstp_server_signature_key key = { 0 };
	uint8_t keybytes[QSTP_SERVER_SIGNATURE_KEY_SIZE] = { 0U };
	size_t length;
	bool res;

	res = test_status("export native server key", qstp_sdk_server_export_key(fixture->server, keybytes, sizeof(keybytes), &length), QSTP_SDK_OK);

	if (res == true)
	{
		qstp_server_key_deserialize(&key, keybytes);
		res = test_worker_fault(fixture, &key, test_fault_malloc);
		res = test_worker_fault(fixture, &key, test_fault_thread) && res;
	}

	qsc_memutils_secure_erase(keybytes, sizeof(keybytes));
	qsc_memutils_secure_erase(&key, sizeof(key));

	return res;
}
/*! \brief Wait until a closed peer returns a pool reservation.
 * \return True if at least one slot becomes free within the test budget.
 */
static bool test_wait_available(void)
{
	for (size_t i = 0U; i < TEST_HANDSHAKE_MS / 10U; ++i)
	{
		if (qstp_connections_available() != 0U)
		{
			return true;
		}

		qsc_async_thread_sleep(10U);
	}

	return false;
}

/*! \brief Exercise exact legacy pool capacity, overflow rejection and slot recovery.
 * \param fixture: Borrowed SDK credentials.
 * \return True on saturation, rejection without reservation, recovery and complete shutdown.
 */
static bool test_legacy_capacity(test_fixture* fixture)
{
	qstp_server_signature_key key = { 0 };
	uint8_t keybytes[QSTP_SERVER_SIGNATURE_KEY_SIZE] = { 0U };
	qstp_sdk_session* peers[QSTP_CONNECTIONS_MAX] = { 0 };
	qstp_sdk_session* excess = NULL;
	test_listener ctx = { 0 };
	qsc_thread thread;
	uint8_t output[sizeof(TEST_MESSAGE)];
	size_t baseline;
	size_t length;
	bool res;

	baseline = test_live();
	thread = (qsc_thread)0;
	res = test_status("export native server key", qstp_sdk_server_export_key(fixture->server, keybytes, sizeof(keybytes), &length), QSTP_SDK_OK);

	if (res == true)
	{
		qstp_server_key_deserialize(&key, keybytes);
	}

	qsc_memutils_secure_erase(keybytes, sizeof(keybytes));
	ctx.key = &key;
	ctx.port = test_port();
	qsc_async_atomic_int32_store(&m_admitted, 0);
	qsc_async_atomic_int32_store(&m_disconnected, 0);
	qsc_async_atomic_bool_store(&m_echo_failed, false);
	res = res && test_check("legacy capacity port", ctx.port != 0U);

	if (res == true)
	{
		thread = qsc_async_thread_create(&test_listener_run, &ctx);
		res = test_check("capacity listener worker", thread != (qsc_thread)0) && test_check("capacity listener ready", test_wait_ready(&ctx));
	}

	for (size_t i = 0U; i < QSTP_CONNECTIONS_MAX && res == true; ++i)
	{
		res = test_status("fill one legacy reservation", qstp_sdk_client_connect_ex(fixture->client, fixture->authority,
			"127.0.0.1", ctx.port, &peers[i], TEST_HANDSHAKE_MS, NULL), QSTP_SDK_OK);

		if (res == false)
		{
			printf("  fill slot %zu failed\n", i);
		}
	}

	if (res == true)
	{
		res = test_check("all legacy slots occupied", qstp_connections_full() == true && qstp_connections_available() == 0U);
		res = test_check("excess peer rejected", qstp_sdk_client_connect_ex(fixture->client, fixture->authority, "127.0.0.1",
			ctx.port, &excess, TEST_HANDSHAKE_MS, NULL) != QSTP_SDK_OK && excess == NULL) && res;
		res = test_check("overflow rejected before admission callback", qsc_async_atomic_int32_load(&m_admitted) ==
			(int32_t)QSTP_CONNECTIONS_MAX) && res;
		res = test_check("overflow does not release existing slot", qstp_connections_full() == true &&
			qsc_async_atomic_int32_load(&m_disconnected) == 0) && res;
		res = test_status("release one occupied slot", qstp_sdk_session_close_ex(peers[0U], TEST_HANDSHAKE_MS, NULL), QSTP_SDK_OK) && res;
		qstp_sdk_session_destroy(peers[0U]);
		peers[0U] = NULL;
		res = test_check("released reservation reusable", test_wait_available()) && res;
		res = res && test_status("authenticate replacement peer", qstp_sdk_client_connect_ex(fixture->client, fixture->authority,
			"127.0.0.1", ctx.port, &peers[0U], TEST_HANDSHAKE_MS, NULL), QSTP_SDK_OK);
		res = res && test_check("pool full again", qstp_connections_full());
		res = res && test_status("replacement send", qstp_sdk_session_send_ex(peers[0U], TEST_MESSAGE, sizeof(TEST_MESSAGE),
			TEST_HANDSHAKE_MS, NULL), QSTP_SDK_OK);
		res = res && test_status("replacement echo", qstp_sdk_session_receive_ex(peers[0U], output, sizeof(output),
			&length, TEST_HANDSHAKE_MS, NULL), QSTP_SDK_OK);
		res = res && test_check("replacement payload", length == sizeof(output) && qsc_memutils_are_equal(output, TEST_MESSAGE, sizeof(output)));
	}

	qstp_sdk_session_destroy(excess);

	if (thread != (qsc_thread)0)
	{
		if (qsc_async_atomic_bool_load(&ctx.ready) == true)
		{
			qstp_server_quit(&ctx.source);
		}

		qsc_async_thread_wait(thread);
		res = test_check("capacity listener returned success", ctx.status == qstp_error_none) && res;
		res = test_check("capacity callback count includes replacement only", qsc_async_atomic_int32_load(&m_admitted) ==
			(int32_t)QSTP_CONNECTIONS_MAX + 1) && res;
		res = test_check("exact terminal callbacks for reserved peers only", qsc_async_atomic_int32_load(&m_disconnected) ==
			(int32_t)QSTP_CONNECTIONS_MAX + 1) && res;
	}

	for (size_t i = 0U; i < QSTP_CONNECTIONS_MAX; ++i)
	{
		if (peers[i] != NULL)
		{
			if (res == true)
			{
				res = test_status("full-pool shutdown EOF", qstp_sdk_session_receive_ex(peers[i], output, sizeof(output),
					&length, TEST_HANDSHAKE_MS, NULL), QSTP_SDK_TRANSPORT_EOF);
				res = test_check("shutdown length zero", length == 0U) && res;
			}

			qstp_sdk_session_destroy(peers[i]);
		}
	}

	qsc_memutils_secure_erase(&key, sizeof(key));

	return test_check("capacity pool and allocation balance", qstp_connections_size() == 0U &&
		test_live() == baseline && qsc_async_atomic_bool_load(&m_echo_failed) == false) && res;
}

/*! \brief Initialize thread-runtime bookkeeping before taking resource baselines.
 * \param input: Unused worker context.
 */
static void test_runtime_warmup(void* input)
{
	(void)input;
}

/*! \brief Count Linux process resources after joined workers; excludes dot entries.
 * \param path: Procfs resource directory.
 * \return Number of entries, or zero if unavailable.
 */
static size_t test_resources(const char* path)
{
	DIR* dir;
	struct dirent* entry;
	size_t count;

	count = 0U;
	dir = opendir(path);

	if (dir != NULL)
	{
		while ((entry = readdir(dir)) != NULL)
		{
			if (entry->d_name[0U] != '.')
			{
				++count;
			}
		}

		(void)closedir(dir);
	}

	return count;
}
/*! \brief Compare Linux descriptor and task counts with the initial process baseline.
 * \param descriptors: Initial descriptor count, including the counting directory.
 * \param threads: Initial task count.
 * \return True when both counts return to the baseline.
 */
static bool test_resource_balance(size_t descriptors, size_t threads)
{
	size_t finaldescriptors;
	size_t finalthreads;
	bool res;

	/* Joined Linux task entries can disappear shortly after pthread_join returns. */
	for (size_t i = 0U; i < 100U && test_resources("/proc/self/task") != threads; ++i)
	{
		qsc_async_thread_sleep(10U);
	}

	finaldescriptors = test_resources("/proc/self/fd");
	finalthreads = test_resources("/proc/self/task");
	res = descriptors != 0U && threads != 0U && descriptors == finaldescriptors && threads == finalthreads;
	printf("Linux descriptor/thread baseline restored (%zu -> %zu, %zu -> %zu): %s\n",
		descriptors, finaldescriptors, threads, finalthreads, res ? "PASS" : "FAIL");

	return res;
}

/*! \brief Run the isolated Linux fault qualification.
 * \param argc: Argument count; three test-only DER fixtures required.
 * \param argv: Signer certificate, anchor certificate and signer private-key paths.
 * \return Zero on success; nonzero on failure.
 * \note Run in a new private directory; only test fixtures, never production credentials.
 */
int main(int argc, char** argv)
{
	test_fixture fixture = { 0 };
	qsc_thread warmup;
	size_t descriptors;
	size_t threads;
	bool res;
	bool test;

	printf("QSTP controlled fault qualification\n");

	if (argc != 4)
	{
		printf("Usage: fault_test signer.der anchor.der signer-key.der\n");
		return 1;
	}

	if (qsc_socket_start_sockets() == false)
	{
		printf("Socket startup: FAIL\n");
		return 1;
	}

	warmup = qsc_async_thread_create(&test_runtime_warmup, NULL);

	if (warmup == (qsc_thread)0)
	{
		printf("Resource baseline initialization: FAIL\n");
		(void)qsc_socket_shut_down_sockets();
		return 1;
	}

	qsc_async_thread_wait(warmup);
	qsc_async_thread_sleep(100U);
	descriptors = test_resources("/proc/self/fd");
	threads = test_resources("/proc/self/task");
	res = test_constructors();
	printf("Constructor and pool allocation failures: %s\n", res ? "PASS" : "FAIL");
	test = test_fixture_open(&fixture, "127.0.0.1");

	if (test == true)
	{
		test = test_handshake_allocations(&fixture);
		printf("Handshake allocation rollback: %s\n", test ? "PASS" : "FAIL");
		res = test && res;
		test = test_transmit_allocation(&fixture);
		printf("Retryable transmit and duplex gate allocation failures: %s\n", test ? "PASS" : "FAIL");
		res = test && res;
		test = test_receive_allocations(&fixture);
		printf("Receive allocation failure after framing progress: %s\n", test ? "PASS" : "FAIL");
		res = test && res;
		test = test_interrupted_handshakes(&fixture);
		printf("Interrupted handshakes and listener reuse: %s\n", test ? "PASS" : "FAIL");
		res = test && res;
		test = test_malformed_records(&fixture);
		printf("Malformed record header boundaries: %s\n", test ? "PASS" : "FAIL");
		res = test && res;
		test = test_replay(&fixture);
		printf("Authenticated record replay: %s\n", test ? "PASS" : "FAIL");
		res = test && res;
		test = test_truncated_record(&fixture);
		printf("Truncated authenticated record at EOF: %s\n", test ? "PASS" : "FAIL");
		res = test && res;
		test = test_pki_allocations(&fixture, argv[1U], argv[2U], argv[3U]);
		printf("PKI signing allocation rollback and recovery: %s\n", test ? "PASS" : "FAIL");
		res = test && res;
		test = test_legacy_workers(&fixture);
		printf("Legacy worker allocation and thread creation failures: %s\n", test ? "PASS" : "FAIL");
		res = test && res;
		test = test_legacy_capacity(&fixture);
		printf("Legacy pool capacity, overflow and reuse: %s\n", test ? "PASS" : "FAIL");
		res = test && res;
	}
	else
	{
		printf("Fixture setup: FAIL\n");
		res = false;
	}

	test_fixture_close(&fixture);
	(void)qsc_socket_shut_down_sockets();
	test = test_check("no tracked QSTP allocations or mutexes remain", test_live() == 0U);
	printf("QSTP allocation ledger returned to zero: %s\n", test ? "PASS" : "FAIL");
	res = test && res;
	test = test_resource_balance(descriptors, threads);
	res = test && res;
	printf("Fault qualification summary: %s\n", res ? "PASS" : "FAIL");

	return res ? 0 : 1;
}
