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

/*! \file staff.c
 * \brief Observe overlapping file logger references and distinct pool owners on Linux.
 * \details One main thread owns the inactive-socket pool and joins every worker.
 * The controller checks the four synthetic file markers after the process exits.
 */
#include "connections.h"
#include "logger.h"
#include "async.h"
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>

/*! \def STAFF_COUNT
 * \brief Number of reserved pool slots and independent logger references.
 */
#define STAFF_COUNT 4U

/*! \struct staff_owner
 * \brief Borrowed worker inputs and single-writer outcomes read after join.
 */
typedef struct staff_owner
{
	const char* path; /*!< Shared absolute log path, valid until all workers join. */
	uint32_t cid; /*!< Exclusive reservation with no open socket. */
	bool acquired; /*!< True when the logger reference was acquired. */
	bool written; /*!< True when the marker append succeeded. */
	bool reset; /*!< True when the reservation became inactive. */
} staff_owner;

/*! \brief Count workers past acquisition using the QSC atomic interface. */
static volatile int32_t m_ready = 0;
/*! \brief Release the workers together, including after a startup error. */
static volatile bool m_go = false;

/*! \brief Hold one independent logger reference until all four owners are ready.
 * \param input Borrowed staff_owner with sole use of the assigned slot until reset.
 * \return NULL. The owner retains outcomes and releases every acquired reference.
 */
static void* staff_write(void* input)
{
	staff_owner* owner;
	char marker[] = "OWN04-slot-0";

	owner = (staff_owner*)input;
	marker[sizeof(marker) - 2U] = (char)('0' + owner->cid);
	owner->acquired = qstp_logger_initialize_ex(owner->path);
	(void)qsc_async_atomic_int32_increment(&m_ready);

	while (qsc_async_atomic_bool_load(&m_go) == false)
	{
		qsc_async_thread_sleep(1U);
	}

	if (owner->acquired == true)
	{
		owner->written = qstp_logger_write(marker);
	}

	qstp_connections_reset(owner->cid);
	owner->reset = !qstp_connections_active(owner->cid) && qstp_connections_get(owner->cid) == NULL;

	if (owner->acquired == true)
	{
		qstp_logger_dispose();
	}

	return NULL;
}

/*! \brief Exercise four live owners in a single process and verify complete retirement.
 * \param path Borrowed null-terminated absolute path to a fresh disposable file.
 * \return True only for a full pool at the barrier and an inactive logger and empty pool after cleanup.
 * \note Called once by the main thread. A failed join terminates the process before
 * any borrowed worker state or pool storage can be released.
 */
static bool staff_ownership_test(const char* path)
{
	staff_owner owners[STAFF_COUNT] = { 0 };
	pthread_t workers[STAFF_COUNT];
	size_t started;
	bool res;

	started = 0U;
	res = qstp_connections_initialize(STAFF_COUNT);

	if (res == true)
	{
		for (size_t i = 0U; i < STAFF_COUNT && res == true; ++i)
		{
			qstp_connection_state* slot;

			slot = qstp_connections_next();
			res = slot != NULL && slot->cid == i && qstp_connections_get((uint32_t)i) == slot;

			if (res == true)
			{
				owners[i].path = path;
				owners[i].cid = slot->cid;
			}
			else
			{
				printf("Reservation failed at slot %zu\n", i);
			}
		}

		while (started < STAFF_COUNT && res == true)
		{
			int status;

			status = pthread_create(&workers[started], NULL, staff_write, &owners[started]);

			if (status != 0)
			{
				printf("Worker %zu creation failed with status %d\n", started, status);
				res = false;
			}
			else
			{
				++started;
			}
		}

		if (res == true)
		{
			for (size_t i = 0U; i < 10000U && qsc_async_atomic_int32_load(&m_ready) < (int32_t)STAFF_COUNT; ++i)
			{
				qsc_async_thread_sleep(1U);
			}

			res = qsc_async_atomic_int32_load(&m_ready) == (int32_t)STAFF_COUNT &&
				qstp_connections_full() && qstp_connections_available() == 0U && qstp_logger_exists();

			if (res == false)
			{
				printf("Owner readiness, full pool or active logger check failed\n");
			}
		}

		qsc_async_atomic_bool_store(&m_go, true);

		for (size_t i = 0U; i < started; ++i)
		{
			int status;

			status = pthread_join(workers[i], NULL);

			if (status != 0)
			{
				printf("[FAIL] OWN-04 worker %zu join status %d\nSummary 0/1\n", i, status);
				(void)fflush(stdout);
				_Exit(EXIT_FAILURE);
			}

			if (!owners[i].acquired || !owners[i].written || !owners[i].reset)
			{
				printf("Worker %zu acquired=%d written=%d reset=%d\n", i, owners[i].acquired, owners[i].written, owners[i].reset);
				res = false;
			}
		}

		if (qstp_connections_available() != STAFF_COUNT || qstp_connections_full() || qstp_logger_exists())
		{
			printf("Post-join availability or logger shutdown check failed\n");
			res = false;
		}

		qstp_connections_dispose();
		res = qstp_connections_size() == 0U && res;
	}
	else
	{
		printf("Pool initialization failed\n");
	}

	return res;
}

/*! \brief Run the single Linux pool and production logger observation.
 * \param argc Argument count including the program name.
 * \param argv Borrowed argument vector. The sole argument names a fresh absolute log file.
 * \return EXIT_SUCCESS for a complete observation, EXIT_FAILURE on argument or ownership error.
 */
int main(int argc, char** argv)
{
	bool res;

	printf("QSTP public shared logger and slot ownership\n");
	res = argc == 2 && argv[1][0] == '/' && staff_ownership_test(argv[1]);

	if (res == true)
	{
		printf("[PASS] OWN-04 four overlapping references and four retired slots\n");
	}
	else
	{
		printf("[FAIL] OWN-04 expected absolute log path, shared writes and complete pool retirement\n");
	}

	printf("Summary %s\n", res ? "1/1" : "0/1");

	return res ? EXIT_SUCCESS : EXIT_FAILURE;
}
