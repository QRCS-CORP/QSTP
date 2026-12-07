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

#include "connections.h"
#include "async.h"
#include "memutils.h"

/** \cond */
/*! \brief Listener-owned aligned connection state allocation. */
typedef struct qstp_connection_set
{
	qstp_connection_state* conset; /*!< Aligned array of connection states. */
	bool* active; /*!< Reservation flags, protected by the pool mutex. */
	size_t count; /*!< Fixed number of slots. */
} qstp_connection_set;

static qstp_connection_set m_connection_set; /*!< Singleton legacy pool. */
static qsc_mutex m_pool_mutex; /*!< Protects reservations and pool queries. */
static bool m_state_initialized; /*!< Listener-owned lifecycle flag; initialization and disposal are exclusive. */
/** \endcond */

bool qstp_connections_active(size_t index)
{
	bool res;

	res = false;

	if (m_state_initialized == true)
	{
		qsc_async_mutex_lock(m_pool_mutex);

		if (index < m_connection_set.count)
		{
			res = m_connection_set.active[index];
		}

		qsc_async_mutex_unlock(m_pool_mutex);
	}

	return res;
}

size_t qstp_connections_available(void)
{
	size_t count;

	count = 0U;

	if (m_state_initialized == true)
	{
		qsc_async_mutex_lock(m_pool_mutex);

		for (size_t i = 0U; i < m_connection_set.count; ++i)
		{
			if (m_connection_set.active[i] == false)
			{
				++count;
			}
		}

		qsc_async_mutex_unlock(m_pool_mutex);
	}
	
	return count;
}

void qstp_connections_clear(void)
{
	if (m_state_initialized == true)
	{
		qsc_async_mutex_lock(m_pool_mutex);

		qsc_memutils_secure_erase(m_connection_set.conset, sizeof(qstp_connection_state) * m_connection_set.count);

		for (size_t i = 0U; i < m_connection_set.count; ++i)
		{
			m_connection_set.active[i] = false;
			m_connection_set.conset[i].cid = (uint32_t)i;
			qsc_socket_clear_socket(&m_connection_set.conset[i].target);
		}

		qsc_async_mutex_unlock(m_pool_mutex);
	}
}

void qstp_connections_dispose(void)
{
	if (m_state_initialized == true)
	{
		if (m_connection_set.conset != NULL)
		{
			qstp_connections_clear();

			if (m_connection_set.conset != NULL)
			{
				qsc_memutils_aligned_free(m_connection_set.conset);
				m_connection_set.conset = NULL;
			}
		}

		if (m_connection_set.active != NULL)
		{
			qsc_memutils_alloc_free(m_connection_set.active);
			m_connection_set.active = NULL;
		}

		m_connection_set.count = 0U;

		if (m_pool_mutex)
		{
			(void)qsc_async_mutex_destroy(m_pool_mutex);
			m_pool_mutex = NULL;
		}

		m_state_initialized = false;
	}
}

bool qstp_connections_full(void)
{
	bool res;

	res = true;

	if (m_state_initialized == true)
	{
		qsc_async_mutex_lock(m_pool_mutex);

		for (size_t i = 0U; i < m_connection_set.count; ++i)
		{
			if (m_connection_set.active[i] == false)
			{
				res = false;
				break;
			}
		}

		qsc_async_mutex_unlock(m_pool_mutex);
	}

	return res;
}

qstp_connection_state* qstp_connections_get(uint32_t cid)
{
	qstp_connection_state* res;

	res = NULL;

	if (m_state_initialized == true)
	{
		qsc_async_mutex_lock(m_pool_mutex);

		if (cid < m_connection_set.count && m_connection_set.active[cid])
		{
			res = &m_connection_set.conset[cid];
		}

		qsc_async_mutex_unlock(m_pool_mutex);
	}

	return res;
}

qstp_connection_state* qstp_connections_index(size_t index)
{
	qstp_connection_state* res;

	res = NULL;

	if (m_state_initialized == true)
	{
		qsc_async_mutex_lock(m_pool_mutex);

		if (index < m_connection_set.count)
		{
			res = &m_connection_set.conset[index];
		}

		qsc_async_mutex_unlock(m_pool_mutex);
	}

	return res;
}

bool qstp_connections_initialize(size_t count)
{
	bool res;

	res = false;

	/* The listener serializes initialization and disposal. Never publish a partial pool. */
	if (m_state_initialized == false && count != 0U && count <= UINT32_MAX && count <= SIZE_MAX / sizeof(qstp_connection_state))
	{
		m_pool_mutex = qsc_async_mutex_create();

		if (m_pool_mutex != NULL)
		{
			m_connection_set.conset = qsc_memutils_aligned_alloc(64, count * sizeof(qstp_connection_state));

			if (m_connection_set.conset != NULL)
			{
				m_connection_set.active = qsc_memutils_malloc(count * sizeof(bool));

				if (m_connection_set.active != NULL)
				{
					qsc_memutils_clear(m_connection_set.conset, count * sizeof(qstp_connection_state));

					for (size_t i = 0U; i < count; ++i)
					{
						m_connection_set.conset[i].cid = (uint32_t)i;
						qsc_socket_clear_socket(&m_connection_set.conset[i].target);
						m_connection_set.active[i] = false;
					}

					m_connection_set.count = count;
					m_state_initialized = true;
					res = true;
				}
				else
				{
					qsc_memutils_aligned_free(m_connection_set.conset);
					m_connection_set.conset = NULL;
				}
			}

			if (res == false)
			{
				(void)qsc_async_mutex_destroy(m_pool_mutex);
				m_pool_mutex = NULL;
			}
		}
	}

	return res;
}

qstp_connection_state* qstp_connections_next(void)
{
	qstp_connection_state* res;

	res = NULL;

	if (m_state_initialized == true)
	{
		qsc_async_mutex_lock(m_pool_mutex);

		for (size_t i = 0U; i < m_connection_set.count; ++i)
		{
			if (m_connection_set.active[i] == false)
			{
				res = &m_connection_set.conset[i];
				m_connection_set.active[i] = true;
				break;
			}
		}

		qsc_async_mutex_unlock(m_pool_mutex);
	}

	return res;
}

void qstp_connections_reset(uint32_t cid)
{
	if (m_state_initialized == true)
	{
		qsc_async_mutex_lock(m_pool_mutex);

		if (cid < m_connection_set.count && m_connection_set.active[cid] == true)
		{
			/* only the slot owner may reset, after closing its socket */
			qstp_connection_state_dispose(&m_connection_set.conset[cid]);
			qsc_memutils_secure_erase(&m_connection_set.conset[cid], sizeof(qstp_connection_state));
			m_connection_set.conset[cid].cid = cid;
			qsc_socket_clear_socket(&m_connection_set.conset[cid].target);
			m_connection_set.active[cid] = false;
		}

		qsc_async_mutex_unlock(m_pool_mutex);
	}
}

size_t qstp_connections_size(void)
{
	size_t res;

	res = 0U;

	if (m_state_initialized == true)
	{
		qsc_async_mutex_lock(m_pool_mutex);
		res = m_connection_set.count;
		qsc_async_mutex_unlock(m_pool_mutex);
	}

	return res;
}
