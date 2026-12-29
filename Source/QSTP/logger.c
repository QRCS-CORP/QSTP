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

#include "logger.h"
#include "async.h"
#include "consoleutils.h"
#include "fileutils.h"
#include "folderutils.h"
#include "memutils.h"
#include "stringutils.h"
#include "timestamp.h"

/*! \brief Process-wide logger path, protected by the lifecycle guard and file mutex. */
static char m_log_path[QSC_SYSTEM_MAX_PATH] = { 0 };
/*! \brief File-operation mutex; valid while at least one logger reference exists. */
static qsc_mutex m_log_mutex = NULL;
/*! \brief Atomic gate protecting mutex acquisition, creation and destruction. */
static volatile bool m_log_gate = false;
/*! \brief Number of successful initialization calls not yet disposed. */
static size_t m_log_references = 0U;

/*! \brief Acquire the lifecycle gate; no file I/O is performed by this wait. */
static void logger_gate_lock(void)
{
	while (qsc_async_atomic_bool_compare_exchange(&m_log_gate, false, true) == false)
	{
		qsc_async_thread_sleep(1U);
	}
}

/*! \brief Release the lifecycle gate. */
static void logger_gate_unlock(void)
{
	qsc_async_atomic_bool_store(&m_log_gate, false);
}

/*! \brief Acquire the file mutex while protecting its lifetime.
 * \return True if the logger is active; caller must unlock the file mutex on success.
 */
static bool logger_lock(void)
{
	bool res;

	logger_gate_lock();
	res = m_log_mutex != NULL;

	if (res == true)
	{
		qsc_async_mutex_lock(m_log_mutex);
	}

	logger_gate_unlock();

	return res;
}

/*! \brief Release an acquired file mutex. */
static void logger_unlock(void)
{
	qsc_async_mutex_unlock(m_log_mutex);
}

#if !defined(QSTP_TEST_RUNNER)
/*! \brief Construct the default log file path.
 * \param path: Writable QSC_SYSTEM_MAX_PATH-byte buffer.
 * \param pathlen: Capacity in bytes.
 * \return True on valid path and existing/created directory.
 */
static bool logger_default_path(char* path, size_t pathlen)
{
	bool res;

#if defined(QSC_SYSTEM_OS_WINDOWS)
	qsc_folderutils_get_directory(qsc_folderutils_directories_user_app_data, path);
#else
	qsc_folderutils_get_directory(qsc_folderutils_directories_user_documents, path);
#endif

	res = false;

	if (path[0U] != '\0' && qsc_stringutils_string_size(path) + sizeof(QSTP_LOGGER_PATH) + sizeof(QSTP_LOGGER_FILE) + 2U < pathlen)
	{
		qsc_folderutils_append_delimiter(path);
		qsc_stringutils_concat_strings(path, pathlen, QSTP_LOGGER_PATH);
		res = qsc_folderutils_directory_exists(path);

		if (res == false)
		{
			res = qsc_folderutils_create_directory(path);
		}

		if (res == true)
		{
			qsc_folderutils_append_delimiter(path);
			qsc_stringutils_concat_strings(path, pathlen, QSTP_LOGGER_FILE);
		}
	}

	return res;
}
#endif

/*! \brief Create or reset the log while exclusively owning logger state.
 * \return True when the file header was written.
 */
static bool logger_reset(void)
{
	char dtm[QSC_TIMESTAMP_STRING_SIZE] = { 0 };
	char msg[QSTP_LOGGING_MESSAGE_MAX] = { 0 };
	bool res;

	res = true;

	if (qsc_fileutils_exists(m_log_path) == true && qsc_fileutils_get_size(m_log_path) != 0U)
	{
		res = qsc_fileutils_erase(m_log_path);
	}

	if (res == true)
	{
		qsc_timestamp_current_datetime(dtm);
		qsc_stringutils_copy_string(msg, sizeof(msg), QSTP_LOGGER_HEAD);
		qsc_stringutils_concat_strings(msg, sizeof(msg), "\nCreated: ");
		qsc_stringutils_concat_strings(msg, sizeof(msg), dtm);
		qsc_stringutils_concat_strings(msg, sizeof(msg), "\n");
		res = qsc_fileutils_copy_stream_to_file(m_log_path, msg, qsc_stringutils_string_size(msg));
	}

	return res;
}

void qstp_logger_dispose(void)
{
	logger_gate_lock();

	if (m_log_references != 0U)
	{
		--m_log_references;

		if (m_log_references == 0U)
		{
			qsc_async_mutex_lock(m_log_mutex);
			qsc_async_mutex_unlock(m_log_mutex);
			(void)qsc_async_mutex_destroy(m_log_mutex);
			m_log_mutex = NULL;
			qsc_memutils_clear(m_log_path, sizeof(m_log_path));
		}
	}

	logger_gate_unlock();
}

bool qstp_logger_initialize_ex(const char* path)
{
#if defined(QSTP_TEST_RUNNER)
	/* Never acquire a file logger in the regression test executable. */
	(void)path;
	return false;
#else
	bool res;

	res = false;
	logger_gate_lock();

	if (m_log_mutex != NULL)
	{
		if (m_log_references != SIZE_MAX && (path == NULL || qsc_stringutils_strings_equal(path, m_log_path) == true))
		{
			++m_log_references;
			res = true;
		}
	}
	else
	{
		qsc_memutils_clear(m_log_path, sizeof(m_log_path));

		if (path == NULL)
		{
			res = logger_default_path(m_log_path, sizeof(m_log_path));
		}
		else if (qsc_stringutils_string_size(path) < sizeof(m_log_path) && qsc_fileutils_valid_path(path) == true)
		{
			qsc_stringutils_copy_string(m_log_path, sizeof(m_log_path), path);
			res = true;
		}

		if (res == true)
		{
			m_log_mutex = qsc_async_mutex_create();
			res = m_log_mutex != NULL;

			if (res == true)
			{
				res = qsc_fileutils_exists(m_log_path) || logger_reset();

				if (res == true)
				{
					m_log_references = 1U;
				}
				else
				{
					(void)qsc_async_mutex_destroy(m_log_mutex);
					m_log_mutex = NULL;
				}
			}
		}

		if (res == false)
		{
			qsc_memutils_clear(m_log_path, sizeof(m_log_path));
		}
	}

	logger_gate_unlock();

	return res;
#endif
}

void qstp_logger_initialize(const char* path)
{
	(void)qstp_logger_initialize_ex(path);
}

bool qstp_logger_exists(void)
{
	bool res;

	res = false;

	if (logger_lock() == true)
	{
		res = qsc_fileutils_exists(m_log_path);
		logger_unlock();
	}

	return res;
}

void qstp_logger_print(void)
{
	char buf[QSTP_LOGGING_MESSAGE_MAX + QSC_TIMESTAMP_STRING_SIZE + 5U] = { 0 };
	size_t lctr;
	int64_t mlen;

	lctr = 0U;

	if (logger_lock() == true)
	{
		if (qsc_fileutils_exists(m_log_path) == true)
		{
			do
			{
				mlen = qsc_fileutils_read_line(m_log_path, buf, sizeof(buf) - 1U, lctr);
				++lctr;

				if (mlen > 0)
				{
					qsc_consoleutils_print_line(buf);
					qsc_memutils_clear(buf, sizeof(buf));
				}
			}
			while (mlen > 0);
		}

		logger_unlock();
	}
}

void qstp_logger_read(char* output, size_t otplen)
{
	if (output != NULL && otplen != 0U && logger_lock() == true)
	{
		if (qsc_fileutils_exists(m_log_path) == true)
		{
			(void)qsc_fileutils_safe_read(m_log_path, 0U, output, otplen);
		}

		logger_unlock();
	}
}

void qstp_logger_reset(void)
{
	if (logger_lock() == true)
	{
		(void)logger_reset();
		logger_unlock();
	}
}

size_t qstp_logger_size(void)
{
	size_t res;

	res = 0U;

	if (logger_lock() == true)
	{
		res = qsc_fileutils_get_size(m_log_path);
		logger_unlock();
	}

	return res;
}

bool qstp_logger_write(const char* message)
{
	char buf[QSTP_LOGGING_MESSAGE_MAX + QSC_TIMESTAMP_STRING_SIZE + 5U] = { 0 };
	size_t mlen;
	bool res;

	res = false;

	if (message != NULL)
	{
		mlen = qsc_stringutils_string_size(message);

		if (mlen != 0U && mlen <= QSTP_LOGGING_MESSAGE_MAX && logger_lock() == true)
		{
			qsc_timestamp_current_datetime(buf);
			qsc_stringutils_concat_strings(buf, sizeof(buf), " : ");
			qsc_stringutils_concat_strings(buf, sizeof(buf), message);
			qsc_stringutils_concat_strings(buf, sizeof(buf), "\n");
			res = qsc_fileutils_exists(m_log_path) &&
				qsc_fileutils_append_to_file(m_log_path, buf, qsc_stringutils_string_size(buf));
			logger_unlock();
		}
	}

	return res;
}
