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
#include "acp.h"
#include "consoleutils.h"
#include "fileutils.h"
#include "folderutils.h"
#include "stringutils.h"
#include <stdio.h>

#if defined(QSC_SYSTEM_OS_WINDOWS)
#	include <direct.h>
#	include <io.h>
#	include <Windows.h>
#else
#	include <stdlib.h>
#	include <sys/stat.h>
#	include <unistd.h>
#endif

/*! \brief Change the process working directory before or after sequential tests.
 * \param path: Borrowed, NUL-terminated path.
 * \return True when the directory change succeeds.
 * \note Call only before starting test workers or after they have joined.
 */
static bool test_change_directory(const char* path)
{
#if defined(QSC_SYSTEM_OS_WINDOWS)
	return _chdir(path) == 0;
#else
	return chdir(path) == 0;
#endif
}

/*! \brief Check that a fixture is an existing absolute file path.
 * \param path: Borrowed, NUL-terminated path of fewer than QSC_SYSTEM_MAX_PATH bytes.
 * \return True for an existing path with absolute syntax.
 */
static bool test_fixture_path(const char* path)
{
	size_t len;
	bool res;

	len = qsc_stringutils_string_size(path);
	res = false;

	if (len > 0U && len < QSC_SYSTEM_MAX_PATH)
	{
#if defined(QSC_SYSTEM_OS_WINDOWS)
		res = (len >= 3U && path[1U] == ':' && (path[2U] == '\\' || path[2U] == '/')) ||
			(len >= 2U && path[0U] == '\\' && path[1U] == '\\');
#else
		res = path[0U] == '/';
#endif
		res = res && qsc_fileutils_exists(path);
	}

	return res;
}

/*! \brief Locate the operating-system temporary directory for disposable test credentials.
 * \param path: Caller-owned QSC_SYSTEM_MAX_PATH byte output buffer.
 * \return True when an existing absolute temporary directory is available.
 * \note On Windows use the OS temporary path; on POSIX use absolute TMPDIR,
 * or /tmp when it is unset or empty. Never fall back to the launch directory.
 * The caller must still attempt exclusive creation to check write access.
 */
static bool test_temporary_directory(char path[QSC_SYSTEM_MAX_PATH])
{
	size_t len;
	bool res;

	res = false;

#if defined(QSC_SYSTEM_OS_WINDOWS)
	/* GetTempPathA is compatible with the narrow paths used by QSC. */
	len = (size_t)GetTempPathA((DWORD)QSC_SYSTEM_MAX_PATH, path);

	if (len > 0U && len < QSC_SYSTEM_MAX_PATH)
	{
		res = (len >= 3U && path[1U] == ':' && (path[2U] == '\\' || path[2U] == '/')) ||
			(len >= 2U && path[0U] == '\\' && path[1U] == '\\');
	}
#else
	const char* temp;

	temp = getenv("TMPDIR");

	if (temp == NULL || temp[0U] == '\0')
	{
		temp = "/tmp";
	}

	len = qsc_stringutils_copy_string(path, QSC_SYSTEM_MAX_PATH, temp);
	res = len > 0U && path[0U] == '/';
#endif

	if (res == true)
	{
		res = len < QSC_SYSTEM_MAX_PATH - 1U && qsc_folderutils_directory_exists(path);

		if (res == true)
		{
			qsc_folderutils_append_delimiter(path);
		}
	}

	return res;
}

/*! \brief Create a new test workspace without replacing an existing directory.
 * \param workspace: Output path buffer of QSC_SYSTEM_MAX_PATH bytes.
 * \param parent: Borrowed, absolute OS temporary directory ending in a delimiter.
 * \return True on successful creation; false on random, path or filesystem failure.
 * \note The caller owns the workspace, which is retained for investigation.
 * On Windows the directory inherits the private parent directory's access rules.
 */
static bool test_create_workspace(char workspace[QSC_SYSTEM_MAX_PATH], const char* parent)
{
	uint8_t rnd[8U];
	int len;
	bool res;

	res = false;

	if (qsc_acp_generate(rnd, sizeof(rnd)))
	{
		len = snprintf(workspace, QSC_SYSTEM_MAX_PATH, "%sqstptest-%02x%02x%02x%02x%02x%02x%02x%02x",
			parent, (unsigned int)rnd[0U], (unsigned int)rnd[1U],
			(unsigned int)rnd[2U], (unsigned int)rnd[3U], (unsigned int)rnd[4U],
			(unsigned int)rnd[5U], (unsigned int)rnd[6U], (unsigned int)rnd[7U]);

		/* Reserve space for the relative credential destinations used by the suites. */
		if (len > 0 && (size_t)len < QSC_SYSTEM_MAX_PATH - 64U)
		{
#if defined(QSC_SYSTEM_OS_WINDOWS)
			res = qsc_folderutils_create_directory(workspace);
#else
			res = mkdir(workspace, S_IRWXU) == 0;
#endif
		}
	}

	return res;
}

/*! \brief Print the QSTP qualification runner information banner.
 * \note The banner identifies the public core qualification runner.
 */
static void test_print_title(void)
{
	qsc_consoleutils_print_line("==============================================================================================================");
	qsc_consoleutils_print_line(" QRCS | QSTPTest");
	qsc_consoleutils_print_line(" QUANTUM SECURE TUNNELING PROTOCOL CORE QUALIFICATION SUITE");
	qsc_consoleutils_print_line("--------------------------------------------------------------------------------------------------------------");
	qsc_consoleutils_print_line(" Protocol release : 1.0  |  License : QRCS-PREL");
	qsc_consoleutils_print_line(" Date    : December 4, 2026");
	qsc_consoleutils_print_line(" Contact : contact@qrcscorp.ca");
	qsc_consoleutils_print_safe(" Protocol: ");
	qsc_consoleutils_print_line(QSTP_PROTOCOL_SET_STRING);
	qsc_consoleutils_print_line("==============================================================================================================");
}

/*! \brief Print a numbered qualification section heading.
 * \param section: Borrowed, NUL-terminated section identifier in NN.NN format.
 * \param title: Borrowed, NUL-terminated descriptive section name.
 */
static void test_print_section(const char* section, const char* title)
{
	qsc_consoleutils_print_line("");
	qsc_consoleutils_print_line("==============================================================================================================");
	qsc_consoleutils_print_safe("  ");
	qsc_consoleutils_print_safe(section);
	qsc_consoleutils_print_safe(" | ");
	qsc_consoleutils_print_line(title);
	qsc_consoleutils_print_line("--------------------------------------------------------------------------------------------------------------");
}

/*! \brief Record one directly invoked suite's exit status.
 * \param section: Borrowed, NUL-terminated section identifier in NN.NN format.
 * \param name: Borrowed, descriptive suite name.
 * \param status: Suite exit status, zero for success.
 * \param passed: Caller-owned successful suite counter.
 * \param total: Caller-owned executed suite counter.
 */
static void test_report(const char* section, const char* name, int status, size_t* passed, size_t* total)
{
	char snum[12U] = { 0U };

	++(*total);
	qsc_consoleutils_print_safe(status == 0 ? "[PASS] " : "[FAIL] ");
	qsc_consoleutils_print_safe(section);
	qsc_consoleutils_print_safe(".999  ");
	qsc_consoleutils_print_safe(name);

	if (status == 0)
	{
		++(*passed);
		qsc_consoleutils_print_line(" suite.");
	}
	else
	{
		qsc_stringutils_int_to_string((int32_t)status, snum, sizeof(snum));
		qsc_consoleutils_print_safe(" suite (status ");
		qsc_consoleutils_print_safe(snum);
		qsc_consoleutils_print_line(").");
	}
}

/*! \brief Run the normal qualification suites sequentially in an isolated workspace.
 * \param argc: Command-line argument count.
 * \param argv: Optional --pause followed by either no fixtures or six absolute
 * fixture paths (signer DER, anchor DER, key DER, wrong-key DER, root, proof).
 * Fixture paths refer to disposable test credentials only.
 * \note The close prompt is automatic for an interactive input and output console;
 * --pause explicitly requests the prompt. Redirected runs do not wait by default.
 * \return Zero when every selected suite passes and the original directory
 * is restored; nonzero on invalid arguments, setup or test failure.
 */
int main(int argc, char** argv)
{
	char original[QSC_SYSTEM_MAX_PATH] = { 0U };
	char temporary[QSC_SYSTEM_MAX_PATH] = { 0U };
	char workspace[QSC_SYSTEM_MAX_PATH] = { 0U };
	char errors[QSC_SYSTEM_MAX_PATH] = "errors";
	char provisioning[QSC_SYSTEM_MAX_PATH] = "provisioning";
	char* errorargs[3U] = { "error_test", errors, NULL };
	char* nativeprovargs[3U] = { "provisioning_test", provisioning, NULL };
	char* provargs[6U] = { "provisioning_test", NULL, NULL, NULL, provisioning, NULL };
	char* pkiargs[9U] = { "pki_test", NULL, NULL, NULL, NULL, "pq", NULL, NULL, NULL };
	size_t passed;
	size_t total;
	int offset;
	bool full;
	bool pause;
	bool restored;

	test_print_title();
	test_print_section("00.01", "TEST CONFIGURATION");
	offset = 1;
	pause = argc > 1 && qsc_stringutils_strings_equal(argv[1U], "--pause");

	if (pause)
	{
		++offset;
	}

	full = argc - offset == 6;

	if ((argc - offset != 0 && full == false) ||
		(full && (!test_fixture_path(argv[offset]) || !test_fixture_path(argv[offset + 1]) ||
			!test_fixture_path(argv[offset + 2]) || !test_fixture_path(argv[offset + 3]) ||
			!test_fixture_path(argv[offset + 4]) || !test_fixture_path(argv[offset + 5]))))
	{
		qsc_consoleutils_print_line("[FAIL] 00.01.001  Supply either no fixtures or six existing absolute test fixture paths.");
		qsc_consoleutils_print_line("Usage: QSTPTest [--pause] [signer.der anchor.der signer-key.der wrong-key.der root.qrr proof.qrp]");
		return 1;
	}

	if (qsc_fileutils_get_working_directory(original, sizeof(original)) == false ||
		test_temporary_directory(temporary) == false || test_create_workspace(workspace, temporary) == false ||
		test_change_directory(workspace) == false)
	{
		qsc_consoleutils_print_line("[FAIL] 00.01.002  Unable to create and enter a disposable workspace in the OS temporary directory.");
		return 1;
	}

	qsc_consoleutils_print_safe("[INFO] Test mode: ");
	qsc_consoleutils_print_line(full ? "Full PQ fixture qualification" : "Native-only qualification");
	qsc_consoleutils_print_safe("[INFO] Test workspace: ");
	qsc_consoleutils_print_line(workspace);
	qsc_consoleutils_print_line("[INFO] Use only test credentials; test files are retained for inspection.");

	if (qsc_folderutils_create_directory(errors) == false ||
		qsc_folderutils_create_directory(provisioning) == false)
	{
		qsc_consoleutils_print_line("[FAIL] 00.01.003  Unable to create suite scratch directories.");

		if (test_change_directory(original) == false)
		{
			qsc_consoleutils_print_line("[FAIL] 00.01.004  Unable to restore the original working directory.");
		}

		return 1;
	}

	if (full)
	{
		provargs[1U] = argv[offset];
		provargs[2U] = argv[offset + 1];
		provargs[3U] = argv[offset + 2];
		pkiargs[1U] = argv[offset + 4];
		pkiargs[2U] = argv[offset + 5];
		pkiargs[3U] = argv[offset];
		pkiargs[4U] = argv[offset + 1];
		pkiargs[6U] = argv[offset + 2];
		pkiargs[7U] = argv[offset + 3];
	}

	passed = 0U;
	total = 0U;
	test_print_section("01.03", "CERTIFICATE AND ERROR REPORTING");
	test_report("01.03", "Error reporting", qstp_test_errors_run(2, errorargs), &passed, &total);
	test_print_section("01.04", "TRANSPORT QUALIFICATION");
	test_report("01.04", "Transport", qstp_test_transport_run(), &passed, &total);

	test_print_section("02.01", "CERTIFICATE PROVISIONING QUALIFICATION");
	test_report("02.01", "Certificate provisioning", qstp_test_provisioning_run(full ? 5 : 2, full ? provargs : nativeprovargs), &passed, &total);

	if (full)
	{
		test_print_section("02.02", "PKI ROOT AUTHORIZATION");
		test_report("02.02", "PKI root authorization", qstp_test_pki_run(8, pkiargs), &passed, &total);
	}
	else
	{
		test_print_section("02.00", "PQ FIXTURE QUALIFICATION");
		qsc_consoleutils_print_line("[SKIP] Offline PKI authorization; native credential provisioning has run.");
		qsc_consoleutils_print_line("[INFO] No PQ fixtures supplied.");
	}

	test_print_section("99.01", "EXECUTION COMPLETE");
	restored = test_change_directory(original);

	if (restored == false)
	{
		qsc_consoleutils_print_line("[FAIL] 99.01.001  Unable to restore the original working directory.");
	}

	qsc_consoleutils_print_safe("[INFO] Summary: ");
	qsc_consoleutils_print_ulong((uint64_t)passed);
	qsc_consoleutils_print_safe("/");
	qsc_consoleutils_print_ulong((uint64_t)total);
	qsc_consoleutils_print_safe(" selected suites passed (");
	qsc_consoleutils_print_safe(full ? "full PQ fixture run" : "native-only run");
	qsc_consoleutils_print_line(").");
	qsc_consoleutils_print_safe("[INFO] Test workspace retained: ");
	qsc_consoleutils_print_line(workspace);

	if (passed == total && restored)
	{
		qsc_consoleutils_print_line("[PASS] 99.01.999  All selected qualification suites completed successfully.");
	}
	else
	{
		qsc_consoleutils_print_line("[FAIL] 99.01.999  Qualification did not complete successfully.");
	}

	qsc_consoleutils_print_line("[INFO] Review reported [FAIL] results above.");
	qsc_consoleutils_print_line("==============================================================================================================");

#if defined(QSC_SYSTEM_OS_WINDOWS)
	pause = pause || (_isatty(_fileno(stdin)) != 0 && _isatty(_fileno(stdout)) != 0);
#else
	pause = pause || (isatty(STDIN_FILENO) != 0 && isatty(STDOUT_FILENO) != 0);
#endif

	if (pause)
	{
		qsc_consoleutils_print_line("");
		qsc_consoleutils_print_line("Press any key to close...");
		(void)qsc_consoleutils_get_wait();
	}

	return passed == total && restored ? 0 : 1;
}
