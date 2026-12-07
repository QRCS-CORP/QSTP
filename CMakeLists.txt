cmake_minimum_required(VERSION 3.20)
project(QSTPTest LANGUAGES C)

# One native regression executable. The external QSC archive must match
# the target architecture, compiler, runtime and instruction-set flags.
set(QSC_INCLUDE_DIR "" CACHE PATH "Directory containing qsccommon.h")
set(QSC_LIBRARY "" CACHE FILEPATH "Matching QSC static library")

if(NOT EXISTS "${QSC_INCLUDE_DIR}/qsccommon.h" OR NOT EXISTS "${QSC_LIBRARY}")
	message(FATAL_ERROR "Set QSC_INCLUDE_DIR and QSC_LIBRARY to a matching QSC build.")
endif()

set(QSTP_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../QSTP")
add_executable(QSTPTest
	qstptest.c
	error_test.c
	transport_test.c
	provisioning_test.c
	pki_test.c
	test_logger.c
	"${QSTP_DIR}/client.c"
	"${QSTP_DIR}/connections.c"
	"${QSTP_DIR}/kex.c"
	"${QSTP_DIR}/pki.c"
	"${QSTP_DIR}/qstp.c"
	"${QSTP_DIR}/root.c"
	"${QSTP_DIR}/server.c"
)
target_compile_features(QSTPTest PRIVATE c_std_11)
target_compile_definitions(QSTPTest PRIVATE QSTP_TEST_RUNNER)
target_include_directories(QSTPTest PRIVATE "${QSTP_DIR}" "${QSC_INCLUDE_DIR}")

find_package(Threads REQUIRED)
target_link_libraries(QSTPTest PRIVATE "${QSC_LIBRARY}" Threads::Threads)

if(WIN32)
	if(MSVC)
		set_property(TARGET QSTPTest PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
	endif()
	target_link_libraries(QSTPTest PRIVATE ws2_32 iphlpapi bcrypt advapi32 ncrypt shlwapi user32 netapi32 psapi)
else()
	target_compile_definitions(QSTPTest PRIVATE _GNU_SOURCE)
	target_link_libraries(QSTPTest PRIVATE m)
endif()

include(CTest)
if(BUILD_TESTING)
	add_test(NAME qstp_native_smoke COMMAND QSTPTest)
	option(QSTP_TEST_REQUIRE_FIXTURES "Require both qualification fixture families" OFF)
	foreach(family IN ITEMS ML_DSA SLH_DSA)
		set(QSTP_TEST_${family}_FIXTURES "" CACHE STRING "Six absolute fixture paths in QSTPTest argument order")
		set(paths "${QSTP_TEST_${family}_FIXTURES}")
		if(paths OR QSTP_TEST_REQUIRE_FIXTURES)
			list(LENGTH paths count)
			if(NOT count EQUAL 6)
				message(FATAL_ERROR "QSTP_TEST_${family}_FIXTURES requires six fixture paths")
			endif()
			foreach(path IN LISTS paths)
				if(NOT IS_ABSOLUTE "${path}" OR NOT EXISTS "${path}" OR IS_DIRECTORY "${path}")
					message(FATAL_ERROR "Invalid ${family} qualification fixture: ${path}")
				endif()
			endforeach()
			add_test(NAME qstp_native_${family} COMMAND QSTPTest ${paths})
		endif()
	endforeach()
elseif(QSTP_TEST_REQUIRE_FIXTURES)
	message(FATAL_ERROR "Release fixture qualification requires BUILD_TESTING=ON")
endif()
