cmake_minimum_required(VERSION 3.20)
project(QSTPTest LANGUAGES C)

# QSTP and QSC must use matching compiler, runtime and instruction-set settings.
# Use QSC_SOURCE_DIR to build QSC from an external checkout, or provide a
# prebuilt matching QSC_INCLUDE_DIR and QSC_LIBRARY pair.
set(QSC_SOURCE_DIR "" CACHE PATH "Root of an external QSC source checkout")
set(QSC_INCLUDE_DIR "" CACHE PATH "Directory containing qsccommon.h")
set(QSC_LIBRARY "" CACHE FILEPATH "Matching prebuilt QSC static library")

if(MSVC)
	set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

if(QSC_SOURCE_DIR)
	get_filename_component(QSTP_QSC_ROOT "${QSC_SOURCE_DIR}" ABSOLUTE BASE_DIR "${CMAKE_CURRENT_SOURCE_DIR}")

	if(NOT EXISTS "${QSTP_QSC_ROOT}/CMakeLists.txt" OR
		NOT EXISTS "${QSTP_QSC_ROOT}/Source/QSC/qsccommon.h")
		message(FATAL_ERROR "QSC_SOURCE_DIR must point to the QSC repository root.")
	endif()

	add_subdirectory("${QSTP_QSC_ROOT}" "${CMAKE_CURRENT_BINARY_DIR}/qsc-build" EXCLUDE_FROM_ALL)
	# The nested project(QSC) caches its Source directory under the same name.
	set(QSC_SOURCE_DIR "${QSTP_QSC_ROOT}" CACHE PATH "Root of an external QSC source checkout" FORCE)
	set(QSC_LINK_TARGET qsc::qsc)
	set(QSC_INCLUDE_DIR "${QSTP_QSC_ROOT}/Source/QSC")
else()
	if(NOT EXISTS "${QSC_INCLUDE_DIR}/qsccommon.h" OR NOT EXISTS "${QSC_LIBRARY}")
		message(FATAL_ERROR "Provide QSC_SOURCE_DIR or both QSC_INCLUDE_DIR and QSC_LIBRARY for a matching QSC build.")
	endif()

	set(QSC_LINK_TARGET "${QSC_LIBRARY}")
endif()

set(QSTP_DIR "${CMAKE_CURRENT_SOURCE_DIR}/Source/QSTP")
set(QSTP_TEST_DIR "${CMAKE_CURRENT_SOURCE_DIR}/Source/Tests")

add_executable(QSTPTest
	"${QSTP_TEST_DIR}/qstptest.c"
	"${QSTP_TEST_DIR}/error_test.c"
	"${QSTP_TEST_DIR}/transport_test.c"
	"${QSTP_TEST_DIR}/provisioning_test.c"
	"${QSTP_TEST_DIR}/pki_test.c"
	"${QSTP_TEST_DIR}/test_logger.c"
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
target_link_libraries(QSTPTest PRIVATE ${QSC_LINK_TARGET} Threads::Threads)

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
