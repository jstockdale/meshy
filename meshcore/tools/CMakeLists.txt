# SPDX-License-Identifier: BSD-3-Clause
#
# tools/CMakeLists.txt -- mc-inspect and the meshy-meshcore-sdr selftest.

if(MESHY_MESHCORE_CRYPTO_BACKEND STREQUAL "NULL")
    message(FATAL_ERROR
        "MESHY_MESHCORE_BUILD_TOOLS needs a real crypto backend: configure with "
        "-DMESHY_MESHCORE_CRYPTO_BACKEND=OPENSSL (or MBEDTLS).  mc-inspect decrypts "
        "and hashes every frame; the NULL backend aborts on every primitive.")
endif()

add_executable(mc-inspect mc_inspect/mc_inspect.cpp)
target_link_libraries(mc-inspect PRIVATE meshy::meshcore meshy_meshcore_warnings)
target_compile_definitions(mc-inspect PRIVATE
    MC_INSPECT_BACKEND_NAME="${MESHY_MESHCORE_CRYPTO_BACKEND}")

# ---- tools_selftest ---------------------------------------------------------
#
# Runs `meshy-meshcore-sdr selftest` against this build's mc-inspect: every frame
# of the synthetic and keepalive vector packs is modulated to IQ, demodulated
# by rfcensus, decoded by mc-inspect and cross-checked with the reference
# parser.  The Python side needs numpy, cryptography, pynacl and an rfcensus
# checkout with the narrowband patch and a built liblora_demod.so (located
# via -DMESHY_MESHCORE_SDR_RFCENSUS=<checkout> or the MESHY_MESHCORE_SDR_RFCENSUS
# environment variable, or an installed rfcensus).  When any of that is
# missing the test is registered DISABLED and the reason is printed, so a
# missing tool never shows up as a failing codec.
if(BUILD_TESTING)
    find_package(Python3 COMPONENTS Interpreter QUIET)
    set(MESHY_MESHCORE_SDR_RFCENSUS "$ENV{MESHY_MESHCORE_SDR_RFCENSUS}" CACHE PATH
        "rfcensus checkout used by the meshy-meshcore-sdr selftest")
    set(_sdr_pkg "${CMAKE_CURRENT_SOURCE_DIR}/meshy_meshcore_sdr")
    set(_sdr_env "PYTHONPATH=${_sdr_pkg}")
    if(MESHY_MESHCORE_SDR_RFCENSUS)
        list(APPEND _sdr_env "MESHY_MESHCORE_SDR_RFCENSUS=${MESHY_MESHCORE_SDR_RFCENSUS}")
    endif()
    if(Python3_Interpreter_FOUND)
        add_test(NAME tools_selftest
            COMMAND "${Python3_EXECUTABLE}" -m meshy_meshcore_sdr selftest
                    --mc-inspect "$<TARGET_FILE:mc-inspect>")
        set_tests_properties(tools_selftest PROPERTIES
            ENVIRONMENT "${_sdr_env}" TIMEOUT 1800)
        execute_process(
            COMMAND ${CMAKE_COMMAND} -E env ${_sdr_env}
                    "${Python3_EXECUTABLE}" -m meshy_meshcore_sdr selftest --check-only
            RESULT_VARIABLE _rc
            OUTPUT_VARIABLE _out ERROR_VARIABLE _out
            OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_STRIP_TRAILING_WHITESPACE)
        if(NOT _rc EQUAL 0)
            message(STATUS "tools: tools_selftest DISABLED -- ${_out}")
            set_tests_properties(tools_selftest PROPERTIES DISABLED TRUE)
        endif()
    else()
        message(STATUS "tools: python3 not found; tools_selftest not registered")
    endif()
endif()
