# SPDX-License-Identifier: BSD-3-Clause
#
# tests/meshcore/fuzz/CMakeLists.txt -- the deterministic mutation fuzzer.
#
# Only added when MESHY_MESHCORE_BUILD_FUZZ is ON (tests/meshcore/CMakeLists.txt).
#
# One command, from the repository root, configures, builds and runs it:
#
#   tests/meshcore/fuzz/run_fuzz.sh [iterations] [rng_seed] [ecdh_every]
#
# (default 5000000 iterations, seed 1, ECDH on every 16th ANON_REQ).
# By hand:
#
#   cmake -S . -B build/fuzz -G Ninja -DMESHY_MESHCORE_CRYPTO_BACKEND=OPENSSL \
#         -DMESHY_MESHCORE_BUILD_FUZZ=ON
#   cmake --build build/fuzz --target fuzz_frames
#   build/fuzz/tests/fuzz/fuzz_frames 5000000 1
#
# ctest runs a short fixed-seed pass as `fuzz_smoke`.
#
# The harness compiles the implementation (MESHY_MESHCORE_IMPLEMENTATION and
# the backend selection) into its own translation unit instead of
# linking meshy::meshcore, so every codec and backend wrapper function
# it reaches is built with the sanitizers; it links the crypto library
# directly.

if(MESHY_MESHCORE_CRYPTO_BACKEND STREQUAL "NULL")
    message(FATAL_ERROR
        "MESHY_MESHCORE_BUILD_FUZZ needs a real crypto backend (OPENSSL or MBEDTLS); "
        "every primitive aborts under NULL.")
endif()
if(NOT CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    message(FATAL_ERROR "MESHY_MESHCORE_BUILD_FUZZ needs GCC or Clang (ASan + UBSan).")
endif()

set(_fz_script "${CMAKE_CURRENT_SOURCE_DIR}/extract_seeds.py")
set(_fz_syn    "${CMAKE_CURRENT_SOURCE_DIR}/../vectors/meshcore_lite_synthetic_vectors.json")
set(_fz_ka     "${CMAKE_CURRENT_SOURCE_DIR}/../vectors/meshcore_lite_keepalive_vectors.json")
set(_fz_inc    "${CMAKE_CURRENT_BINARY_DIR}/fuzz_seeds.inc")
add_custom_command(
    OUTPUT  "${_fz_inc}"
    COMMAND "${Python3_EXECUTABLE}" "${_fz_script}" "${_fz_syn}" "${_fz_ka}" "${_fz_inc}"
    DEPENDS "${_fz_script}" "${_fz_syn}" "${_fz_ka}"
    COMMENT "Generating fuzz_seeds.inc from the JSON vector packs"
    VERBATIM)

add_executable(fuzz_frames fuzz_frames.cpp "${_fz_inc}")
target_include_directories(fuzz_frames PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
target_link_libraries(fuzz_frames PRIVATE meshy::meshcore_headers meshy_meshcore_warnings)
target_compile_definitions(fuzz_frames PRIVATE ${_meshy_meshcore_backend_define})
if(MESHY_MESHCORE_CRYPTO_BACKEND STREQUAL "OPENSSL")
    target_link_libraries(fuzz_frames PRIVATE OpenSSL::Crypto)
elseif(MESHY_MESHCORE_CRYPTO_BACKEND STREQUAL "MBEDTLS")
    target_include_directories(fuzz_frames PRIVATE "${MESHY_MESHCORE_MBEDTLS_INCLUDE_DIR}")
    target_link_libraries(fuzz_frames PRIVATE "${MESHY_MESHCORE_MBEDTLS_CRYPTO_LIB}")
endif()

set(_fz_sanitize -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer)
target_compile_options(fuzz_frames PRIVATE ${_fz_sanitize} -g -O1)
target_link_options(fuzz_frames PRIVATE ${_fz_sanitize})

# Short fixed-seed pass: 20000 mutated inputs plus the seeds, ECDH on
# every 16th ANON_REQ.  A sanitizer error or any invariant violation
# fails it.
add_test(NAME fuzz_smoke COMMAND fuzz_frames 20000 1 16)
set_tests_properties(fuzz_smoke PROPERTIES
    ENVIRONMENT "ASAN_OPTIONS=detect_leaks=1:abort_on_error=0;UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1")
