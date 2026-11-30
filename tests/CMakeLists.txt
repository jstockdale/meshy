# SPDX-License-Identifier: BSD-3-Clause
#
# tests/CMakeLists.txt — drive ctest with one executable per test source
# file plus a parameterised death-test binary for the null backend's
# per-primitive abort behaviour.

# Common configuration applied to every test target.
function(meshcore_lite_add_unit_test target source)
    add_executable(${target} ${source})
    target_link_libraries(${target}
        PRIVATE meshcore_lite::lib meshcore_lite_warnings)
    target_include_directories(${target}
        PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
    add_test(NAME ${target} COMMAND ${target})
endfunction()

meshcore_lite_add_unit_test(test_common  test_common.cpp)
meshcore_lite_add_unit_test(test_endian  test_endian.cpp)
meshcore_lite_add_unit_test(test_hex     test_hex.cpp)
meshcore_lite_add_unit_test(test_base64  test_base64.cpp)
meshcore_lite_add_unit_test(test_null_backend test_null_backend.cpp)

# ==== BEGIN package C block 1: generated headers for every backend =======
#
# synthetic_envelope.inc carries the envelope facts of the synthetic
# pack's vectors and the keepalive pack's full frame (test_wire), and the
# synthetic pack's channel PSK fixtures with their base64 spelling
# (test_base64, test_hex).  The codec tests run on every backend,
# including NULL, so the header is generated outside the crypto-only
# block below, and the generator needs Python on every backend.
find_package(Python3 COMPONENTS Interpreter QUIET)
if(NOT Python3_Interpreter_FOUND)
    message(FATAL_ERROR
        "Python3 interpreter not found; needed to generate the test "
        "vector headers from tests/vectors/*.json.")
endif()

set(_se_json   "${CMAKE_CURRENT_SOURCE_DIR}/vectors/meshcore_lite_synthetic_vectors.json")
set(_ka_json   "${CMAKE_CURRENT_SOURCE_DIR}/vectors/meshcore_lite_keepalive_vectors.json")
set(_se_script "${CMAKE_CURRENT_SOURCE_DIR}/scripts/gen_synthetic_envelope_inc.py")
set(_se_inc    "${CMAKE_CURRENT_BINARY_DIR}/synthetic_envelope.inc")
add_custom_command(
    OUTPUT  "${_se_inc}"
    COMMAND "${Python3_EXECUTABLE}" "${_se_script}" "${_se_json}" "${_ka_json}" "${_se_inc}"
    DEPENDS "${_se_json}" "${_ka_json}" "${_se_script}"
    COMMENT "Generating synthetic_envelope.inc from the synthetic and keepalive packs"
    VERBATIM)
add_custom_target(meshcore_lite_synthetic_envelope_inc
    DEPENDS "${_se_inc}")

foreach(_t test_hex test_base64)
    target_sources(${_t} PRIVATE "${_se_inc}")
    target_include_directories(${_t} PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
    add_dependencies(${_t} meshcore_lite_synthetic_envelope_inc)
endforeach()

# test_common checks the header's version macros against project(VERSION).
target_compile_definitions(test_common PRIVATE
    MESHCORE_TEST_PROJECT_VERSION_MAJOR=${PROJECT_VERSION_MAJOR}
    MESHCORE_TEST_PROJECT_VERSION_MINOR=${PROJECT_VERSION_MINOR}
    MESHCORE_TEST_PROJECT_VERSION_PATCH=${PROJECT_VERSION_PATCH})

# The generators must refuse what they do not understand; these run each
# one against deliberately broken copies of its JSON and expect a refusal.
add_test(NAME gen_synthetic_envelope_selftest
    COMMAND "${Python3_EXECUTABLE}" "${_se_script}" --self-test "${_se_json}" "${_ka_json}")
add_test(NAME gen_bootstrap_vectors_selftest
    COMMAND "${Python3_EXECUTABLE}"
            "${CMAKE_CURRENT_SOURCE_DIR}/scripts/gen_bootstrap_vectors_inc.py"
            --self-test
            "${CMAKE_CURRENT_SOURCE_DIR}/vectors/meshcore_lite_bootstrap_vectors.json")

# ---- Identity tests (Stage 4) -------------------------------------------
#
# Always built (the mock-backend portion validates the rejection loop
# without touching real Ed25519).  The fixture-pubkey and statistical
# sections need a real Ed25519:
#   NULL     compiled out (MESHCORE_TEST_SKIP_ED25519_SIGN), because every
#            primitive aborts there by design;
#   MBEDTLS  decided at run time by ed25519_available(); when it is false
#            (stock mbedTLS 3.6 has no PSA EdDSA) the test checks the
#            documented failure statuses instead;
#   OPENSSL  as MBEDTLS, and MESHCORE_TEST_EXPECT_ED25519 makes "not
#            available" a failure.
# The fixture identities come from synthetic_fixtures.inc, attached in
# package C block 3 (the header is generated in the crypto-only block).
meshcore_lite_add_unit_test(test_identity test_identity.cpp)
if(MESHCORE_CRYPTO_BACKEND STREQUAL "NULL")
    target_compile_definitions(test_identity PRIVATE
        MESHCORE_TEST_SKIP_ED25519_SIGN=1)
elseif(MESHCORE_CRYPTO_BACKEND STREQUAL "OPENSSL")
    target_compile_definitions(test_identity PRIVATE
        MESHCORE_TEST_EXPECT_ED25519=1)
endif()
# ==== END package C block 1 ===============================================

# ---- Bootstrap-vector-driven crypto primitives test ----------------------
#
# Generates `bootstrap_vectors.inc` from the JSON shipped under
# tests/vectors/, then builds a test executable that exercises every
# vector kind through the active backend.  Excluded from NULL builds
# because every primitive aborts there.
find_package(Python3 COMPONENTS Interpreter QUIET)
if(NOT MESHCORE_CRYPTO_BACKEND STREQUAL "NULL")
    if(NOT Python3_Interpreter_FOUND)
        message(FATAL_ERROR
            "Python3 interpreter not found; needed to generate "
            "bootstrap_vectors.inc for the crypto-primitives test.")
    endif()

    set(_bv_json   "${CMAKE_CURRENT_SOURCE_DIR}/vectors/meshcore_lite_bootstrap_vectors.json")
    set(_bv_script "${CMAKE_CURRENT_SOURCE_DIR}/scripts/gen_bootstrap_vectors_inc.py")
    set(_bv_inc    "${CMAKE_CURRENT_BINARY_DIR}/bootstrap_vectors.inc")

    add_custom_command(
        OUTPUT  "${_bv_inc}"
        COMMAND "${Python3_EXECUTABLE}" "${_bv_script}" "${_bv_json}" "${_bv_inc}"
        DEPENDS "${_bv_json}" "${_bv_script}"
        COMMENT "Generating bootstrap_vectors.inc from ${_bv_json}"
        VERBATIM)
    add_custom_target(meshcore_lite_bootstrap_vectors_inc
        DEPENDS "${_bv_inc}")

    add_executable(test_crypto_primitives
        test_crypto_primitives.cpp "${_bv_inc}")
    target_link_libraries(test_crypto_primitives
        PRIVATE meshcore_lite::lib meshcore_lite_warnings)
    target_include_directories(test_crypto_primitives PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}"
        "${CMAKE_CURRENT_BINARY_DIR}")
    add_dependencies(test_crypto_primitives
        meshcore_lite_bootstrap_vectors_inc)
    # ==== BEGIN package C block 2: Ed25519 decided at run time ==========
    # Whether Ed25519 works is a property of the linked library (stock
    # mbedTLS 3.6.0 ships the PSA EdDSA API without the algorithm), so
    # the test asks ed25519_available() at run time and, when it is
    # false, checks the documented failure behaviour instead.  OpenSSL
    # always has Ed25519; a build where it reports otherwise fails.
    if(MESHCORE_CRYPTO_BACKEND STREQUAL "OPENSSL")
        target_compile_definitions(test_crypto_primitives PRIVATE
            MESHCORE_TEST_EXPECT_ED25519=1)
    endif()
    # ==== END package C block 2 =========================================
    add_test(NAME test_crypto_primitives COMMAND test_crypto_primitives)

    # ---- Synthetic-envelope-driven Stage-5 wire test ----------------------
    # ==== BEGIN package C block 2b ======================================
    # synthetic_envelope.inc (_se_json / _se_script / _se_inc and the
    # meshcore_lite_synthetic_envelope_inc target) is generated in package
    # C block 1, for every backend; its add_custom_command and
    # add_custom_target used to be here.
    # ==== END package C block 2b ========================================
    add_executable(test_wire test_wire.cpp "${_se_inc}")
    target_link_libraries(test_wire
        PRIVATE meshcore_lite::lib meshcore_lite_warnings)
    target_include_directories(test_wire PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}"
        "${CMAKE_CURRENT_BINARY_DIR}")
    add_dependencies(test_wire meshcore_lite_synthetic_envelope_inc)
    add_test(NAME test_wire COMMAND test_wire)

    # ---- KEEP_ALIVE §14 ACK-CRC test (Round 3 / Q6) ---------------------
    # Drives the meshcore_lite_keepalive_vectors.json pair attached to
    # Agent A's Round-3 answers.  Uses the §3 composite (SHA/HMAC/AES);
    # not linked under NULL.
    add_executable(test_payload_keepalive test_payload_keepalive.cpp)
    target_link_libraries(test_payload_keepalive
        PRIVATE meshcore_lite::lib meshcore_lite_warnings)
    target_include_directories(test_payload_keepalive PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}")
    add_test(NAME test_payload_keepalive COMMAND test_payload_keepalive)

    # ---- One-shot envelope entry points, seed-to-wire ---------------------
    # pair_enc_* / anon_enc_* driven from fixture seeds and public keys for
    # every encrypted vector in the synthetic pack, plus the hostile-key
    # regression cases.  Needs X25519 but not Ed25519, so it runs in full
    # on OPENSSL and on stock mbedTLS.
    set(_sf_script "${CMAKE_CURRENT_SOURCE_DIR}/scripts/gen_synthetic_fixtures_inc.py")
    set(_sf_inc    "${CMAKE_CURRENT_BINARY_DIR}/synthetic_fixtures.inc")
    add_custom_command(
        OUTPUT  "${_sf_inc}"
        COMMAND "${Python3_EXECUTABLE}" "${_sf_script}" "${_se_json}" "${_sf_inc}"
        DEPENDS "${_se_json}" "${_sf_script}"
        COMMENT "Generating synthetic_fixtures.inc from ${_se_json}"
        VERBATIM)
    add_custom_target(meshcore_lite_synthetic_fixtures_inc
        DEPENDS "${_sf_inc}")

    add_executable(test_envelope_e2e test_envelope_e2e.cpp "${_sf_inc}")
    target_link_libraries(test_envelope_e2e
        PRIVATE meshcore_lite::lib meshcore_lite_warnings)
    target_include_directories(test_envelope_e2e PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}"
        "${CMAKE_CURRENT_BINARY_DIR}")
    add_dependencies(test_envelope_e2e meshcore_lite_synthetic_fixtures_inc)
    if(MESHCORE_CRYPTO_BACKEND STREQUAL "OPENSSL")
        # OpenSSL always has Ed25519; a build where it reports otherwise
        # is broken and should fail the suite.
        target_compile_definitions(test_envelope_e2e PRIVATE
            MESHCORE_TEST_EXPECT_ED25519=1)
    endif()
    add_test(NAME test_envelope_e2e COMMAND test_envelope_e2e)

    # ==== BEGIN package C block 3: fixture identities for test_identity ==
    # test_identity reads the fixture seeds and public keys from the
    # same generated header as test_envelope_e2e instead of typing them.
    target_sources(test_identity PRIVATE "${_sf_inc}")
    target_include_directories(test_identity PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
    add_dependencies(test_identity meshcore_lite_synthetic_fixtures_inc)
    # ==== END package C block 3 ==========================================

    # ---- Routing pieces test (Stage 8) ----------------------------------
    # §10 transport-code derivation needs HMAC-SHA-256.  Dedup tables and
    # ADVERT monotonicity table are pure data-structure code; they're
    # included here for proximity, not because they need crypto.
    add_executable(test_routing test_routing.cpp)
    target_link_libraries(test_routing
        PRIVATE meshcore_lite::lib meshcore_lite_warnings)
    target_include_directories(test_routing PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}")
    add_test(NAME test_routing COMMAND test_routing)
endif()

# ---- TRACE / CONTROL / MULTIPART tests (Stage 7) ------------------------
#
# These payloads are entirely structural -- no crypto, no Ed25519 --
# so they run on every backend INCLUDING NULL.  Add them outside the
# crypto-backend conditional.
meshcore_lite_add_unit_test(test_payload_control    test_payload_control.cpp)
meshcore_lite_add_unit_test(test_payload_multipart  test_payload_multipart.cpp)

# ==== BEGIN package B block 1: generator-driven payload tests ==============
#
# The TXT_MSG / ACK, ADVERT, GRP, ANON_REQ, PATH and TRACE tests take every
# expected value from two generated includes, never from hex typed into
# the C++ (shared brief, "House rules for tests"):
#
#   payload_vectors.inc     <- vectors/meshcore_lite_synthetic_vectors.json
#                              by scripts/gen_payload_vectors_inc.py
#   crosscheck_vectors.inc  <- vectors/meshcore_lite_crosscheck_vectors.json
#                              by scripts/gen_crosscheck_inc.py
#
# Both generators use only the Python standard library, and both refuse a
# vector field they do not know how to assert.  The includes are needed on
# every backend (the ADVERT and TRACE tests also run under NULL), so Python
# is required here regardless of the backend.
if(NOT Python3_Interpreter_FOUND)
    message(FATAL_ERROR
        "Python3 interpreter not found; needed to generate payload_vectors.inc "
        "and crosscheck_vectors.inc for the payload tests.")
endif()

set(_pv_json   "${CMAKE_CURRENT_SOURCE_DIR}/vectors/meshcore_lite_synthetic_vectors.json")
set(_pv_script "${CMAKE_CURRENT_SOURCE_DIR}/scripts/gen_payload_vectors_inc.py")
set(_pv_inc    "${CMAKE_CURRENT_BINARY_DIR}/payload_vectors.inc")
add_custom_command(
    OUTPUT  "${_pv_inc}"
    COMMAND "${Python3_EXECUTABLE}" "${_pv_script}" "${_pv_json}" "${_pv_inc}"
    DEPENDS "${_pv_json}" "${_pv_script}"
    COMMENT "Generating payload_vectors.inc from ${_pv_json}"
    VERBATIM)

set(_xc_json   "${CMAKE_CURRENT_SOURCE_DIR}/vectors/meshcore_lite_crosscheck_vectors.json")
set(_xc_script "${CMAKE_CURRENT_SOURCE_DIR}/scripts/gen_crosscheck_inc.py")
set(_xc_inc    "${CMAKE_CURRENT_BINARY_DIR}/crosscheck_vectors.inc")
add_custom_command(
    OUTPUT  "${_xc_inc}"
    COMMAND "${Python3_EXECUTABLE}" "${_xc_script}" "${_xc_json}" "${_xc_inc}"
    DEPENDS "${_xc_json}" "${_xc_script}"
    COMMENT "Generating crosscheck_vectors.inc from ${_xc_json}"
    VERBATIM)
add_custom_target(meshcore_lite_payload_vector_incs
    DEPENDS "${_pv_inc}" "${_xc_inc}")

function(meshcore_lite_add_vector_test target source)
    add_executable(${target} ${source} "${_pv_inc}" "${_xc_inc}")
    target_link_libraries(${target}
        PRIVATE meshcore_lite::lib meshcore_lite_warnings)
    target_include_directories(${target} PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}"
        "${CMAKE_CURRENT_BINARY_DIR}")
    add_dependencies(${target} meshcore_lite_payload_vector_incs)
    add_test(NAME ${target} COMMAND ${target})
    # Every crypto primitive aborts under NULL; these two tests skip the
    # sections that need one when this is set.
    if(MESHCORE_CRYPTO_BACKEND STREQUAL "NULL")
        target_compile_definitions(${target} PRIVATE MESHCORE_TEST_NULL_BACKEND=1)
    endif()
endfunction()

# Structural codecs: run on every backend, NULL included.  The ADVERT
# test decides at run time, with ed25519_available(), whether the active
# backend can sign and verify; only NULL skips that at compile time.
meshcore_lite_add_vector_test(test_payload_trace  test_payload_trace.cpp)
meshcore_lite_add_vector_test(test_payload_advert test_payload_advert.cpp)

# Envelope codecs: need SHA-256 / HMAC / AES / X25519, not Ed25519.
if(NOT MESHCORE_CRYPTO_BACKEND STREQUAL "NULL")
    meshcore_lite_add_vector_test(test_payload_txt_msg  test_payload_txt_msg.cpp)
    meshcore_lite_add_vector_test(test_payload_grp      test_payload_grp.cpp)
    meshcore_lite_add_vector_test(test_payload_anon_req test_payload_anon_req.cpp)
    meshcore_lite_add_vector_test(test_payload_path     test_payload_path.cpp)
endif()
# ==== END package B block 1 ==================================================

# ==== BEGIN package C block 4: mutation fuzzer (tests/fuzz) ==============
# OFF by default.  When ON, builds fuzz_frames with ASan + UBSan and adds
# the `fuzz_smoke` ctest.  Long run, from the repository root:
#   tests/fuzz/run_fuzz.sh [iterations] [rng_seed] [ecdh_every]
option(MESHCORE_BUILD_FUZZ
    "Build the deterministic mutation fuzzer in tests/fuzz (ASan + UBSan)" OFF)
if(MESHCORE_BUILD_FUZZ)
    add_subdirectory(fuzz)
endif()
# ==== END package C block 4 ===============================================

# Death tests for the null backend: one CTest entry per primitive,
# each invoking the same driver binary with a different argv[1].
add_executable(death_test_null_backend death_test_null_backend.cpp)
target_link_libraries(death_test_null_backend
    PRIVATE meshcore_lite::lib meshcore_lite_warnings)
target_include_directories(death_test_null_backend
    PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")

set(_meshcore_lite_null_panic_primitives
    sha256
    hmac
    aes_enc
    aes_dec
    ed25519_sign
    ed25519_verify
    ed25519_pubkey_from_seed
    x25519
    random_secure
    random_fast)
# Each death test is wrapped by tests/expect_abort.sh, which converts
# the SIGABRT-induced exit status (134) to a clean exit 0 and any
# other outcome to a failure.  This avoids CTest's OTHER_FAULT
# classification, which would otherwise override WILL_FAIL and
# PASS_REGULAR_EXPRESSION on signal-terminated subprocesses.
foreach(_prim IN LISTS _meshcore_lite_null_panic_primitives)
    set(_test_name "death_null_backend_${_prim}")
    add_test(NAME ${_test_name}
             COMMAND bash
                 "${CMAKE_CURRENT_SOURCE_DIR}/expect_abort.sh"
                 "$<TARGET_FILE:death_test_null_backend>"
                 ${_prim})
endforeach()

# Python-side CI gates: run the bootstrap-vector verifier and the
# synthetic-vector validator against the same JSON files we ship under
# tests/vectors/.  These run as part of `ctest` so they're integrated
# into the same green-light gate.
find_package(Python3 COMPONENTS Interpreter QUIET)
if(Python3_Interpreter_FOUND)
    add_test(NAME py_bootstrap_vectors
        COMMAND "${Python3_EXECUTABLE}"
                "${CMAKE_CURRENT_SOURCE_DIR}/vectors/verify_bootstrap_vectors.py"
                "${CMAKE_CURRENT_SOURCE_DIR}/vectors/meshcore_lite_bootstrap_vectors.json")
    add_test(NAME py_synthetic_vectors
        COMMAND "${Python3_EXECUTABLE}"
                "${CMAKE_CURRENT_SOURCE_DIR}/vectors/validate_synthetic_vectors.py"
                "${CMAKE_CURRENT_SOURCE_DIR}/vectors/meshcore_lite_synthetic_vectors.json")
    # Make the synth module importable by the validator and generator.
    set_tests_properties(py_synthetic_vectors PROPERTIES
        ENVIRONMENT "PYTHONPATH=${CMAKE_CURRENT_SOURCE_DIR}/vectors")

    # The reference scripts need two third-party packages:
    #   cryptography  -- both scripts
    #   pynacl        -- meshcore_synth.py (so py_synthetic_vectors only)
    # Without them the cross-check cannot run.  That is a missing tool,
    # not a failing codec, so report it as a disabled test with a clear
    # message instead of a red one.  The C++ suite does not depend on
    # either package.
    function(_meshcore_lite_need_py_module test module pip_name)
        execute_process(
            COMMAND "${Python3_EXECUTABLE}" -c "import ${module}"
            RESULT_VARIABLE _rc OUTPUT_QUIET ERROR_QUIET)
        if(NOT _rc EQUAL 0)
            message(STATUS
                "tests: ${test} DISABLED -- Python module '${module}' not found "
                "(pip install ${pip_name}).  The cross-implementation check "
                "against the reference will not run.")
            set_tests_properties(${test} PROPERTIES DISABLED TRUE)
        endif()
    endfunction()
    _meshcore_lite_need_py_module(py_bootstrap_vectors cryptography cryptography)
    _meshcore_lite_need_py_module(py_synthetic_vectors cryptography cryptography)
    _meshcore_lite_need_py_module(py_synthetic_vectors nacl         pynacl)

    # ==== BEGIN package B block 2: Python regeneration checks ===============
    #
    # py_crosscheck_regen: regenerate the cross-check pack from the spec
    # author's reference (meshcore_synth.py) into a temporary file and fail
    # if it differs from the committed JSON.  Needs the same two packages as
    # py_synthetic_vectors.
    add_test(NAME py_crosscheck_regen
        COMMAND "${Python3_EXECUTABLE}"
                "${CMAKE_CURRENT_SOURCE_DIR}/scripts/gen_crosscheck_vectors.py"
                "${CMAKE_CURRENT_SOURCE_DIR}/vectors/meshcore_lite_synthetic_vectors.json"
                --check
                "${CMAKE_CURRENT_SOURCE_DIR}/vectors/meshcore_lite_crosscheck_vectors.json")
    _meshcore_lite_need_py_module(py_crosscheck_regen cryptography cryptography)
    _meshcore_lite_need_py_module(py_crosscheck_regen nacl         pynacl)

    # py_small_order_table: re-derive the small-order Ed25519 encodings from
    # the curve equation and compare with the table pasted into identity.h.
    # Standard library only.
    add_test(NAME py_small_order_table
        COMMAND "${Python3_EXECUTABLE}"
                "${CMAKE_CURRENT_SOURCE_DIR}/scripts/gen_small_order_table.py"
                --check
                "${CMAKE_CURRENT_SOURCE_DIR}/../include/meshcore/detail/identity.h")
    # ==== END package B block 2 ==============================================
else()
    message(STATUS "tests: python3 interpreter not found; skipping Python CI gates")
endif()
