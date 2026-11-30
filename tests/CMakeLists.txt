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

# ---- Identity tests (Stage 4) -------------------------------------------
#
# Always built (the mock-backend portion validates the rejection loop
# without touching real Ed25519).  Fixture-pubkey + statistical-keygen
# sections are skipped when MESHCORE_TEST_SKIP_ED25519_SIGN is set,
# matching the bootstrap test's policy: NULL panics on every primitive
# (so it cannot derive pubkeys); stock mbedTLS 3.6.0 lacks PSA EdDSA.
meshcore_lite_add_unit_test(test_identity test_identity.cpp)
if(MESHCORE_CRYPTO_BACKEND STREQUAL "MBEDTLS" OR
   MESHCORE_CRYPTO_BACKEND STREQUAL "NULL")
    target_compile_definitions(test_identity PRIVATE
        MESHCORE_TEST_SKIP_ED25519_SIGN=1)
endif()

# ---- ADVERT payload tests (Stage 6) -------------------------------------
#
# Decoder / app-data parser sections always run.  Sign+verify sections
# are gated on MESHCORE_TEST_SKIP_ED25519_SIGN for the same reasons as
# test_identity.
meshcore_lite_add_unit_test(test_payload_advert test_payload_advert.cpp)
if(MESHCORE_CRYPTO_BACKEND STREQUAL "MBEDTLS" OR
   MESHCORE_CRYPTO_BACKEND STREQUAL "NULL")
    target_compile_definitions(test_payload_advert PRIVATE
        MESHCORE_TEST_SKIP_ED25519_SIGN=1)
endif()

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
    # Stock mbedTLS 3.6.0 has no PSA EdDSA implementation (only the API
    # surface is present), so the Ed25519 sign/verify section of the test
    # cannot run on this platform.  X25519 ECDH and the meshcore-specific
    # transposition do work, since they use SHA-512 + MPI + Montgomery
    # ECDH -- all of which 3.6.0 fully implements.
    if(MESHCORE_CRYPTO_BACKEND STREQUAL "MBEDTLS")
        target_compile_definitions(test_crypto_primitives PRIVATE
            MESHCORE_TEST_SKIP_ED25519_SIGN=1)
    endif()
    add_test(NAME test_crypto_primitives COMMAND test_crypto_primitives)

    # ---- Synthetic-envelope-driven Stage-5 wire test ----------------------
    set(_se_json   "${CMAKE_CURRENT_SOURCE_DIR}/vectors/meshcore_lite_synthetic_vectors.json")
    set(_se_script "${CMAKE_CURRENT_SOURCE_DIR}/scripts/gen_synthetic_envelope_inc.py")
    set(_se_inc    "${CMAKE_CURRENT_BINARY_DIR}/synthetic_envelope.inc")

    add_custom_command(
        OUTPUT  "${_se_inc}"
        COMMAND "${Python3_EXECUTABLE}" "${_se_script}" "${_se_json}" "${_se_inc}"
        DEPENDS "${_se_json}" "${_se_script}"
        COMMENT "Generating synthetic_envelope.inc from ${_se_json}"
        VERBATIM)
    add_custom_target(meshcore_lite_synthetic_envelope_inc
        DEPENDS "${_se_inc}")

    add_executable(test_wire test_wire.cpp "${_se_inc}")
    target_link_libraries(test_wire
        PRIVATE meshcore_lite::lib meshcore_lite_warnings)
    target_include_directories(test_wire PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}"
        "${CMAKE_CURRENT_BINARY_DIR}")
    add_dependencies(test_wire meshcore_lite_synthetic_envelope_inc)
    add_test(NAME test_wire COMMAND test_wire)

    # ---- TXT_MSG / PAIR-ENC / ACK / §14 CRC test (Stage 6) ---------------
    # Needs SHA-256 / HMAC / AES at runtime; not linked into NULL builds
    # since every primitive there panics.  Runs unconditionally on
    # OPENSSL and MBEDTLS -- it does NOT touch Ed25519, so the
    # MESHCORE_TEST_SKIP_ED25519_SIGN gate isn't needed.
    add_executable(test_payload_txt_msg test_payload_txt_msg.cpp)
    target_link_libraries(test_payload_txt_msg
        PRIVATE meshcore_lite::lib meshcore_lite_warnings)
    target_include_directories(test_payload_txt_msg PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}")
    add_test(NAME test_payload_txt_msg COMMAND test_payload_txt_msg)

    # ---- GRP_TXT / GRP_DATA / CHAN-ENC test (Stage 7) -------------------
    # Same gating as test_payload_txt_msg: needs SHA/HMAC/AES; no Ed25519.
    add_executable(test_payload_grp test_payload_grp.cpp)
    target_link_libraries(test_payload_grp
        PRIVATE meshcore_lite::lib meshcore_lite_warnings)
    target_include_directories(test_payload_grp PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}")
    add_test(NAME test_payload_grp COMMAND test_payload_grp)

    # ---- ANON_REQ + ANON-ENC test (Stage 7) -----------------------------
    # Uses pinned shared_secret_hex from the JSON, no Ed25519/X25519 needed.
    add_executable(test_payload_anon_req test_payload_anon_req.cpp)
    target_link_libraries(test_payload_anon_req
        PRIVATE meshcore_lite::lib meshcore_lite_warnings)
    target_include_directories(test_payload_anon_req PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}")
    add_test(NAME test_payload_anon_req COMMAND test_payload_anon_req)

    # ---- PATH plaintext via PAIR-ENC test (Stage 7) ---------------------
    # Needs SHA/HMAC/AES (decrypt + re-encrypt round-trip).
    add_executable(test_payload_path test_payload_path.cpp)
    target_link_libraries(test_payload_path
        PRIVATE meshcore_lite::lib meshcore_lite_warnings)
    target_include_directories(test_payload_path PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}")
    add_test(NAME test_payload_path COMMAND test_payload_path)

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
meshcore_lite_add_unit_test(test_payload_trace      test_payload_trace.cpp)
meshcore_lite_add_unit_test(test_payload_control    test_payload_control.cpp)
meshcore_lite_add_unit_test(test_payload_multipart  test_payload_multipart.cpp)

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
else()
    message(STATUS "tests: python3 interpreter not found; skipping Python CI gates")
endif()
