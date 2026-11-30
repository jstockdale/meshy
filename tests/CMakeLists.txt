# SPDX-License-Identifier: BSD-3-Clause
#
# tests/CMakeLists.txt
#
# One executable per test source, driven by ctest.  Every expected value
# that comes from a vector pack reaches the C++ through a generated
# header (tests/scripts/gen_*_inc.py reads tests/vectors/*.json), so no
# vector hex is typed into a test.  The generators refuse input they do
# not understand, and each test asserts how many vectors it consumed.
#
# Backends:
#   OPENSSL   everything runs.
#   MBEDTLS   everything runs; the Ed25519 sections decide at run time,
#             with ed25519_available(), whether to check known answers or
#             the documented failure behaviour (stock mbedTLS 3.6 exposes
#             the PSA EdDSA API without the algorithm).
#   NULL      every primitive aborts by design, so only the structural
#             tests are built, plus one death test per primitive.

find_package(Python3 COMPONENTS Interpreter QUIET)
if(NOT Python3_Interpreter_FOUND)
    message(FATAL_ERROR
        "Python3 interpreter not found; the tests generate their vector "
        "headers from tests/vectors/*.json with it (standard library only).")
endif()

# The version is stated in three places: VERSION (which project() reads),
# the header macros (test_common compares them with project()), and the
# ESP-IDF component manifest, checked here.
file(STRINGS "${PROJECT_SOURCE_DIR}/components/meshy-meshcore/idf_component.yml"
     _idf_version_line REGEX "^version:")
if(NOT _idf_version_line MATCHES "\"${PROJECT_VERSION}\"")
    message(FATAL_ERROR
        "components/meshy-meshcore/idf_component.yml says '${_idf_version_line}' "
        "but VERSION says ${PROJECT_VERSION}; update the manifest.")
endif()

set(_vec_dir    "${CMAKE_CURRENT_SOURCE_DIR}/vectors")
set(_script_dir "${CMAKE_CURRENT_SOURCE_DIR}/scripts")
set(_synthetic_json  "${_vec_dir}/meshcore_lite_synthetic_vectors.json")
set(_bootstrap_json  "${_vec_dir}/meshcore_lite_bootstrap_vectors.json")
set(_keepalive_json  "${_vec_dir}/meshcore_lite_keepalive_vectors.json")
set(_crosscheck_json "${_vec_dir}/meshcore_lite_crosscheck_vectors.json")

# ---- Generated vector headers -------------------------------------------
#
# meshy_meshcore_generate_inc(<name> <script> <json>...) declares
# ${CMAKE_CURRENT_BINARY_DIR}/<name>.inc, produced by running
# tests/scripts/<script> on the given packs.  A header is only generated
# when a test that lists it is built.
function(meshy_meshcore_generate_inc name script)
    set(_out "${CMAKE_CURRENT_BINARY_DIR}/${name}.inc")
    add_custom_command(
        OUTPUT  "${_out}"
        COMMAND "${Python3_EXECUTABLE}" "${_script_dir}/${script}" ${ARGN} "${_out}"
        DEPENDS "${_script_dir}/${script}" ${ARGN}
        COMMENT "Generating ${name}.inc"
        VERBATIM)
    add_custom_target(meshy_meshcore_gen_${name} DEPENDS "${_out}")
endfunction()

# Envelope facts of every synthetic frame and of the keepalive pack's full
# frame; the channel PSK fixtures with their base64 spelling.
meshy_meshcore_generate_inc(synthetic_envelope gen_synthetic_envelope_inc.py
    "${_synthetic_json}" "${_keepalive_json}")
# Fixture identities, pinned shared secrets, and who sent each encrypted
# vector to whom.
meshy_meshcore_generate_inc(synthetic_fixtures gen_synthetic_fixtures_inc.py
    "${_synthetic_json}")
# Payload ground truth of the synthetic pack (TXT_MSG, ACK, ADVERT, GRP,
# ANON_REQ, PATH, TRACE).
meshy_meshcore_generate_inc(payload_vectors gen_payload_vectors_inc.py
    "${_synthetic_json}")
# Frames, packet hashes, TRACE chains, CONTROL and MULTIPART ground truth
# for the receive-pipeline tests.
meshy_meshcore_generate_inc(pipeline_vectors gen_pipeline_vectors_inc.py
    "${_synthetic_json}")
# The non-authoritative pack generated from the spec author's Python
# reference (see vectors/meshcore_lite_crosscheck_vectors.json).
meshy_meshcore_generate_inc(crosscheck_vectors gen_crosscheck_inc.py
    "${_crosscheck_json}")
meshy_meshcore_generate_inc(bootstrap_vectors gen_bootstrap_vectors_inc.py
    "${_bootstrap_json}")
meshy_meshcore_generate_inc(keepalive_vectors gen_keepalive_vectors_inc.py
    "${_keepalive_json}")

# meshy_meshcore_add_test(<target> <source> [<generated header name>...])
function(meshy_meshcore_add_test target source)
    add_executable(${target} ${source})
    target_link_libraries(${target}
        PRIVATE meshy::meshcore meshy_meshcore_warnings)
    target_include_directories(${target} PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}"
        "${CMAKE_CURRENT_BINARY_DIR}")
    foreach(_inc IN LISTS ARGN)
        target_sources(${target} PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/${_inc}.inc")
        add_dependencies(${target} meshy_meshcore_gen_${_inc})
    endforeach()
    add_test(NAME ${target} COMMAND ${target})
endfunction()

# ---- Tests that run on every backend, NULL included ----------------------
#
# No crypto primitive is called by these (or, for test_identity and the
# two payload tests below, the sections that need one are skipped under
# NULL).

meshy_meshcore_add_test(test_common       test_common.cpp)
meshy_meshcore_add_test(test_endian       test_endian.cpp)
meshy_meshcore_add_test(test_hex          test_hex.cpp          synthetic_envelope)
meshy_meshcore_add_test(test_base64       test_base64.cpp       synthetic_envelope)
meshy_meshcore_add_test(test_null_backend test_null_backend.cpp)

# test_common checks the header's version macros against project(VERSION).
target_compile_definitions(test_common PRIVATE
    MESHY_MESHCORE_TEST_PROJECT_VERSION_MAJOR=${PROJECT_VERSION_MAJOR}
    MESHY_MESHCORE_TEST_PROJECT_VERSION_MINOR=${PROJECT_VERSION_MINOR}
    MESHY_MESHCORE_TEST_PROJECT_VERSION_PATCH=${PROJECT_VERSION_PATCH})

# Dedup rings, ADVERT monotonicity table, ring selection, route roles,
# forwarding rules, the in-place forwarders and the TRACE relay step.
meshy_meshcore_add_test(test_pipeline          test_pipeline.cpp          pipeline_vectors)
meshy_meshcore_add_test(test_payload_control   test_payload_control.cpp   pipeline_vectors)
meshy_meshcore_add_test(test_payload_multipart test_payload_multipart.cpp pipeline_vectors)

# TRACE and ADVERT are structural apart from the ADVERT signature, which
# the test checks when the backend has Ed25519.
meshy_meshcore_add_test(test_payload_trace  test_payload_trace.cpp  payload_vectors crosscheck_vectors)
meshy_meshcore_add_test(test_payload_advert test_payload_advert.cpp payload_vectors crosscheck_vectors)

# The mock-backend part of test_identity (the first-byte rejection loop)
# runs everywhere; the fixture and statistical parts need Ed25519.
if(MESHY_MESHCORE_CRYPTO_BACKEND STREQUAL "NULL")
    meshy_meshcore_add_test(test_identity test_identity.cpp)
    target_compile_definitions(test_identity PRIVATE MESHY_MESHCORE_TEST_SKIP_ED25519_SIGN=1)
    foreach(_t test_payload_trace test_payload_advert)
        target_compile_definitions(${_t} PRIVATE MESHY_MESHCORE_TEST_NULL_BACKEND=1)
    endforeach()
else()
    meshy_meshcore_add_test(test_identity test_identity.cpp synthetic_fixtures)
endif()

# The generators must refuse what they do not understand: each is run
# against deliberately broken copies of its pack and must reject them all.
add_test(NAME gen_synthetic_envelope_selftest
    COMMAND "${Python3_EXECUTABLE}" "${_script_dir}/gen_synthetic_envelope_inc.py"
            --self-test "${_synthetic_json}" "${_keepalive_json}")
add_test(NAME gen_bootstrap_vectors_selftest
    COMMAND "${Python3_EXECUTABLE}" "${_script_dir}/gen_bootstrap_vectors_inc.py"
            --self-test "${_bootstrap_json}")

# ---- Tests that need a real crypto backend -------------------------------

if(NOT MESHY_MESHCORE_CRYPTO_BACKEND STREQUAL "NULL")
    # Every primitive against the bootstrap pack.
    meshy_meshcore_add_test(test_crypto_primitives test_crypto_primitives.cpp bootstrap_vectors)
    # Frame envelope and packet hash (SHA-256) for every synthetic frame.
    meshy_meshcore_add_test(test_wire test_wire.cpp synthetic_envelope)
    # One-shot encrypt/decrypt entry points from fixture seeds, plus the
    # hostile-key cases.  Needs X25519, not Ed25519.
    meshy_meshcore_add_test(test_envelope_e2e test_envelope_e2e.cpp synthetic_fixtures)
    # §10 transport codes and §7 packet hashes across forwarding.
    meshy_meshcore_add_test(test_routing test_routing.cpp pipeline_vectors)
    # §14 KEEP_ALIVE ACK CRC and the 4/5-byte ACK forms.
    meshy_meshcore_add_test(test_payload_keepalive test_payload_keepalive.cpp keepalive_vectors)
    # Envelope payloads: SHA-256 / HMAC / AES / X25519.
    meshy_meshcore_add_test(test_payload_txt_msg  test_payload_txt_msg.cpp  payload_vectors crosscheck_vectors)
    meshy_meshcore_add_test(test_payload_grp      test_payload_grp.cpp      payload_vectors crosscheck_vectors)
    meshy_meshcore_add_test(test_payload_anon_req test_payload_anon_req.cpp payload_vectors crosscheck_vectors)
    meshy_meshcore_add_test(test_payload_path     test_payload_path.cpp     payload_vectors crosscheck_vectors)

    # OpenSSL always has Ed25519; a build where ed25519_available() says
    # otherwise is broken and fails these tests.
    if(MESHY_MESHCORE_CRYPTO_BACKEND STREQUAL "OPENSSL")
        foreach(_t test_identity test_crypto_primitives test_envelope_e2e)
            target_compile_definitions(${_t} PRIVATE MESHY_MESHCORE_TEST_EXPECT_ED25519=1)
        endforeach()
    endif()
endif()

# ---- Mutation fuzzer (tests/fuzz) ----------------------------------------
#
# OFF by default.  When ON, builds fuzz_frames with ASan + UBSan and adds
# the `fuzz_smoke` ctest.  Long run, from the repository root:
#   tests/fuzz/run_fuzz.sh [iterations] [rng_seed] [ecdh_every]
option(MESHY_MESHCORE_BUILD_FUZZ
    "Build the deterministic mutation fuzzer in tests/fuzz (ASan + UBSan)" OFF)
if(MESHY_MESHCORE_BUILD_FUZZ)
    add_subdirectory(fuzz)
endif()

# Death tests for the null backend: one CTest entry per primitive,
# each invoking the same driver binary with a different argv[1].
add_executable(death_test_null_backend death_test_null_backend.cpp)
target_link_libraries(death_test_null_backend
    PRIVATE meshy::meshcore meshy_meshcore_warnings)
target_include_directories(death_test_null_backend
    PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")

set(_meshy_meshcore_null_panic_primitives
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
foreach(_prim IN LISTS _meshy_meshcore_null_panic_primitives)
    set(_test_name "death_null_backend_${_prim}")
    add_test(NAME ${_test_name}
             COMMAND bash
                 "${CMAKE_CURRENT_SOURCE_DIR}/expect_abort.sh"
                 "$<TARGET_FILE:death_test_null_backend>"
                 ${_prim})
endforeach()

# ---- Python checks ---------------------------------------------------------
#
# The spec author's validators run against the packs shipped under
# tests/vectors/, as part of the same ctest gate.  They need two
# third-party packages:
#   cryptography  -- both validators
#   pynacl        -- meshcore_synth.py
# Without them the cross-implementation check cannot run.  That is a
# missing tool, not a failing codec, so it is reported as a disabled test
# with an install hint instead of a red one.  The C++ suite depends on
# neither package.
function(_meshy_meshcore_need_py_module test module pip_name)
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

add_test(NAME py_bootstrap_vectors
    COMMAND "${Python3_EXECUTABLE}" "${_vec_dir}/verify_bootstrap_vectors.py"
            "${_bootstrap_json}")
_meshy_meshcore_need_py_module(py_bootstrap_vectors cryptography cryptography)

add_test(NAME py_synthetic_vectors
    COMMAND "${Python3_EXECUTABLE}" "${_vec_dir}/validate_synthetic_vectors.py"
            "${_synthetic_json}")
# The validator imports meshcore_synth from the same directory.
set_tests_properties(py_synthetic_vectors PROPERTIES
    ENVIRONMENT "PYTHONPATH=${_vec_dir}")
_meshy_meshcore_need_py_module(py_synthetic_vectors cryptography cryptography)
_meshy_meshcore_need_py_module(py_synthetic_vectors nacl         pynacl)

# Regenerate the cross-check pack from the reference into a temporary
# file and fail if it differs from the committed JSON.
add_test(NAME py_crosscheck_regen
    COMMAND "${Python3_EXECUTABLE}" "${_script_dir}/gen_crosscheck_vectors.py"
            "${_synthetic_json}" --check "${_crosscheck_json}")
_meshy_meshcore_need_py_module(py_crosscheck_regen cryptography cryptography)
_meshy_meshcore_need_py_module(py_crosscheck_regen nacl         pynacl)

# Re-derive the small-order Ed25519 encodings from the curve equation and
# compare with the table in identity.h.  Standard library only.
add_test(NAME py_small_order_table
    COMMAND "${Python3_EXECUTABLE}" "${_script_dir}/gen_small_order_table.py"
            --check "${CMAKE_CURRENT_SOURCE_DIR}/../include/meshy/meshcore/detail/identity.h")
