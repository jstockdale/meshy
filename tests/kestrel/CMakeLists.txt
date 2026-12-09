# SPDX-License-Identifier: BSD-3-Clause

add_executable(kestrel_tests test_kestrel.cpp)
set_target_properties(kestrel_tests PROPERTIES
    CXX_STANDARD 17 CXX_STANDARD_REQUIRED ON CXX_EXTENSIONS OFF)
target_link_libraries(kestrel_tests PRIVATE
    meshy::kestrel
    meshy::meshy
    meshy_kestrel_warnings)

if(MESHY_KESTREL_CRYPTO_BACKEND STREQUAL "NULL")
    set(_meshy_kestrel_expect_crypto 0)
else()
    set(_meshy_kestrel_expect_crypto 1)
endif()
target_compile_definitions(kestrel_tests PRIVATE
    MESHY_KESTREL_TEST_EXPECT_CRYPTO=${_meshy_kestrel_expect_crypto}
    MESHY_KESTREL_VECTORS_DIR="${CMAKE_CURRENT_SOURCE_DIR}/vectors")

add_test(NAME kestrel_conformance COMMAND kestrel_tests)
