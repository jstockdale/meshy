# SPDX-License-Identifier: BSD-3-Clause
#
# examples/CMakeLists.txt
#
# Each example is a complete program.  They call real crypto, so they are
# built only with a real backend, and each one is also run as a ctest so
# the code shown in the README keeps compiling and working.

if(MESHY_MESHCORE_CRYPTO_BACKEND STREQUAL "NULL")
    return()
endif()

add_executable(example_text_message text_message/main.cpp)
target_link_libraries(example_text_message
    PRIVATE meshy::meshcore meshy_meshcore_warnings)
if(MESHY_MESHCORE_BUILD_TESTS AND BUILD_TESTING)
    add_test(NAME example_text_message COMMAND example_text_message)
    # The example exits 77 on a backend without Ed25519.
    set_tests_properties(example_text_message PROPERTIES SKIP_RETURN_CODE 77)
endif()
