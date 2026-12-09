# SPDX-License-Identifier: BSD-3-Clause

add_executable(kestrel_tests test_kestrel.cpp)
set_target_properties(kestrel_tests PROPERTIES
    CXX_STANDARD 17 CXX_STANDARD_REQUIRED ON CXX_EXTENSIONS OFF)
target_link_libraries(kestrel_tests PRIVATE
    meshy::kestrel
    meshy::meshy
    meshy_kestrel_warnings)

add_test(NAME kestrel_conformance COMMAND kestrel_tests)
