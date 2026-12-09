# SPDX-License-Identifier: BSD-3-Clause

add_executable(kestrel_session_example 01_kestrel_session.cpp)
set_target_properties(kestrel_session_example PROPERTIES
    CXX_STANDARD 17 CXX_STANDARD_REQUIRED ON CXX_EXTENSIONS OFF)
target_link_libraries(kestrel_session_example PRIVATE
    meshy::kestrel
    meshy_kestrel_warnings)

if(BUILD_TESTING)
    add_test(NAME kestrel_example_session COMMAND kestrel_session_example)
endif()
