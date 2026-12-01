# SPDX-License-Identifier: BSD-3-Clause

get_filename_component(MESHY_REPO "${CMAKE_CURRENT_LIST_DIR}/../../../.." ABSOLUTE)

set(embed_args)
if(NOT CMAKE_BUILD_EARLY_EXPANSION)
    # Every vector file in the repository, bundled into one text blob.
    file(GLOB VECTOR_FILES "${MESHY_REPO}/tests/test_vectors/*.json")
    set(VECTOR_BUNDLE "${CMAKE_BINARY_DIR}/vectors.bundle")
    execute_process(COMMAND ${PYTHON} "${CMAKE_CURRENT_LIST_DIR}/../make_bundle.py" "${VECTOR_BUNDLE}" ${VECTOR_FILES}
                    RESULT_VARIABLE bundle_rc)
    if(NOT bundle_rc EQUAL 0)
        message(FATAL_ERROR "could not bundle the vector files")
    endif()
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${VECTOR_FILES})
    set(embed_args EMBED_TXTFILES "${VECTOR_BUNDLE}")
endif()

idf_component_register(SRCS "device_runner.cpp"
                       INCLUDE_DIRS "."
                       REQUIRES meshy esp_timer
                       ${embed_args})

if(NOT CMAKE_BUILD_EARLY_EXPANSION)
    # tests/run_vectors.cpp is compiled as part of device_runner.cpp.
    target_include_directories(${COMPONENT_LIB} PRIVATE "${MESHY_REPO}/tests")

    # nlohmann/json is header-only and target-independent, so the host's copy
    # is used. Only that one directory is copied into the build tree; the
    # host include directory itself must not be on a cross-compiler's path.
    if(NOT NLOHMANN_JSON_INCLUDE_DIR)
        foreach(dir /usr/include /usr/local/include /opt/homebrew/include)
            if(EXISTS "${dir}/nlohmann/json.hpp")
                set(NLOHMANN_JSON_INCLUDE_DIR "${dir}")
                break()
            endif()
        endforeach()
    endif()
    if(NOT NLOHMANN_JSON_INCLUDE_DIR OR NOT EXISTS "${NLOHMANN_JSON_INCLUDE_DIR}/nlohmann/json.hpp")
        message(FATAL_ERROR "nlohmann/json.hpp not found. Install nlohmann-json3-dev, or pass "
                            "-DNLOHMANN_JSON_INCLUDE_DIR=<directory that contains nlohmann/json.hpp>.")
    endif()
    file(COPY "${NLOHMANN_JSON_INCLUDE_DIR}/nlohmann" DESTINATION "${CMAKE_BINARY_DIR}/host_include")
    target_include_directories(${COMPONENT_LIB} PRIVATE "${CMAKE_BINARY_DIR}/host_include")
    # Handlers this target does not call (the host-only ones are compiled out).
    target_compile_options(${COMPONENT_LIB} PRIVATE -Wno-unused-function)
endif()
