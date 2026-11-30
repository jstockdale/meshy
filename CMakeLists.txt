cmake_minimum_required(VERSION 3.13)

# Read VERSION file for the project version.
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/VERSION" MESHTASTIC_LITE_VERSION_RAW)
string(STRIP "${MESHTASTIC_LITE_VERSION_RAW}" MESHTASTIC_LITE_VERSION)

project(meshy
    VERSION ${MESHTASTIC_LITE_VERSION}
    DESCRIPTION "Header-only C++17 cleanroom library wire-compatible with the Meshtastic protocol (unaffiliated)"
    HOMEPAGE_URL ""
    LANGUAGES CXX)

# -----------------------------------------------------------------------------
# Library — INTERFACE only. Header-only; no compilation step.
# -----------------------------------------------------------------------------

add_library(meshy INTERFACE)
add_library(meshy::meshy ALIAS meshy)

target_include_directories(meshy INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>)

target_compile_features(meshy INTERFACE cxx_std_17)

# -----------------------------------------------------------------------------
# mbedtls dependency
#
# ESP-IDF callers don't need this section — they get mbedtls via the
# component system. Off-target consumers (Linux, validation tests) need
# system mbedtls.
# -----------------------------------------------------------------------------

if(NOT ESP_PLATFORM)
    find_library(MBEDTLS_LIB     mbedtls)
    find_library(MBEDCRYPTO_LIB  mbedcrypto)
    find_library(MBEDX509_LIB    mbedx509)
    if(MBEDTLS_LIB AND MBEDCRYPTO_LIB AND MBEDX509_LIB)
        target_link_libraries(meshy INTERFACE
            ${MBEDTLS_LIB} ${MBEDCRYPTO_LIB} ${MBEDX509_LIB})
    else()
        message(WARNING
            "mbedtls libraries not found; consumers must link them explicitly. "
            "On Debian/Ubuntu: apt-get install libmbedtls-dev")
    endif()
endif()

# -----------------------------------------------------------------------------
# Tests (built only at the top-level project)
# -----------------------------------------------------------------------------

if(CMAKE_PROJECT_NAME STREQUAL PROJECT_NAME)
    option(MESHTASTIC_LITE_BUILD_TESTS    "Build the conformance test runner" ON)
    option(MESHTASTIC_LITE_BUILD_EXAMPLES "Build the example programs"        OFF)

    if(MESHTASTIC_LITE_BUILD_TESTS)
        find_path(NLOHMANN_JSON_INCLUDE nlohmann/json.hpp)
        if(NLOHMANN_JSON_INCLUDE)
            add_executable(run_vectors tests/run_vectors.cpp)
            target_link_libraries(run_vectors PRIVATE meshy)
            target_include_directories(run_vectors PRIVATE ${NLOHMANN_JSON_INCLUDE})

            enable_testing()
            add_test(NAME conformance
                COMMAND run_vectors ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_vectors)
        else()
            message(WARNING "nlohmann/json not found; test runner disabled. "
                            "On Debian/Ubuntu: apt-get install nlohmann-json3-dev")
        endif()
    endif()

    if(MESHTASTIC_LITE_BUILD_EXAMPLES)
        foreach(ex 01_decode_frame 02_build_text_broadcast 03_session_round_trip)
            add_executable(${ex} examples/${ex}.cpp)
            target_link_libraries(${ex} PRIVATE meshy)
        endforeach()
    endif()
endif()

# -----------------------------------------------------------------------------
# Install / export
# -----------------------------------------------------------------------------

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

install(DIRECTORY include/meshy
        DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})

install(TARGETS meshy
        EXPORT meshyTargets)

install(EXPORT meshyTargets
        FILE meshyTargets.cmake
        NAMESPACE meshy::
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/meshy)

write_basic_package_version_file(
    "${CMAKE_CURRENT_BINARY_DIR}/meshyConfigVersion.cmake"
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion)

install(FILES
    "${CMAKE_CURRENT_BINARY_DIR}/meshyConfigVersion.cmake"
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/meshy)
