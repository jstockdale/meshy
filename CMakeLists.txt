# -----------------------------------------------------------------------------
# ESP-IDF component mode
#
# When this directory is used as an ESP-IDF component (dropped into
# components/, or pulled via idf_component.yml), register a header-only
# component and stop. Everything below is for desktop / standalone CMake.
# -----------------------------------------------------------------------------

if(ESP_PLATFORM)
    idf_component_register(INCLUDE_DIRS "include"
                           REQUIRES mbedtls)
    return()
endif()

cmake_minimum_required(VERSION 3.13)

# Read VERSION file for the project version.
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/VERSION" MESHY_VERSION_RAW)
string(STRIP "${MESHY_VERSION_RAW}" MESHY_VERSION)

project(meshy
    VERSION ${MESHY_VERSION}
    DESCRIPTION "Header-only C++17 cleanroom library wire-compatible with the Meshtastic protocol (unaffiliated)"
    HOMEPAGE_URL "https://github.com/jstockdale/meshy"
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
# mbedtls dependency (desktop builds)
#
# Linked by library name rather than by the absolute path find_library
# returns, so the exported target in an installed package stays valid if
# the system's mbedtls moves.
# -----------------------------------------------------------------------------

find_library(MBEDTLS_LIB     mbedtls)
find_library(MBEDCRYPTO_LIB  mbedcrypto)
find_library(MBEDX509_LIB    mbedx509)
if(MBEDTLS_LIB AND MBEDCRYPTO_LIB AND MBEDX509_LIB)
    target_link_libraries(meshy INTERFACE mbedtls mbedcrypto mbedx509)
else()
    message(WARNING
        "mbedtls libraries not found; consumers must link them explicitly. "
        "On Debian/Ubuntu: apt-get install libmbedtls-dev")
endif()

# -----------------------------------------------------------------------------
# Tests and examples (built only when meshy is the top-level project)
# -----------------------------------------------------------------------------

if(CMAKE_PROJECT_NAME STREQUAL PROJECT_NAME)
    option(MESHY_BUILD_TESTS    "Build the conformance test runner" ON)
    option(MESHY_BUILD_EXAMPLES "Build the example programs"        OFF)

    if(MESHY_BUILD_TESTS)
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

    if(MESHY_BUILD_EXAMPLES)
        foreach(ex 01_decode_frame 02_build_text_broadcast 03_session_round_trip 04_relay)
            add_executable(${ex} examples/${ex}.cpp)
            target_link_libraries(${ex} PRIVATE meshy)
        endforeach()
    endif()
endif()

# -----------------------------------------------------------------------------
# Install / export — supports find_package(meshy) from an installed prefix
# -----------------------------------------------------------------------------

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

set(MESHY_CMAKE_DIR ${CMAKE_INSTALL_LIBDIR}/cmake/meshy)

install(DIRECTORY include/meshy
        DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})

install(TARGETS meshy
        EXPORT meshyTargets)

install(EXPORT meshyTargets
        FILE meshyTargets.cmake
        NAMESPACE meshy::
        DESTINATION ${MESHY_CMAKE_DIR})

file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/meshyConfig.cmake"
     "include(\"\${CMAKE_CURRENT_LIST_DIR}/meshyTargets.cmake\")\n")

write_basic_package_version_file(
    "${CMAKE_CURRENT_BINARY_DIR}/meshyConfigVersion.cmake"
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion)

install(FILES
    "${CMAKE_CURRENT_BINARY_DIR}/meshyConfig.cmake"
    "${CMAKE_CURRENT_BINARY_DIR}/meshyConfigVersion.cmake"
    DESTINATION ${MESHY_CMAKE_DIR})
