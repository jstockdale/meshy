# SPDX-License-Identifier: BSD-3-Clause
#
# meshcore-lite — desktop CMake build.
#
# This is the development / CI build.  The primary target (ESP32-P4 via
# ESP-IDF) is built via the component manifest in components/meshcore-lite.

cmake_minimum_required(VERSION 3.16)
project(meshcore_lite
    VERSION 0.1.0
    LANGUAGES CXX
    DESCRIPTION "Cleanroom MeshCore-compatible codec, header-only C++17"
)

# ---- Standards & warnings -------------------------------------------------

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Debug CACHE STRING "" FORCE)
endif()

# Common warning flags.  We treat the codec core as something that should
# build cleanly under -Wall -Wextra -Wpedantic on every supported toolchain.
add_library(meshcore_lite_warnings INTERFACE)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang|AppleClang")
    target_compile_options(meshcore_lite_warnings INTERFACE
        -Wall -Wextra -Wpedantic
        -Wshadow -Wconversion -Wsign-conversion
        -Wnon-virtual-dtor -Wold-style-cast
        -Wcast-align -Wunused -Woverloaded-virtual
        -Wdouble-promotion -Wformat=2
    )
elseif(MSVC)
    target_compile_options(meshcore_lite_warnings INTERFACE /W4)
endif()

# ---- Crypto backend selection --------------------------------------------

set(MESHCORE_CRYPTO_BACKEND "NULL"
    CACHE STRING "Crypto backend: NULL, OPENSSL, or MBEDTLS")
set_property(CACHE MESHCORE_CRYPTO_BACKEND PROPERTY STRINGS
    NULL OPENSSL MBEDTLS)

# Resolve the backend selection into a compile definition for the
# implementation TU.
if(MESHCORE_CRYPTO_BACKEND STREQUAL "NULL")
    set(_meshcore_backend_define MESHCORE_CRYPTO_USE_NULL)
elseif(MESHCORE_CRYPTO_BACKEND STREQUAL "OPENSSL")
    set(_meshcore_backend_define MESHCORE_CRYPTO_USE_OPENSSL)
elseif(MESHCORE_CRYPTO_BACKEND STREQUAL "MBEDTLS")
    set(_meshcore_backend_define MESHCORE_CRYPTO_USE_MBEDTLS)
else()
    message(FATAL_ERROR
        "MESHCORE_CRYPTO_BACKEND must be NULL, OPENSSL, or MBEDTLS "
        "(got '${MESHCORE_CRYPTO_BACKEND}')")
endif()

message(STATUS "meshcore-lite: crypto backend = ${MESHCORE_CRYPTO_BACKEND}")

# ---- Header-only INTERFACE target ----------------------------------------
#
# Anything that wants to *use* meshcore-lite links this.  It carries the
# include paths and the codec-core inline definitions but no compiled
# code.  Add `meshcore_lite::lib` (below) on top to also pick up the
# crypto-backend implementation.

add_library(meshcore_lite_headers INTERFACE)
add_library(meshcore_lite::headers ALIAS meshcore_lite_headers)

target_include_directories(meshcore_lite_headers INTERFACE
    "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_compile_features(meshcore_lite_headers INTERFACE cxx_std_17)

# ---- Compiled implementation static library -----------------------------

add_library(meshcore_lite_impl STATIC src/meshcore_impl.cpp)
add_library(meshcore_lite::lib ALIAS meshcore_lite_impl)

target_link_libraries(meshcore_lite_impl
    PUBLIC  meshcore_lite_headers
    PRIVATE meshcore_lite_warnings)
target_compile_definitions(meshcore_lite_impl PRIVATE ${_meshcore_backend_define})

# Backend-specific link dependencies.  Stage 2 ships OpenSSL and mbedTLS;
# NULL has no dependency.
if(MESHCORE_CRYPTO_BACKEND STREQUAL "OPENSSL")
    find_package(OpenSSL 3.0 REQUIRED)
    target_link_libraries(meshcore_lite_impl PUBLIC OpenSSL::Crypto)
elseif(MESHCORE_CRYPTO_BACKEND STREQUAL "MBEDTLS")
    # Allow a custom mbedTLS install via -DMBEDTLS_DIR=/path/to/install (so
    # we can point at a 3.x build on a desktop where the system package is
    # 2.x).  Otherwise fall back to the standard system search paths.
    if(MBEDTLS_DIR)
        set(_meshcore_mbedtls_hints
            HINTS "${MBEDTLS_DIR}/include" "${MBEDTLS_DIR}/lib")
    else()
        set(_meshcore_mbedtls_hints "")
    endif()
    find_path(MESHCORE_MBEDTLS_INCLUDE_DIR
        NAMES mbedtls/version.h
        ${_meshcore_mbedtls_hints}
        REQUIRED)
    find_library(MESHCORE_MBEDTLS_CRYPTO_LIB
        NAMES mbedcrypto
        ${_meshcore_mbedtls_hints}
        REQUIRED)
    message(STATUS "meshcore-lite: mbedTLS include = ${MESHCORE_MBEDTLS_INCLUDE_DIR}")
    message(STATUS "meshcore-lite: mbedTLS crypto  = ${MESHCORE_MBEDTLS_CRYPTO_LIB}")

    # Compile-time version check lives inside crypto_mbedtls.h (#error on
    # < 3.x).  CMake just provides the include path and link dependency;
    # the wrapper itself enforces the version requirement.
    target_include_directories(meshcore_lite_impl
        PUBLIC "${MESHCORE_MBEDTLS_INCLUDE_DIR}")
    target_link_libraries(meshcore_lite_impl
        PUBLIC "${MESHCORE_MBEDTLS_CRYPTO_LIB}")
endif()

# ---- Tests ---------------------------------------------------------------

include(CTest)
if(BUILD_TESTING)
    add_subdirectory(tests)
endif()
