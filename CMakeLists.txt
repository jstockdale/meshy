# SPDX-License-Identifier: BSD-3-Clause
#
# meshy MeshCore module: desktop CMake build.
#
# Builds stand-alone (development, CI, host tools) or as a subdirectory
# of the meshy repository.  The ESP-IDF build goes through the component
# manifest in components/meshy-meshcore instead.
#
#   cmake -B build -DMESHY_MESHCORE_CRYPTO_BACKEND=OPENSSL
#   cmake --build build && ctest --test-dir build --output-on-failure
#
# Targets:
#   meshy::meshcore           the library: headers plus the one compiled
#                             translation unit holding the crypto backend
#   meshy::meshcore_headers   headers only, for a project that defines
#                             MESHY_MESHCORE_IMPLEMENTATION in a source
#                             file of its own

cmake_minimum_required(VERSION 3.16)

file(READ "${CMAKE_CURRENT_SOURCE_DIR}/VERSION" MESHY_MESHCORE_VERSION_STRING)
string(STRIP "${MESHY_MESHCORE_VERSION_STRING}" MESHY_MESHCORE_VERSION_STRING)

project(meshy_meshcore
    VERSION ${MESHY_MESHCORE_VERSION_STRING}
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
add_library(meshy_meshcore_warnings INTERFACE)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang|AppleClang")
    target_compile_options(meshy_meshcore_warnings INTERFACE
        -Wall -Wextra -Wpedantic
        -Wshadow -Wconversion -Wsign-conversion
        -Wnon-virtual-dtor -Wold-style-cast
        -Wcast-align -Wunused -Woverloaded-virtual
        -Wdouble-promotion -Wformat=2
    )
elseif(MSVC)
    target_compile_options(meshy_meshcore_warnings INTERFACE /W4)
endif()

# ---- Crypto backend selection --------------------------------------------

# OPENSSL is the desktop default: it is the only backend with every
# primitive on a stock install.  MBEDTLS is what ESP-IDF uses; stock
# mbedTLS 3.6 has no Ed25519 (see README, "Crypto backends").  NULL links
# nothing and aborts on every primitive; it exists to build and test the
# structural half of the codec with no crypto library present.
set(MESHY_MESHCORE_CRYPTO_BACKEND "OPENSSL"
    CACHE STRING "Crypto backend: OPENSSL, MBEDTLS, or NULL")
set_property(CACHE MESHY_MESHCORE_CRYPTO_BACKEND PROPERTY STRINGS
    NULL OPENSSL MBEDTLS)

# Resolve the backend selection into a compile definition for the
# implementation TU.
if(MESHY_MESHCORE_CRYPTO_BACKEND STREQUAL "NULL")
    set(_meshy_meshcore_backend_define MESHY_MESHCORE_CRYPTO_USE_NULL)
elseif(MESHY_MESHCORE_CRYPTO_BACKEND STREQUAL "OPENSSL")
    set(_meshy_meshcore_backend_define MESHY_MESHCORE_CRYPTO_USE_OPENSSL)
elseif(MESHY_MESHCORE_CRYPTO_BACKEND STREQUAL "MBEDTLS")
    set(_meshy_meshcore_backend_define MESHY_MESHCORE_CRYPTO_USE_MBEDTLS)
else()
    message(FATAL_ERROR
        "MESHY_MESHCORE_CRYPTO_BACKEND must be NULL, OPENSSL, or MBEDTLS "
        "(got '${MESHY_MESHCORE_CRYPTO_BACKEND}')")
endif()

message(STATUS "meshy-meshcore: crypto backend = ${MESHY_MESHCORE_CRYPTO_BACKEND}")

# ---- Header-only INTERFACE target ----------------------------------------
#
# Anything that wants to *use* meshy-meshcore links this.  It carries the
# include paths and the codec-core inline definitions but no compiled
# code.  Add `meshy::meshcore` (below) on top to also pick up the
# crypto-backend implementation.

add_library(meshy_meshcore_headers INTERFACE)
add_library(meshy::meshcore_headers ALIAS meshy_meshcore_headers)

target_include_directories(meshy_meshcore_headers INTERFACE
    "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_compile_features(meshy_meshcore_headers INTERFACE cxx_std_17)

# ---- Compiled implementation static library -----------------------------

add_library(meshy_meshcore_impl STATIC src/meshcore_impl.cpp)
add_library(meshy::meshcore ALIAS meshy_meshcore_impl)

target_link_libraries(meshy_meshcore_impl
    PUBLIC  meshy_meshcore_headers
    PRIVATE meshy_meshcore_warnings)
target_compile_definitions(meshy_meshcore_impl PRIVATE ${_meshy_meshcore_backend_define})

# Backend-specific link dependencies.  NULL has none.
if(MESHY_MESHCORE_CRYPTO_BACKEND STREQUAL "OPENSSL")
    find_package(OpenSSL 3.0 REQUIRED)
    target_link_libraries(meshy_meshcore_impl PUBLIC OpenSSL::Crypto)
elseif(MESHY_MESHCORE_CRYPTO_BACKEND STREQUAL "MBEDTLS")
    # Allow a custom mbedTLS install via -DMBEDTLS_DIR=/path/to/install (so
    # we can point at a 3.x build on a desktop where the system package is
    # 2.x).  Otherwise fall back to the standard system search paths.
    if(MBEDTLS_DIR)
        set(_meshy_meshcore_mbedtls_hints
            HINTS "${MBEDTLS_DIR}/include" "${MBEDTLS_DIR}/lib")
    else()
        set(_meshy_meshcore_mbedtls_hints "")
    endif()
    find_path(MESHY_MESHCORE_MBEDTLS_INCLUDE_DIR
        NAMES mbedtls/version.h
        ${_meshy_meshcore_mbedtls_hints}
        REQUIRED)
    find_library(MESHY_MESHCORE_MBEDTLS_CRYPTO_LIB
        NAMES mbedcrypto
        ${_meshy_meshcore_mbedtls_hints}
        REQUIRED)
    message(STATUS "meshy-meshcore: mbedTLS include = ${MESHY_MESHCORE_MBEDTLS_INCLUDE_DIR}")
    message(STATUS "meshy-meshcore: mbedTLS crypto  = ${MESHY_MESHCORE_MBEDTLS_CRYPTO_LIB}")

    # Compile-time version check lives inside crypto_mbedtls.h (#error on
    # < 3.x).  CMake just provides the include path and link dependency;
    # the wrapper itself enforces the version requirement.
    target_include_directories(meshy_meshcore_impl
        PUBLIC "${MESHY_MESHCORE_MBEDTLS_INCLUDE_DIR}")
    target_link_libraries(meshy_meshcore_impl
        PUBLIC "${MESHY_MESHCORE_MBEDTLS_CRYPTO_LIB}")
endif()

# ---- Tests and tools -----------------------------------------------------
#
# On by default only when this is the top-level project, so that adding
# the module to another build with add_subdirectory() builds the library
# and nothing else.

if(CMAKE_PROJECT_NAME STREQUAL PROJECT_NAME)
    set(_meshy_meshcore_top_level ON)
else()
    set(_meshy_meshcore_top_level OFF)
endif()
option(MESHY_MESHCORE_BUILD_TESTS
    "Build the meshy MeshCore module's tests" ${_meshy_meshcore_top_level})

option(MESHY_MESHCORE_BUILD_EXAMPLES
    "Build the meshy MeshCore module's examples" ${_meshy_meshcore_top_level})

if(MESHY_MESHCORE_BUILD_TESTS)
    include(CTest)
    if(BUILD_TESTING)
        add_subdirectory(tests)
    endif()
endif()
if(MESHY_MESHCORE_BUILD_EXAMPLES)
    add_subdirectory(examples)
endif()

# Host-side test tools: mc-inspect (decodes frames with this library and
# prints JSON) and the registration of the SDR listener's self-test.  Off
# by default; they need a real crypto backend.  See tools/README.md.
option(MESHY_MESHCORE_BUILD_TOOLS
    "Build mc-inspect and register the meshy-meshcore-sdr selftest" OFF)
if(MESHY_MESHCORE_BUILD_TOOLS)
    add_subdirectory(tools)
endif()
