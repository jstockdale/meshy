# SPDX-License-Identifier: BSD-3-Clause
#
# components/meshcore-lite/CMakeLists.txt
#
# This file is consumed by ESP-IDF's component-manager build flow.  When
# the component is vendored under a parent project's components/
# directory (or referenced via EXTRA_COMPONENT_DIRS), idf.py invokes us
# with idf_component_register-aware semantics.
#
# Path layout note: the actual source lives one level above this
# CMakeLists.txt -- the component directory only carries the manifest
# and this small wrapper.  We point idf_component_register at
# "../../include" and "../../src" relative to the component dir.

set(_meshcore_lite_root "${CMAKE_CURRENT_LIST_DIR}/../..")

idf_component_register(
    SRCS        "${_meshcore_lite_root}/src/meshcore_impl.cpp"
    INCLUDE_DIRS "${_meshcore_lite_root}/include"
    REQUIRES    "mbedtls"
)

# Stage 2 lands the mbedTLS wrapper.  ESP-IDF's mbedTLS port (3.6.x with
# the ESP-Crypto integration) supplies the PSA backend referenced by
# crypto_mbedtls.h.  Selecting Ed25519/X25519 in PSA on ESP-IDF requires
# the relevant Kconfig options to be enabled (CONFIG_MBEDTLS_PSA_CRYPTO_C
# and the curve / signature families); see the IDF mbedTLS docs.
target_compile_definitions(${COMPONENT_LIB} PRIVATE MESHCORE_CRYPTO_USE_MBEDTLS)

# C++17 is the codec's required language level.
target_compile_features(${COMPONENT_LIB} PUBLIC cxx_std_17)
