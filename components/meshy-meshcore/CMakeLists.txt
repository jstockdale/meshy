# SPDX-License-Identifier: BSD-3-Clause
#
# components/meshy-meshcore/CMakeLists.txt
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

set(_meshy_meshcore_root "${CMAKE_CURRENT_LIST_DIR}/../..")

idf_component_register(
    SRCS        "${_meshy_meshcore_root}/src/meshcore_impl.cpp"
    INCLUDE_DIRS "${_meshy_meshcore_root}/include"
    REQUIRES    "mbedtls"
)

# ESP-IDF builds use the mbedTLS (PSA) backend.  SHA-256, HMAC, AES and
# X25519 work with ESP-IDF's stock mbedTLS.  Ed25519 does not: mbedTLS
# 3.6 exposes the PSA EdDSA API without the algorithm, so
# ed25519_available() returns false and ADVERT signing and verification
# report BackendNotAvailable until an Ed25519 implementation is supplied
# (see the module README, "Crypto backends").
target_compile_definitions(${COMPONENT_LIB} PRIVATE MESHY_MESHCORE_CRYPTO_USE_MBEDTLS)

# C++17 is the codec's required language level.
target_compile_features(${COMPONENT_LIB} PUBLIC cxx_std_17)
