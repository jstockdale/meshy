# SPDX-License-Identifier: BSD-3-Clause
#
# ESP-IDF component wrapper used by the device test projects in tests/device.
# It exposes the headers of this checkout directly, so a device test always
# builds the code that is in the working tree. (tests/idf_smoke is the test
# that builds meshy through its real component manifest instead.)
#
# The Meshtastic-compatible side is header-only. The MeshCore and Kestrel
# sides each have a compiled part, built here with the backends the real
# component uses under ESP-IDF: mbedTLS (with Monocypher for Ed25519) for
# MeshCore, Monocypher for Kestrel.

get_filename_component(MESHY_REPO "${CMAKE_CURRENT_LIST_DIR}/../../../.." ABSOLUTE)
idf_component_register(SRCS "${MESHY_REPO}/src/meshcore_impl.cpp"
                            "${MESHY_REPO}/src/meshcore_monocypher.cpp"
                            "${MESHY_REPO}/src/meshcore_ed25519_monocypher.cpp"
                            "${MESHY_REPO}/src/kestrel_impl.cpp"
                            "${MESHY_REPO}/src/kestrel_monocypher_core.cpp"
                            "${MESHY_REPO}/src/kestrel_monocypher.cpp"
                       INCLUDE_DIRS "${MESHY_REPO}/include"
                       REQUIRES mbedtls)
target_compile_definitions(${COMPONENT_LIB} PRIVATE MESHY_MESHCORE_CRYPTO_USE_MBEDTLS
                                                    MESHY_KESTREL_CRYPTO_USE_MONOCYPHER)
