# SPDX-License-Identifier: BSD-3-Clause
#
# ESP-IDF component wrapper used by the device test projects in tests/device.
# It exposes the headers of this checkout directly, so a device test always
# builds the code that is in the working tree. (tests/idf_smoke is the test
# that builds meshy through its real component manifest instead.)

get_filename_component(MESHY_REPO "${CMAKE_CURRENT_LIST_DIR}/../../../.." ABSOLUTE)
idf_component_register(INCLUDE_DIRS "${MESHY_REPO}/include"
                       REQUIRES mbedtls)
