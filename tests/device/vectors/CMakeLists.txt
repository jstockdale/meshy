# SPDX-License-Identifier: BSD-3-Clause
#
# Runs the conformance vectors on an ESP32. See tests/device/README.md.
#
#   cd tests/device/vectors
#   idf.py set-target esp32p4 && idf.py -p PORT flash
#   python ../tools/capture.py PORT run.log 120 '=== DEVICE RUN (PASS|FAIL) ==='

cmake_minimum_required(VERSION 3.16)
set(EXTRA_COMPONENT_DIRS "${CMAKE_CURRENT_LIST_DIR}/../common")
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(meshy_device_vectors)
