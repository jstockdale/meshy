# SPDX-License-Identifier: BSD-3-Clause
#
# Two-protocol radio test firmware for the LilyGO T3-S3 (ESP32-S3 + SX1262):
# receives on a MeshCore or a Meshtastic setting, chosen from the console,
# and hands each frame to the side meshy::identify names. Receive only unless
# built with -DMESHY_DEVICE_ALLOW_TX=1. See tests/device/README.md.
#
#   cd tests/device/t3_s3_radio
#   idf.py set-target esp32s3 && idf.py -p PORT flash          # receive only
#   idf.py -DMESHY_DEVICE_ALLOW_TX=1 build flash               # adds the off-network test transmitter

cmake_minimum_required(VERSION 3.16)
set(EXTRA_COMPONENT_DIRS "${CMAKE_CURRENT_LIST_DIR}/../common")
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(meshy_t3_s3_radio)
