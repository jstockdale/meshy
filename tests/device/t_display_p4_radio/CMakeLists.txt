# SPDX-License-Identifier: BSD-3-Clause
#
# LoRa listener (and optional test transmitter) for the LilyGO T-Display-P4 V1,
# feeding live frames from its SX1262 to meshy. See tests/device/README.md.
#
#   cd tests/device/t_display_p4_radio
#   idf.py set-target esp32p4 && idf.py -p PORT flash          # receive only
#   idf.py -DMESHY_DEVICE_ALLOW_TX=1 build flash               # adds the test transmitter

cmake_minimum_required(VERSION 3.16)
set(EXTRA_COMPONENT_DIRS "${CMAKE_CURRENT_LIST_DIR}/../common")
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(meshy_t_display_p4_radio)
