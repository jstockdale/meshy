# SPDX-License-Identifier: BSD-3-Clause
#
# MeshCore frame sniffer for the LilyGO T-Display-P4 V1. Receive only: this
# project has no transmit code at all. See tests/device/README.md.
#
#   cd tests/device/t_display_p4_meshcore
#   idf.py set-target esp32p4 && idf.py -p PORT flash

cmake_minimum_required(VERSION 3.16)
set(EXTRA_COMPONENT_DIRS "${CMAKE_CURRENT_LIST_DIR}/../common")
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(meshy_t_display_p4_meshcore)
