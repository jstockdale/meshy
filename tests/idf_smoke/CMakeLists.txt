# SPDX-License-Identifier: BSD-3-Clause
#
# Minimal ESP-IDF application that builds meshy as a component for a real
# target. CI builds it in the espressif/idf container; nothing is flashed.
#
# meshy is picked up from components/meshy, which CI fills with the same
# files the component manager would ship (see .github/workflows/ci.yml). To
# build it by hand from a checkout:
#
#   mkdir -p tests/idf_smoke/components/meshy
#   cp -r include CMakeLists.txt idf_component.yml tests/idf_smoke/components/meshy/
#   cd tests/idf_smoke && idf.py set-target esp32p4 && idf.py build

cmake_minimum_required(VERSION 3.16)
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(meshy_idf_smoke)
