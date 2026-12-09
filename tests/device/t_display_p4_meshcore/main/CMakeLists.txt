# SPDX-License-Identifier: BSD-3-Clause

idf_component_register(SRCS "main.cpp"
                       INCLUDE_DIRS "."
                       REQUIRES meshy driver esp_timer)
