# SPDX-License-Identifier: BSD-3-Clause

idf_component_register(SRCS "main.cpp"
                       INCLUDE_DIRS "."
                       REQUIRES meshy driver esp_timer)

# rx_header_crc.h, shared with the other receive loops and a desktop test.
if(NOT CMAKE_BUILD_EARLY_EXPANSION)
    target_include_directories(${COMPONENT_LIB} PRIVATE "${CMAKE_CURRENT_LIST_DIR}/../../common")
endif()

# Off unless asked for. Without it the firmware has no code path that can
# put the radio into transmit.
if(MESHY_DEVICE_ALLOW_TX)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE MESHY_DEVICE_ALLOW_TX=1)
endif()
