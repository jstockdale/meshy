# SPDX-License-Identifier: BSD-3-Clause

idf_component_register(SRCS "main.cpp"
                       INCLUDE_DIRS "."
                       REQUIRES meshy driver esp_timer
                       PRIV_REQUIRES bootloader_support)

# Off unless asked for. Without it the firmware has no code path that can
# put the radio into transmit.
if(MESHY_DEVICE_ALLOW_TX)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE MESHY_DEVICE_ALLOW_TX=1)
endif()
