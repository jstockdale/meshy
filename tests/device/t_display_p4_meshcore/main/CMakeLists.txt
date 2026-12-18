# SPDX-License-Identifier: BSD-3-Clause

get_filename_component(MESHY_REPO "${CMAKE_CURRENT_LIST_DIR}/../../../.." ABSOLUTE)

if(NOT CMAKE_BUILD_EARLY_EXPANSION)
    # The public channel's key, which the sniffer tries on group messages, is
    # taken at build time from the specification author's synthetic pack,
    # where it is the "public" fixture channel. It is not typed in by hand.
    set(SYNTH_PACK "${MESHY_REPO}/tests/meshcore/vectors/meshcore_lite_synthetic_vectors.json")
    set(PUBLIC_INC "${CMAKE_BINARY_DIR}/generated/public_channel.inc")
    execute_process(COMMAND ${PYTHON} "${CMAKE_CURRENT_LIST_DIR}/../make_public_channel.py" "${SYNTH_PACK}" "${PUBLIC_INC}"
                    RESULT_VARIABLE public_rc)
    if(NOT public_rc EQUAL 0)
        message(FATAL_ERROR "could not take the public channel key from ${SYNTH_PACK}")
    endif()
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${SYNTH_PACK}"
                 "${CMAKE_CURRENT_LIST_DIR}/../make_public_channel.py")
endif()

idf_component_register(SRCS "main.cpp"
                       INCLUDE_DIRS "."
                       REQUIRES meshy driver esp_timer
                       PRIV_REQUIRES bootloader_support)

if(NOT CMAKE_BUILD_EARLY_EXPANSION)
    target_include_directories(${COMPONENT_LIB} PRIVATE "${CMAKE_BINARY_DIR}/generated"
                                                         "${CMAKE_CURRENT_LIST_DIR}/../../common")
endif()
