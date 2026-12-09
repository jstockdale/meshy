# SPDX-License-Identifier: BSD-3-Clause

get_filename_component(MESHY_REPO "${CMAKE_CURRENT_LIST_DIR}/../../../.." ABSOLUTE)

if(NOT CMAKE_BUILD_EARLY_EXPANSION)
    # The frames the test transmitter sends, and the test identities and
    # channel key the frames it builds use, are taken from the specification
    # author's synthetic pack at build time. Nothing is typed in by hand.
    set(SYNTH_PACK "${MESHY_REPO}/tests/meshcore/vectors/meshcore_lite_synthetic_vectors.json")
    set(FRAMES_INC "${CMAKE_BINARY_DIR}/generated/test_frames.inc")
    execute_process(COMMAND ${PYTHON} "${CMAKE_CURRENT_LIST_DIR}/../make_frames.py" "${SYNTH_PACK}" "${FRAMES_INC}"
                    RESULT_VARIABLE frames_rc)
    if(NOT frames_rc EQUAL 0)
        message(FATAL_ERROR "could not generate the test frames from ${SYNTH_PACK}")
    endif()
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${SYNTH_PACK}"
                 "${CMAKE_CURRENT_LIST_DIR}/../make_frames.py")
endif()

idf_component_register(SRCS "main.cpp"
                       INCLUDE_DIRS "."
                       REQUIRES meshy driver esp_timer)

if(NOT CMAKE_BUILD_EARLY_EXPANSION)
    target_include_directories(${COMPONENT_LIB} PRIVATE "${CMAKE_BINARY_DIR}/generated")
endif()

# Off unless asked for. Without it the firmware has no code path that can
# put the radio into transmit.
if(MESHY_DEVICE_ALLOW_TX)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE MESHY_DEVICE_ALLOW_TX=1)
endif()

# Also off unless asked for, and a different thing: one real, signed ADVERT
# on a MeshCore network tuning, at full power, once per boot. See main.cpp.
# idf.py keeps -D settings in the build directory, so a later build there
# without the option still has it: use a build directory of its own, or
# pass -DMESHY_DEVICE_ALLOW_NET_ADVERT=0 to go back.
if(MESHY_DEVICE_ALLOW_NET_ADVERT)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE MESHY_DEVICE_ALLOW_NET_ADVERT=1)
endif()
