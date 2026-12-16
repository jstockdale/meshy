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

    # The Kestrel side's start-up checks compare the device with the Kestrel
    # specification's own vector packs, the same way.
    set(KS_VECTORS "${MESHY_REPO}/tests/kestrel/vectors")
    set(KS_KAT_INC "${CMAKE_BINARY_DIR}/generated/kestrel_kat.inc")
    execute_process(COMMAND ${PYTHON} "${CMAKE_CURRENT_LIST_DIR}/../make_kestrel_kat.py"
                            "${KS_VECTORS}/03_identity_beacons.json" "${KS_VECTORS}/04_noise_ik_and_ratchet.json"
                            "${KS_VECTORS}/05_sender_key_groups.json" "${KS_KAT_INC}"
                    RESULT_VARIABLE ks_rc)
    if(NOT ks_rc EQUAL 0)
        message(FATAL_ERROR "could not generate the Kestrel known answers from ${KS_VECTORS}")
    endif()
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
                 "${KS_VECTORS}/03_identity_beacons.json" "${KS_VECTORS}/04_noise_ik_and_ratchet.json"
                 "${KS_VECTORS}/05_sender_key_groups.json" "${CMAKE_CURRENT_LIST_DIR}/../make_kestrel_kat.py")
endif()

idf_component_register(SRCS "main.cpp"
                       INCLUDE_DIRS "."
                       REQUIRES meshy driver esp_timer
                       PRIV_REQUIRES bootloader_support)

if(NOT CMAKE_BUILD_EARLY_EXPANSION)
    target_include_directories(${COMPONENT_LIB} PRIVATE "${CMAKE_BINARY_DIR}/generated"
                                                         "${CMAKE_CURRENT_LIST_DIR}/../../common")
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

# Off unless asked for as well: a conversation with a real MeshCore device on
# the bench, as one of the pack's test identities, on the off-network test
# tuning only and at the test transmitter's power. See main.cpp. Use a build
# directory of its own for this one too.
if(MESHY_DEVICE_ALLOW_CONVERSE)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE MESHY_DEVICE_ALLOW_CONVERSE=1)
endif()
