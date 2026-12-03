# SPDX-License-Identifier: MPL-2.0
cmake_minimum_required(VERSION 3.20)
project(pqc_session_demo C)

get_filename_component(STACK_SOURCE "${CMAKE_CURRENT_SOURCE_DIR}/../../.." ABSOLUTE)
add_subdirectory("${STACK_SOURCE}" stack EXCLUDE_FROM_ALL)

add_executable(demo_server server.c)
add_executable(demo_client client.c)
target_link_libraries(demo_server PRIVATE open62541::open62541)
target_link_libraries(demo_client PRIVATE open62541::open62541)
if(APPLE)
    # macOS hides ru_maxrss when only POSIX interfaces are enabled.
    target_compile_definitions(demo_server PRIVATE _DARWIN_C_SOURCE=1)
    target_compile_definitions(demo_client PRIVATE _DARWIN_C_SOURCE=1)
endif()
# Inspect actual channel and token IDs for this acceptance test only.
target_include_directories(demo_client PRIVATE "${STACK_SOURCE}/src" "${STACK_SOURCE}/deps")
