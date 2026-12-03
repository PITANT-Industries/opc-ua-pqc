# SPDX-License-Identifier: MPL-2.0
cmake_minimum_required(VERSION 3.20)
project(pqc_stock_acceptance C)

add_subdirectory("${STACK_SOURCE}" stack EXCLUDE_FROM_ALL)
if(UA_ENABLE_EXPERIMENTAL_PQC_KEM)
    add_executable(probe server.c)
else()
    add_executable(probe client.c)
endif()
target_link_libraries(probe PRIVATE open62541::open62541)
