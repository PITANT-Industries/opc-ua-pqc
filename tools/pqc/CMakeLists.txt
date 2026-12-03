# SPDX-License-Identifier: MPL-2.0
cmake_minimum_required(VERSION 3.20)
project(opc_ua_pqc_provider_check LANGUAGES C)

find_package(OpenSSL 3.5 REQUIRED COMPONENTS Crypto)
add_executable(pqc_provider_check provider_check.c)
target_link_libraries(pqc_provider_check PRIVATE OpenSSL::Crypto)
target_compile_features(pqc_provider_check PRIVATE c_std_99)

enable_testing()
add_test(NAME pqc_provider_check COMMAND pqc_provider_check)
