cmake_minimum_required(VERSION 3.25)
project(keymaker VERSION 0.2.1 DESCRIPTION "Secure offline BLE Wi-Fi provisioning for Teton computes" LANGUAGES CXX)

# ----------------------------------------------------------------------------
# Toolchain policy: LLVM/Clang >= 19, C++23, no compiler extensions.
# ----------------------------------------------------------------------------
if(NOT CMAKE_CXX_COMPILER_ID STREQUAL "Clang" OR CMAKE_CXX_COMPILER_VERSION VERSION_LESS 19)
  message(FATAL_ERROR
    "Keymaker requires Clang >= 19 (found ${CMAKE_CXX_COMPILER_ID} ${CMAKE_CXX_COMPILER_VERSION}).\n"
    "Ubuntu 24.04 / Debian 13: CXX=clang++-19   Arch: CXX=clang++")
endif()

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(KEYMAKER_WERROR "Treat warnings as errors" ON)
option(KEYMAKER_HARDENING "Compiler/linker hardening (FORTIFY, stack protector, CET/BTI+PAC, RELRO...)" ON)
set(KEYMAKER_SANITIZERS "" CACHE STRING "Comma-separated sanitizers: address,undefined | thread | empty")
option(KEYMAKER_CLANG_TIDY "Run clang-tidy on every translation unit (warnings are errors)" OFF)
option(KEYMAKER_FUZZ "Build libFuzzer targets (implies address,undefined sanitizers)" OFF)
option(BUILD_TESTING "Build the unit / end-to-end tests" ON)

include(cmake/KeymakerSafety.cmake)

find_package(OpenSSL 3.0 REQUIRED)
find_package(nlohmann_json 3.11 REQUIRED)

add_subdirectory(core)
add_subdirectory(link)
add_subdirectory(compute)
add_subdirectory(cli)

if(BUILD_TESTING AND NOT KEYMAKER_FUZZ)
  enable_testing()
  add_subdirectory(tests)
endif()

if(KEYMAKER_FUZZ)
  add_subdirectory(fuzz)
endif()

add_subdirectory(packaging)
