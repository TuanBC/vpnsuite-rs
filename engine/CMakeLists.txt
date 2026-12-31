cmake_minimum_required(VERSION 3.16...3.28)

project(ovpn3-engine VERSION 0.1.0 LANGUAGES C CXX)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

# OpenVPN 3 Core is fetched by scripts/fetch-openvpn3-core.sh.
set(OVPN3_CORE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/third_party/openvpn3-core"
    CACHE PATH "Path to the OpenVPN 3 Core checkout")
if(NOT EXISTS "${OVPN3_CORE_DIR}/CMakeLists.txt")
    message(FATAL_ERROR
        "OpenVPN 3 Core not found at ${OVPN3_CORE_DIR}. "
        "Run scripts/fetch-openvpn3-core.sh first.")
endif()

# The core's own dependency helpers (asio, lz4, OpenSSL, jsoncpp) and
# Find modules. CORE_DIR must be set before including findcoredeps.
set(CORE_DIR "${OVPN3_CORE_DIR}")
list(APPEND CMAKE_MODULE_PATH "${CORE_DIR}/cmake")
include(findcoredeps)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON) # for clang-tidy
add_executable(ovpn3-engine src/main.cpp)

# USE_TUN_BUILDER routes the core through the TunBuilder interface
# (tun_builder_establish() returns the tunnel fd) instead of its native tun code.
target_compile_definitions(ovpn3-engine PRIVATE
    USE_TUN_BUILDER
    OVPN3_ENGINE_VERSION="${PROJECT_VERSION}")
target_compile_features(ovpn3-engine PRIVATE cxx_std_17)
# This process parses data from the network.
include(CheckPIESupported)
check_pie_supported()
set_target_properties(ovpn3-engine PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_compile_options(ovpn3-engine PRIVATE
    -fstack-protector-strong -fstack-clash-protection -fcf-protection=full
    -ftrivial-auto-var-init=zero -fstrict-flex-arrays=3 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -D_GLIBCXX_ASSERTIONS)
target_link_options(ovpn3-engine PRIVATE -Wl,-z,relro,-z,now,-z,noexecstack)
add_core_dependencies(ovpn3-engine)
add_json_library(ovpn3-engine)
