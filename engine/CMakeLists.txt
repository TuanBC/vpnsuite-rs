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
add_executable(ovpn3-engine cpp/main.cpp)

target_compile_definitions(ovpn3-engine PRIVATE OVPN3_ENGINE_VERSION="${PROJECT_VERSION}")
if(WIN32)
    # The core asks for a tun client of our own: cpp/tun_windows.hpp. Its own one
    # would set addresses, routes and DNS.
    target_compile_definitions(ovpn3-engine PRIVATE OPENVPN_EXTERNAL_TUN_FACTORY)
else()
    # The core goes through the TunBuilder interface (tun_builder_establish()
    # returns the tunnel fd) instead of its native tun code.
    target_compile_definitions(ovpn3-engine PRIVATE USE_TUN_BUILDER)
endif()
target_compile_features(ovpn3-engine PRIVATE cxx_std_17)

if(NOT MSVC)
    # Exceptions name source files. Leave out where they were on the build machine.
    target_compile_options(ovpn3-engine PRIVATE -ffile-prefix-map=${CMAKE_CURRENT_SOURCE_DIR}=engine)
endif()

# This process parses data from the network.
if(MSVC)
    target_compile_options(ovpn3-engine PRIVATE /GS /sdl /guard:cf)
    target_link_options(ovpn3-engine PRIVATE /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /guard:cf /CETCOMPAT)
    # No separate runtime library to install.
    set_property(TARGET ovpn3-engine PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
elseif(MINGW)
    target_compile_options(ovpn3-engine PRIVATE
        -fstack-protector-strong -ftrivial-auto-var-init=zero -fstrict-flex-arrays=3 -D_GLIBCXX_ASSERTIONS)
    target_link_options(ovpn3-engine PRIVATE -static -s
        -Wl,--dynamicbase -Wl,--high-entropy-va -Wl,--nxcompat)
else()
    include(CheckPIESupported)
    check_pie_supported()
    set_target_properties(ovpn3-engine PROPERTIES POSITION_INDEPENDENT_CODE ON)
    # Stop a memory error from jumping to code of the attacker's choice. Each
    # processor has its own option, and the compiler refuses the other's.
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64)$")
        target_compile_options(ovpn3-engine PRIVATE -fcf-protection=full)
    elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64)$")
        target_compile_options(ovpn3-engine PRIVATE -mbranch-protection=standard)
    endif()
    target_compile_options(ovpn3-engine PRIVATE
        -fstack-protector-strong -fstack-clash-protection
        -ftrivial-auto-var-init=zero -fstrict-flex-arrays=3 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -D_GLIBCXX_ASSERTIONS)
    target_link_options(ovpn3-engine PRIVATE -Wl,-z,relro,-z,now,-z,noexecstack)
endif()
# For tests: find memory errors and undefined behaviour while the engine runs.
option(ENGINE_SANITIZE "Build with AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
if(ENGINE_SANITIZE)
    if(MSVC OR MINGW)
        message(FATAL_ERROR "ENGINE_SANITIZE is for Linux")
    endif()
    target_sources(ovpn3-engine PRIVATE cpp/sanitizer.cpp)
    # The fortified functions would hide some errors from AddressSanitizer.
    target_compile_options(ovpn3-engine PRIVATE
        -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -g -U_FORTIFY_SOURCE)
    target_link_options(ovpn3-engine PRIVATE -fsanitize=address,undefined -static-libasan -static-libubsan)
endif()
add_core_dependencies(ovpn3-engine)
if(WIN32)
    # The core asks for Windows Vista. We need functions of Windows 10.
    get_target_property(definitions ovpn3-engine COMPILE_DEFINITIONS)
    string(REPLACE "_WIN32_WINNT=0x0600" "_WIN32_WINNT=0x0A00" definitions "${definitions}")
    set_property(TARGET ovpn3-engine PROPERTY COMPILE_DEFINITIONS "${definitions}")
endif()
add_json_library(ovpn3-engine)
if(MSVC)
    target_link_libraries(ovpn3-engine crypt32 ws2_32 advapi32 user32)
elseif(MINGW)
    # What the static OpenSSL needs. This variable comes last, as it must.
    set(CMAKE_CXX_STANDARD_LIBRARIES "${CMAKE_CXX_STANDARD_LIBRARIES} -lcrypt32 -lws2_32")
endif()
