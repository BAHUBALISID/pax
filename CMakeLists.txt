cmake_minimum_required(VERSION 3.22)

project(pax
    VERSION 0.1.0
    DESCRIPTION "PAX - Smart Optimized Networking Engine and curl-Compatible CLI"
    HOMEPAGE_URL "https://github.com/BAHUBALISID/pax"
    LANGUAGES C CXX
)

option(PAX_BUILD_TESTS "Build PAX GoogleTest unit and integration test suite" ON)
option(PAX_BUILD_PLUGINS "Build sample C ABI plugin" ON)
option(PAX_BUILD_NODE_ADDON "Build native Node.js N-API addon if node headers are available" ON)
option(PAX_ENABLE_SANITIZERS "Enable ASan and UBSan in Debug builds where supported" OFF)
option(PAX_WARNINGS_AS_ERRORS "Treat compiler warnings as errors" OFF)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")

find_package(Threads REQUIRED)
find_package(CURL REQUIRED)
find_package(OpenSSL)

add_library(pax_warnings INTERFACE)
if(MSVC)
    target_compile_options(pax_warnings INTERFACE /W4)
    if(PAX_WARNINGS_AS_ERRORS)
        target_compile_options(pax_warnings INTERFACE /WX)
    endif()
else()
    target_compile_options(pax_warnings INTERFACE -Wall -Wextra -Wpedantic)
    if(PAX_WARNINGS_AS_ERRORS)
        target_compile_options(pax_warnings INTERFACE -Werror)
    endif()
    if(PAX_ENABLE_SANITIZERS)
        target_compile_options(pax_warnings INTERFACE -fno-omit-frame-pointer -fsanitize=address,undefined)
        target_link_options(pax_warnings INTERFACE -fsanitize=address,undefined)
    endif()
endif()

set(PAX_CORE_SOURCES
    src/core/types.cpp
    src/core/security.cpp
    src/core/execution_graph.cpp
    src/core/diagnostics.cpp
    src/core/intelligence.cpp
    src/core/scheduler.cpp
    src/core/labs.cpp
    src/core/observability.cpp
    src/core/plugins.cpp
    src/core/protocols.cpp
    src/core/client.cpp
    src/transport/libcurl_backend.cpp
)

add_library(pax_core STATIC ${PAX_CORE_SOURCES})
target_include_directories(pax_core
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:include>
)
target_link_libraries(pax_core
    PUBLIC
        CURL::libcurl
        Threads::Threads
    PRIVATE
        pax_warnings
)
if(OpenSSL_FOUND)
    target_link_libraries(pax_core PUBLIC OpenSSL::SSL OpenSSL::Crypto)
    target_compile_definitions(pax_core PUBLIC PAX_HAS_OPENSSL=1)
endif()
if(WIN32)
    target_link_libraries(pax_core PUBLIC ws2_32)
    target_compile_definitions(pax_core PUBLIC WIN32_LEAN_AND_MEAN NOMINMAX)
elseif(UNIX AND NOT APPLE)
    target_link_libraries(pax_core PUBLIC ${CMAKE_DL_LIBS})
elseif(APPLE)
    target_link_libraries(pax_core PUBLIC ${CMAKE_DL_LIBS})
endif()
set_target_properties(pax_core PROPERTIES POSITION_INDEPENDENT_CODE ON)

# Shared C ABI + C++ core library consumed by C SDK, Python ctypes, Node.js N-API, and plugins
add_library(pax_shared SHARED src/core/c_api.cpp)
set_target_properties(pax_shared PROPERTIES
    OUTPUT_NAME pax
    WINDOWS_EXPORT_ALL_SYMBOLS OFF
)
target_compile_definitions(pax_shared PRIVATE PAX_BUILDING_SHARED=1)
target_include_directories(pax_shared PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>)
target_link_libraries(pax_shared PUBLIC pax_core PRIVATE pax_warnings)

# CLI parser & runner library (unit-testable separately from main)
add_library(pax_cli_lib STATIC
    src/cli/cli_parser.cpp
    src/cli/write_out.cpp
    src/cli/cli_runner.cpp
)
target_include_directories(pax_cli_lib PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>)
target_link_libraries(pax_cli_lib PUBLIC pax_core PRIVATE pax_warnings)

add_executable(pax src/cli/main.cpp)
target_link_libraries(pax PRIVATE pax_cli_lib pax_core pax_warnings)

if(PAX_BUILD_PLUGINS)
    add_library(pax_sample_plugin MODULE plugins/sample_audit_plugin.c)
    target_include_directories(pax_sample_plugin PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
    set_target_properties(pax_sample_plugin PROPERTIES PREFIX "")
endif()

if(PAX_BUILD_NODE_ADDON AND NOT PAX_ENABLE_SANITIZERS)
    find_program(NODE_EXECUTABLE NAMES node)
    if(NODE_EXECUTABLE)
        execute_process(
            COMMAND "${NODE_EXECUTABLE}" -p "process.versions.node"
            OUTPUT_VARIABLE NODE_VERSION_STR
            OUTPUT_STRIP_TRAILING_WHITESPACE
            ERROR_QUIET
        )
        find_path(NODE_API_INCLUDE_DIR
            NAMES node_api.h
            PATHS
                "$ENV{LOCALAPPDATA}/node-gyp/Cache"
                "$ENV{HOME}/.cache/node-gyp"
                "/usr/include/node"
                "/usr/local/include/node"
            PATH_SUFFIXES
                include/node
                "${NODE_VERSION_STR}/include/node"
        )
        set(BUILD_PAX_NODE_READY ON)
        if(WIN32)
            find_file(NODE_WIN_IMPORT_LIB
                NAMES node.lib
                PATHS
                    "$ENV{LOCALAPPDATA}/node-gyp/Cache/${NODE_VERSION_STR}/win-x64"
                    "$ENV{LOCALAPPDATA}/node-gyp/Cache/${NODE_VERSION_STR}/Release"
            )
            if(NOT NODE_WIN_IMPORT_LIB)
                set(BUILD_PAX_NODE_READY OFF)
            endif()
        endif()
        if(NODE_API_INCLUDE_DIR AND BUILD_PAX_NODE_READY)
            message(STATUS "Building Node.js N-API addon using headers at ${NODE_API_INCLUDE_DIR}")
            add_library(pax_node SHARED bindings/node/src/pax_napi.c)
            target_include_directories(pax_node PRIVATE
                "${CMAKE_CURRENT_SOURCE_DIR}/include"
                "${NODE_API_INCLUDE_DIR}"
            )
            target_link_libraries(pax_node PRIVATE pax_shared)
            set_target_properties(pax_node PROPERTIES
                PREFIX ""
                SUFFIX ".node"
                OUTPUT_NAME "pax_node"
            )
            if(WIN32)
                target_compile_definitions(pax_node PRIVATE NAPI_VERSION=8)
                target_link_libraries(pax_node PRIVATE "${NODE_WIN_IMPORT_LIB}")
            elseif(APPLE)
                target_link_options(pax_node PRIVATE -undefined dynamic_lookup)
            endif()
        else()
            message(STATUS "Node N-API headers/import lib not found; skipping pax_node addon build")
        endif()
    endif()
endif()

if(PAX_BUILD_TESTS)
    enable_testing()
    find_package(GTest QUIET)
    if(NOT GTest_FOUND)
        include(FetchContent)
        FetchContent_Declare(
            googletest
            URL https://github.com/google/googletest/archive/refs/tags/v1.15.2.zip
        )
        set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
        FetchContent_MakeAvailable(googletest)
    endif()

    add_library(pax_test_support STATIC tests/test_server.cpp)
    target_include_directories(pax_test_support PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/tests
        ${CMAKE_CURRENT_SOURCE_DIR}/include
    )
    target_link_libraries(pax_test_support PUBLIC pax_core PRIVATE pax_warnings)

    add_executable(pax_unit_tests
        tests/unit/test_security.cpp
        tests/unit/test_intelligence.cpp
        tests/unit/test_cli_parser.cpp
        tests/unit/test_diagnostics_labs.cpp
    )
    target_link_libraries(pax_unit_tests PRIVATE
        pax_cli_lib
        pax_core
        GTest::gtest_main
        pax_warnings
    )

    add_executable(pax_integration_tests
        tests/integration/test_http_transport.cpp
        tests/integration/test_cli_e2e.cpp
        tests/integration/test_c_api_and_plugins.cpp
        tests/integration/test_tls_loopback.cpp
    )
    target_link_libraries(pax_integration_tests PRIVATE
        pax_test_support
        pax_cli_lib
        pax_shared
        pax_core
        GTest::gtest_main
        pax_warnings
    )
    target_compile_definitions(pax_integration_tests PRIVATE
        PAX_TEST_BIN_DIR="$<TARGET_FILE_DIR:pax>"
        PAX_SAMPLE_PLUGIN_PATH="$<TARGET_FILE:pax_sample_plugin>"
    )

    include(GoogleTest)
    gtest_discover_tests(pax_unit_tests DISCOVERY_TIMEOUT 30)
    gtest_discover_tests(pax_integration_tests DISCOVERY_TIMEOUT 30)
endif()
