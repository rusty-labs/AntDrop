cmake_minimum_required(VERSION 3.20)
project(AntDrop VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(MSVC)
    add_compile_options(/W4 /EHsc /MP /utf-8)
    add_compile_definitions(_CRT_SECURE_NO_WARNINGS NOMINMAX WIN32_LEAN_AND_MEAN _WIN32_WINNT=0x0A00 UNICODE _UNICODE)
endif()

add_library(dft_core STATIC
    src/core/log.cpp
    src/core/crypto.cpp
    src/core/net_utils.cpp
    src/core/token.cpp
    src/core/transport.cpp
    src/core/session.cpp
)

target_include_directories(dft_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(dft_core PUBLIC
    ws2_32
    iphlpapi
    bcrypt
)

add_executable(AntDrop WIN32
    src/app/main.cpp
    src/app/app.rc
)

target_link_libraries(AntDrop PRIVATE
    dft_core
    comctl32
    shell32
    ole32
    shlwapi
    dwmapi
)

if(MSVC)
    set_target_properties(AntDrop PROPERTIES
        LINK_FLAGS "/MANIFEST:NO"
    )
endif()

enable_testing()
add_executable(dft_tests
    tests/test_core.cpp
)
target_link_libraries(dft_tests PRIVATE dft_core)
add_test(NAME dft_tests COMMAND dft_tests)
