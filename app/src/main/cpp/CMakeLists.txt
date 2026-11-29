cmake_minimum_required(VERSION 3.22.1)
project(shieldlab LANGUAGES C CXX)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(shieldlab SHARED
    apk_signature.cpp
    anti_debug.cpp
    extra_checks.cpp
    emulator_deep.cpp
    vigil_checks.cpp
    integrity_checks.cpp
    sha256.c
)

target_compile_options(shieldlab PRIVATE
    -O2 -fvisibility=hidden
    -fstack-protector-all
    -D_FORTIFY_SOURCE=2
    -fno-exceptions -fno-rtti
    -Wformat -Wformat-security
    -Wall -Wextra
    -Wno-unused-parameter
)

target_link_options(shieldlab PRIVATE
    -Wl,-z,relro
    -Wl,-z,now
    -Wl,-z,noexecstack
    -Wl,-z,separate-code
    -Wl,--gc-sections
    -s
)

target_link_libraries(shieldlab log)
