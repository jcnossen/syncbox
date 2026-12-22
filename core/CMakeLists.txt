cmake_minimum_required(VERSION 3.16)
project(syncbox C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

# Portable BLAKE3 C build (zero assembly requirements across x86_64, ARM/Orange Pi, Windows)
add_library(blake3 STATIC
    vendor/blake3/blake3.c
    vendor/blake3/blake3_dispatch.c
    vendor/blake3/blake3_portable.c
)
target_include_directories(blake3 PUBLIC vendor/blake3)
target_compile_definitions(blake3 PRIVATE
    BLAKE3_NO_SSE2
    BLAKE3_NO_SSE41
    BLAKE3_NO_AVX2
    BLAKE3_NO_AVX512
    BLAKE3_USE_NEON=0
)

# Monocypher 4.0.2 (XChaCha20-Poly1305, X25519, Ed25519, BLAKE2b)
add_library(monocypher STATIC
    vendor/monocypher/monocypher.c
)
target_include_directories(monocypher PUBLIC vendor/monocypher)

# SQLite3: prefer vendored amalgamation if present, otherwise link system SQLite3
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/vendor/sqlite3/sqlite3.c")
    add_library(sbx_sqlite3 STATIC vendor/sqlite3/sqlite3.c)
    target_include_directories(sbx_sqlite3 PUBLIC vendor/sqlite3)
    target_compile_definitions(sbx_sqlite3 PRIVATE SQLITE_THREADSAFE=1)
    if(UNIX)
        target_link_libraries(sbx_sqlite3 PUBLIC pthread dl)
    endif()
    set(SBX_SQLITE_TARGET sbx_sqlite3)
else()
    find_package(SQLite3 REQUIRED)
    set(SBX_SQLITE_TARGET SQLite::SQLite3)
endif()

# Optional OpenSSL for HTTPS/WSS coordinator connections on UNIX (Windows uses native WinHTTP)
if(UNIX)
    find_package(OpenSSL QUIET)
endif()

add_library(syncbox STATIC
    src/types.c
    src/crypto.c
    src/cdc.c
    src/store.c
    src/manifest.c
    src/net.c
    src/node.c
)

target_include_directories(syncbox PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)
target_link_libraries(syncbox PUBLIC
    monocypher
    blake3
    ${SBX_SQLITE_TARGET}
)

if(UNIX)
    target_compile_definitions(syncbox PRIVATE _POSIX_C_SOURCE=200809L _DEFAULT_SOURCE)
    target_link_libraries(syncbox PUBLIC pthread m)
elseif(WIN32)
    target_compile_definitions(syncbox PRIVATE _CRT_SECURE_NO_WARNINGS)
    target_link_libraries(syncbox PUBLIC ws2_32 bcrypt winhttp)
endif()

if(OpenSSL_FOUND)
    target_compile_definitions(syncbox PUBLIC SBX_HAVE_OPENSSL=1)
    target_link_libraries(syncbox PUBLIC OpenSSL::SSL OpenSSL::Crypto)
endif()

if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(syncbox PRIVATE -Wall -Wextra -Wno-unused-parameter)
endif()

add_executable(syncbox_cli src/main.c)
set_target_properties(syncbox_cli PROPERTIES OUTPUT_NAME "syncbox")
target_link_libraries(syncbox_cli PRIVATE syncbox)
if(UNIX)
    target_compile_definitions(syncbox_cli PRIVATE _POSIX_C_SOURCE=200809L _DEFAULT_SOURCE)
elseif(MINGW)
    target_link_options(syncbox_cli PRIVATE -static-libgcc)
endif()
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(syncbox_cli PRIVATE -Wall -Wextra -Wno-unused-parameter)
endif()

if(UNIX)
    enable_testing()

    add_executable(test_core tests/test_core.c)
    target_link_libraries(test_core PRIVATE syncbox)
    target_compile_definitions(test_core PRIVATE _POSIX_C_SOURCE=200809L _DEFAULT_SOURCE)
    add_test(NAME core_unit_tests COMMAND test_core)

    add_executable(test_p2p tests/test_p2p.c)
    target_link_libraries(test_p2p PRIVATE syncbox)
    target_compile_definitions(test_p2p PRIVATE _POSIX_C_SOURCE=200809L _DEFAULT_SOURCE)
    add_test(NAME p2p_integration_tests COMMAND test_p2p)
endif()
