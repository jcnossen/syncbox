if(NOT WIN32)
    return()
endif()

add_executable(syncbox_tray WIN32
    src/main_win.c
    src/explorer_badge.c
    res/syncbox.rc
)

set_target_properties(syncbox_tray PROPERTIES
    OUTPUT_NAME "syncbox-tray"
)

target_include_directories(syncbox_tray PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_SOURCE_DIR}/res
)

target_link_libraries(syncbox_tray PRIVATE
    syncbox
    comctl32
    shell32
    ole32
    advapi32
    gdi32
    user32
)

if(MINGW)
    target_link_options(syncbox_tray PRIVATE -static-libgcc)
endif()

if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(syncbox_tray PRIVATE -Wall -Wextra -Wno-unused-parameter)
endif()
