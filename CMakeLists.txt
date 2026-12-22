cmake_minimum_required(VERSION 3.16)
project(syncbox_workspace C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

enable_testing()

add_subdirectory(core)

if(WIN32)
    add_subdirectory(win)
endif()
