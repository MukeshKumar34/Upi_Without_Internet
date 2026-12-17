cmake_minimum_required(VERSION 3.16)
project(upi_offline_mesh_cpp LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_executable(upi_mesh_server main.cpp)

if(WIN32)
    target_link_libraries(upi_mesh_server ws2_32)
endif()
