cmake_minimum_required(VERSION 4.0)
project(ddos_detector)

set(CMAKE_CXX_STANDARD 20)

add_executable(ddos_detector src/main.cpp
        src/DdosDetector.h
        src/DdosDetector.cpp
        include/ConfigLoader.h)
