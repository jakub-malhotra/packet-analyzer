cmake_minimum_required(VERSION 3.20)
project(packet-analyzer CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library(packet_parser parser.cpp)
add_executable(packet-analyzer main.cpp)

target_link_libraries(packet-analyzer PRIVATE packet_parser pcap)

target_compile_options(packet_parser PUBLIC
    $<$<CONFIG:Debug>:-fsanitize=address,undefined>
    $<$<CONFIG:Debug>:-fno-omit-frame-pointer>
)

target_link_options(packet_parser PUBLIC
    $<$<CONFIG:Debug>:-fsanitize=address,undefined>
)

enable_testing()

add_test(NAME UsageFailsWithoutArgs COMMAND packet-analyzer)
set_tests_properties(UsageFailsWithoutArgs PROPERTIES WILL_FAIL TRUE)