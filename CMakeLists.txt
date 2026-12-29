cmake_minimum_required(VERSION 3.20)
project(packet-analyzer CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(Threads REQUIRED)

add_library(packet_parser src/parser.cpp)
add_library(flow_tracker src/flow_tracker.cpp src/packet_queue.cpp)
target_include_directories(packet_parser PUBLIC include)
add_executable(packet-analyzer src/main.cpp)

target_link_libraries(flow_tracker PUBLIC packet_parser Threads::Threads)
target_link_libraries(packet-analyzer PRIVATE packet_parser flow_tracker pcap Threads::Threads)

target_compile_options(packet_parser PUBLIC
    $<$<CONFIG:Debug>:-fsanitize=address,undefined>
    $<$<CONFIG:Debug>:-fno-omit-frame-pointer>
)

target_link_options(packet_parser PUBLIC
    $<$<CONFIG:Debug>:-fsanitize=address,undefined>
)

enable_testing()

# GoogleTest
include(FetchContent)
FetchContent_Declare(
    googletest
    URL https://github.com/google/googletest/archive/refs/tags/v1.15.2.zip
)
FetchContent_MakeAvailable(googletest)
add_executable(parser_tests tests/parser_tests.cpp tests/flow_tracker_tests.cpp)
target_link_libraries(parser_tests PRIVATE packet_parser flow_tracker GTest::gtest_main)
include(GoogleTest)
gtest_discover_tests(parser_tests)

add_test(NAME UsageFailsWithoutArgs COMMAND packet-analyzer)
set_tests_properties(UsageFailsWithoutArgs PROPERTIES WILL_FAIL TRUE)