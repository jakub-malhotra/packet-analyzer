#include <gtest/gtest.h>
#include <array>
#include <cstdint>
#include "parser.hpp"

TEST(EthernetTest, ValidIPv4Frame) {
    // 6 destination MAC bytes + 6 source MAC bytes + 2 EtherType bytes + 1 payload byte
    const std::array<std::uint8_t, 15> frame_bytes = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
                                                  0x07, 0x08, 0x09, 0x0A, 0x0B, 0x08,
                                                  0x00, 0x0F };
    const auto result = parse_ethernet(frame_bytes);

    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->ether_type, 0x0800);
}

