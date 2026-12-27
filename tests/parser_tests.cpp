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

TEST(EthernetTest, TruncatedFrame) {
    // too short to be a ethernet header
    const std::array<std::uint8_t, 10> frame_bytes = {};

    const auto result = parse_ethernet(frame_bytes);

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), ParseError::Truncated);
}

TEST(EthernetTest, ValidVlanFrame) {
    std::array<std::uint8_t, 18> frame_bytes = {};
    frame_bytes[12] = 0x81;
    frame_bytes[14] = 0x20;
    frame_bytes[15] = 0x0A;
    frame_bytes[16] = 0x86;
    frame_bytes[17] = 0xDD;

    const auto result = parse_ethernet(frame_bytes);

    ASSERT_TRUE(result.has_value());
    ASSERT_TRUE(result->vlan.has_value());
    EXPECT_EQ(*result->vlan, 10);
    EXPECT_EQ(result->ether_type, 0x86DD);
}

TEST(EthernetTest, TruncatedVlanFrame) {
    // too short to be a vlan header
    std::array<std::uint8_t, 15> frame_bytes = {};
    frame_bytes[12] = 0x81;

    const auto result = parse_ethernet(frame_bytes);

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), ParseError::Truncated);
}

TEST(IPv4Test, ValidPacket) {
    std::array<std::uint8_t, 20> packet_bytes = {0x45, 0x00, 0x00, 20, 0x00, 0x00, 0x00,
                                               0x00, 0x00, 6, 0x00, 0x00, 0xC0,
                                               0xA8, 0x01, 0x01, 0x08, 0x08, 0x08, 0x08};

    const auto result = parse_ipv4(packet_bytes);

    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->header_length, 20);
    EXPECT_EQ(result->protocol, 6);
    EXPECT_EQ(result->source_ip, 0xC0A80101);
    EXPECT_EQ(result->destination_ip, 0x08080808);
}

TEST(IPv4Test, TruncatedPacket) {
    // too short to be a ipv4 header
    std::array<std::uint8_t, 10> packet_bytes = {};

    const auto result = parse_ipv4(packet_bytes);

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), ParseError::Truncated);
}

TEST(IPv4Test, MalformedHeaderLength) {
    // invalid ipv4 header
    std::array<std::uint8_t, 20> packet_bytes = {0x42, 0x00, 0x00, 20, 0x00, 0x00, 0x00,
                                               0x00, 0x00, 6, 0x00, 0x00, 0xC0,
                                               0xA8, 0x01, 0x01, 0x08, 0x08, 0x08, 0x08};

    const auto result = parse_ipv4(packet_bytes);

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), ParseError::Malformed);
}

TEST(IPv6Test, ValidPacket) {
    std::array<std::uint8_t, 40> packet_bytes = {};
    packet_bytes[0] = 0x60;
    packet_bytes[6] = 17;
    packet_bytes[23] = 1;

    const auto result = parse_ipv6(packet_bytes);

    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->next_header, 17);
    EXPECT_EQ(result->source_ip[15], 1);
}

TEST(IPv6Test, TruncatedPacket) {
    // too short to be an ipv6 header
    std::array<std::uint8_t, 20> packet_bytes = {};

    const auto result = parse_ipv6(packet_bytes);

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), ParseError::Truncated);
}

TEST(IPv6Test, MalformedVersion) {
    // invalid ipv6 version (4 instead of 6)
    std::array<std::uint8_t, 40> packet_bytes = {};
    packet_bytes[0] = 0x40;

    const auto result = parse_ipv6(packet_bytes);

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), ParseError::Malformed);
}

TEST(IPv6Test, UnsupportedExtensionHeader) {
    // valid ipv6 version, unsupported next_header
    std::array<std::uint8_t, 40> packet_bytes = {};
    packet_bytes[0] = 0x60;
    packet_bytes[6] = 0;

    const auto result = parse_ipv6(packet_bytes);

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), ParseError::Unsupported);
}

TEST(TCPTest, ValidSynAckSegment) {
    std::array<std::uint8_t, 20> segment_bytes = {};
    segment_bytes[0] = 0x01;
    segment_bytes[1] = 0xBB;
    segment_bytes[2] = 0xC0;
    segment_bytes[3] = 0x00;
    segment_bytes[12] = 0x50;
    segment_bytes[13] = 0x12;

    const auto result = parse_tcp(segment_bytes);

    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->source_port, 443);
    EXPECT_EQ(result->destination_port, 49152);
    EXPECT_EQ(result->header_length, 20);
    EXPECT_TRUE(result->syn);
    EXPECT_TRUE(result->ack);
    EXPECT_FALSE(result->fin);
    EXPECT_FALSE(result->rst);
}

TEST(TCPTest, TruncatedSegment) {
    // too short to be a tcp header
    std::array<std::uint8_t, 10> segment_bytes = {};

    const auto result = parse_tcp(segment_bytes);

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), ParseError::Truncated);
}

TEST(TCPTest, MalformedDataOffset) {
    // invalid tcp data offset (2 * 4 = 8 < 20 bytes)
    std::array<std::uint8_t, 20> segment_bytes = {};
    segment_bytes[12] = 0x20;

    const auto result = parse_tcp(segment_bytes);

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), ParseError::Malformed);
}

TEST(UDPTest, ValidDatagram) {
    std::array<std::uint8_t, 10> datagram_bytes = {};
    datagram_bytes[0] = 0x13;
    datagram_bytes[1] = 0x88;
    datagram_bytes[3] = 53;
    datagram_bytes[5] = 10;
    datagram_bytes[8] = 0xCA;
    datagram_bytes[9] = 0xFE;

    const auto result = parse_udp(datagram_bytes);

    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->source_port, 5000);
    EXPECT_EQ(result->destination_port, 53);
    EXPECT_EQ(result->payload.size(), 2);
}

TEST(UDPTest, TruncatedDatagram) {
    // too short to be a udp header
    std::array<std::uint8_t, 6> datagram_bytes = {};

    const auto result = parse_udp(datagram_bytes);

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), ParseError::Truncated);
}

TEST(UDPTest, MalformedLength) {
    // udp length smaller than 8 byte header
    std::array<std::uint8_t, 8> datagram_bytes = {};
    datagram_bytes[5] = 4;

    const auto result = parse_udp(datagram_bytes);

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), ParseError::Malformed);
}

TEST(DNSTest, ValidNxdomainResponse) {
    std::array<std::uint8_t, 25> message_bytes = {
        0x00, 0x00, 0x80, 0x03, 0x00, 1, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0
    };

    const auto result = parse_dns(message_bytes);

    ASSERT_TRUE(result.has_value());
    EXPECT_TRUE(result->is_response);
    EXPECT_EQ(result->response_code, 3);
    EXPECT_EQ(result->question_name, "example.com");
}

TEST(DNSTest, TruncatedMessage) {
    // too short to be a dns header
    std::array<std::uint8_t, 8> message_bytes = {};

    const auto result = parse_dns(message_bytes);

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), ParseError::Truncated);
}

TEST(DNSTest, RejectsCompressionPointerLoop) {
    // compression pointer at offset 12 pointing to itself
    std::array<std::uint8_t, 14> message_bytes = {};
    message_bytes[5] = 1;
    message_bytes[12] = 0xC0;
    message_bytes[13] = 12;

    const auto result = parse_dns(message_bytes);

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), ParseError::Malformed);
}