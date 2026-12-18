#pragma once
#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <array>
#include <optional>
#include <string>

enum class ParseError {
    Truncated,
    Malformed,
    Unsupported
};

std::expected<std::uint8_t, ParseError> read_u8(std::span<const std::uint8_t> bytes, std::size_t offset);
std::expected<std::uint16_t, ParseError> read_u16(std::span<const std::uint8_t> bytes, std::size_t offset);
std::expected<std::uint32_t, ParseError> read_u32(std::span<const std::uint8_t> bytes, std::size_t offset);

struct EthernetFrame {
    std::array<std::uint8_t, 6> destination_mac;
    std::array<std::uint8_t, 6> source_mac;
    std::uint16_t ether_type;
    std::optional<std::uint16_t> vlan;
    std::span<const std::uint8_t> payload;
};
std::expected<EthernetFrame, ParseError> parse_ethernet(std::span<const std::uint8_t> bytes);

struct IPv4Packet {
    std::uint8_t header_length;
    std::uint8_t protocol;
    std::uint32_t source_ip;
    std::uint32_t destination_ip;
    std::span<const std::uint8_t> payload;
};
std::expected<IPv4Packet, ParseError> parse_ipv4(std::span<const std::uint8_t> bytes);

struct IPv6Packet {
    std::uint8_t next_header;
    std::array<std::uint8_t, 16> source_ip;
    std::array<std::uint8_t, 16> destination_ip;
    std::span<const std::uint8_t> payload;
};
std::expected<IPv6Packet, ParseError> parse_ipv6(std::span<const std::uint8_t> bytes);

struct TCPSegment {
    std::uint16_t source_port;
    std::uint16_t destination_port;
    std::uint8_t header_length;
    std::span<const std::uint8_t> payload;
    // synchronize / acknowledge / finish / reset
    bool syn;
    bool ack;
    bool fin;
    bool rst;
};
std::expected<TCPSegment, ParseError> parse_tcp(std::span<const std::uint8_t> bytes);

struct UDPDatagram {
    std::uint16_t source_port;
    std::uint16_t destination_port;
    std::span<const std::uint8_t> payload;
};
std::expected<UDPDatagram, ParseError> parse_udp(std::span<const std::uint8_t> bytes);

struct DNSMessage {
    bool is_response;
    std::uint8_t response_code;
    std::string question_name;
};
std::expected<DNSMessage, ParseError> parse_dns(std::span<const std::uint8_t> bytes);