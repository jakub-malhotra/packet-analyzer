#pragma once
#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <array>
#include <optional>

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