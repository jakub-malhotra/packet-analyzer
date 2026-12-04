#pragma once
#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>

enum class ParseError {
    Truncated,
    Malformed,
    Unsupported
};

std::expected<std::uint8_t, ParseError> read_u8(std::span<const std::uint8_t> bytes, std::size_t offset);
std::expected<std::uint16_t, ParseError> read_u16(std::span<const std::uint8_t> bytes, std::size_t offset);
std::expected<std::uint32_t, ParseError> read_u32(std::span<const std::uint8_t> bytes, std::size_t offset);