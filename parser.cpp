#include "parser.hpp"

std::expected<std::uint8_t, ParseError> read_u8(std::span<const std::uint8_t> bytes, std::size_t offset) {
    if (offset > bytes.size() || bytes.size() - offset < 1) {
        return std::unexpected(ParseError::Truncated);
    }

    // a single byte with no endianess
    return bytes[offset];
}

std::expected<std::uint16_t, ParseError> read_u16(std::span<const std::uint8_t> bytes, std::size_t offset) {
    if (offset > bytes.size() || bytes.size() - offset < 2) {
        return std::unexpected(ParseError::Truncated);
    }
    
    // Big endian so we widen each byte to 16 bit number first
    return static_cast<std::uint16_t>(static_cast<std::uint16_t>(bytes[offset]) << 8)
         | static_cast<std::uint16_t>(bytes[offset + 1]);
}

std::expected<std::uint32_t, ParseError> read_u32(std::span<const std::uint8_t> bytes, std::size_t offset) {
    if (offset > bytes.size() || bytes.size() - offset < 4) {
        return std::unexpected(ParseError::Truncated);
    }

    // also big endian so we widen each byte to a 32 bit number first
    return (static_cast<std::uint32_t>(bytes[offset]) << 24)
         | (static_cast<std::uint32_t>(bytes[offset + 1]) << 16)
         | (static_cast<std::uint32_t>(bytes[offset + 2]) << 8)
         | static_cast<std::uint32_t>(bytes[offset + 3]);
}
 