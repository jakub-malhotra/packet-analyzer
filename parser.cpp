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
 
std::expected<EthernetFrame, ParseError> parse_ethernet(std::span<const std::uint8_t> bytes) {
    // Standard ethernet frame is 14 bytes
    if (bytes.size() < 14) {
        return std::unexpected(ParseError::Truncated);
    }

    EthernetFrame frame{};
    frame.destination_mac = {bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]};
    frame.source_mac = {bytes[6], bytes[7], bytes[8], bytes[9], bytes[10], bytes[11]};

    frame.ether_type = read_u16(bytes, 12).value();

    // 0x8100 means a VLAN tag follows stretching from 14 to 18 bytes
    if (frame.ether_type  == 0x8100) {
        if (bytes.size() < 18) {
            return std::unexpected(ParseError::Truncated);
        }

        // the top 4 bits are masked so we keep only the VLAN ID
        frame.vlan = static_cast<std::uint16_t>(read_u16(bytes, 14).value() & 0x0FFF);
        // the real protocol (ipv4 or ipv6) sits right after the vlan tag
        frame.ether_type = read_u16(bytes, 16).value();
        frame.payload = bytes.subspan(18);

    } else {
        frame.payload = bytes.subspan(14);
    }


    return frame;
}