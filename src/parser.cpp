#include "parser.hpp"
#include <algorithm>

std::expected<std::uint8_t, ParseError> read_u8(std::span<const std::uint8_t> bytes, std::size_t offset) {
    if (offset > bytes.size() || bytes.size() - offset < 1) {
        return std::unexpected(ParseError::Truncated);
    }

    // a single byte with no endianness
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

std::expected<IPv4Packet, ParseError> parse_ipv4(std::span<const std::uint8_t> bytes) {
    // an ipv4 header is at least 20 bytes
    if (bytes.size() < 20) {
        return std::unexpected(ParseError::Truncated);
    }

    const std::uint8_t version = static_cast<std::uint8_t>(bytes[0] >> 4);
    // internet header length is a 4 byte segment of the full header
    const std::uint8_t internet_header_length = static_cast<std::uint8_t>(bytes[0] & 0x0F);
    const std::uint8_t header_length = static_cast<std::uint8_t>(internet_header_length * 4);
    const std::uint16_t total_length = read_u16(bytes, 2).value();

    // Header length is measured in 4-byte blocks so less than 20 bytes or more than the total packet is invalid
    if (version != 4 || internet_header_length < 5 || total_length < header_length) {
        return std::unexpected(ParseError::Malformed);
    }

    if (bytes.size() < header_length) {
        return std::unexpected(ParseError::Truncated);
    }

    // clamp payload slice to captured bytes so live packets that are trimmed arent rejected
    const std::size_t captured_end = std::min<std::size_t>(bytes.size(), total_length);

    IPv4Packet packet{};
    packet.header_length = header_length;
    packet.protocol = bytes[9];
    packet.source_ip = read_u32(bytes, 12).value();
    packet.destination_ip = read_u32(bytes, 16).value();
    // stop at total_length, ignore any extra padding
    packet.payload = bytes.subspan(header_length, captured_end - header_length);

    return packet;
}

std::expected<IPv6Packet, ParseError> parse_ipv6(std::span<const std::uint8_t> bytes) {
    // minimum size of an ipv6 header is 40 bytes
    if (bytes.size() < 40) {
        return std::unexpected(ParseError::Truncated);
    }

    const std::uint8_t version = static_cast<std::uint8_t>(bytes[0] >> 4);
    if (version != 6) {
        return std::unexpected(ParseError::Malformed);
    }

    const std::uint16_t payload_length = read_u16(bytes, 4).value();
    const std::size_t captured_payload_length = std::min<std::size_t>(bytes.size() - 40, payload_length);
    
    const std::uint8_t next_header = bytes[6];
    if (next_header != 6 && next_header != 17 && next_header != 58) {
        return std::unexpected(ParseError::Unsupported);
    }

    IPv6Packet packet{};
    packet.next_header = next_header;
    packet.source_ip = {
        bytes[8],  bytes[9],  bytes[10], bytes[11],
        bytes[12], bytes[13], bytes[14], bytes[15],
        bytes[16], bytes[17], bytes[18], bytes[19],
        bytes[20], bytes[21], bytes[22], bytes[23]
    };
    packet.destination_ip = {
        bytes[24], bytes[25], bytes[26], bytes[27],
        bytes[28], bytes[29], bytes[30], bytes[31],
        bytes[32], bytes[33], bytes[34], bytes[35],
        bytes[36], bytes[37], bytes[38], bytes[39]
    };
    packet.payload = bytes.subspan(40, captured_payload_length);

    return packet;
}

// Unnamed namespace keeps these TCP constants private to parser.cpp
namespace {
constexpr std::uint8_t kMinimumTcpHeaderBytes = 20;
constexpr std::uint8_t kMinimumDataOffsetWords = 5;
constexpr std::uint8_t kBytesPerWord = 4;

constexpr std::uint8_t kDataOffsetByteIndex = 12;
constexpr std::uint8_t kControlFlagsByteIndex = 13;
constexpr std::uint16_t kSourcePortByteOffset = 0;
constexpr std::uint16_t kDestinationPortByteOffset = 2;

constexpr std::uint8_t kFlagFinMask = 0x01;
constexpr std::uint8_t kFlagSynMask = 0x02;
constexpr std::uint8_t kFlagRstMask = 0x04;
// ack jumps to the next bit from the previous flag at 0x10
constexpr std::uint8_t kFlagAckMask = 0x10;
}

std::expected<TCPSegment, ParseError> parse_tcp(std::span<const std::uint8_t> bytes) {
    if (bytes.size() < kMinimumTcpHeaderBytes) {
        return std::unexpected(ParseError::Truncated);
    }

    // opposite to ipv4 the header length is the top 4 bits of byte 12
    const std::uint8_t data_offset_words =
        static_cast<std::uint8_t>(bytes[kDataOffsetByteIndex] >> 4);
    if (data_offset_words < kMinimumDataOffsetWords) {
        return std::unexpected(ParseError::Malformed);
    }

    const std::uint8_t header_length =
        static_cast<std::uint8_t>(data_offset_words * kBytesPerWord);
    if (bytes.size() < header_length) {
        return std::unexpected(ParseError::Truncated);
    }

    const std::uint8_t control_flags = bytes[kControlFlagsByteIndex];

    return TCPSegment{
        .source_port = read_u16(bytes, kSourcePortByteOffset).value(),
        .destination_port = read_u16(bytes, kDestinationPortByteOffset).value(),
        .header_length = header_length,
        .payload = bytes.subspan(header_length),
        .syn = (control_flags & kFlagSynMask) != 0,
        .ack = (control_flags & kFlagAckMask) != 0,
        .fin = (control_flags & kFlagFinMask) != 0,
        .rst = (control_flags & kFlagRstMask) != 0,
    };
}

std::expected<UDPDatagram, ParseError> parse_udp(std::span<const std::uint8_t> bytes) {
    // a udp header is always 8 bytes, 2 source port, 2 destination port, 2 length, 2 checksum
    if (bytes.size() < 8) {
        return std::unexpected(ParseError::Truncated);
    }

    const std::uint16_t udp_length = read_u16(bytes, 4).value();

    // udp's length field includes the header so a value under 8 is impossible
    if (udp_length < 8) {
        return std::unexpected(ParseError::Malformed);
    }

    const std::size_t payload_length = std::min<std::size_t>(bytes.size() - 8, udp_length - 8);

    const std::uint16_t source_port = read_u16(bytes, 0).value();
    const std::uint16_t destination_port = read_u16(bytes, 2).value();

    return UDPDatagram{
        .source_port = source_port,
        .destination_port = destination_port,
        .payload = bytes.subspan(8, payload_length),
    };
}

std::expected<DNSMessage, ParseError> parse_dns(std::span<const std::uint8_t> bytes) {
    // DNS header is 12 bytes
    if (bytes.size() < 12) {
        return std::unexpected(ParseError::Truncated);
    }

    const std::uint16_t flags = read_u16(bytes, 2).value();
    const std::uint16_t question_count = read_u16(bytes, 4).value();

    DNSMessage message{};
    message.is_response = (flags & 0x8000) != 0;
    message.response_code = static_cast<std::uint8_t>(flags & 0x000F);

    if (question_count == 0) {
        return message;
    }

    // QNAME starts right after the 12 byte header
    std::size_t offset = 12;
    std::size_t jumps = 0;

    while (true) {
        const auto length_result = read_u8(bytes, offset);
        if (!length_result) {
            return std::unexpected(ParseError::Truncated);
        }

        const std::uint8_t label_length = *length_result;

        // 0 marks the end of the domain name
        if (label_length == 0) {
            break;
        }

        // Top 2 bits clear means a normal label
        if ((label_length & 0xC0) == 0) {
            if (bytes.size() - (offset + 1) < label_length) {
                return std::unexpected(ParseError::Truncated);
            }

            if (!message.question_name.empty()) {
                message.question_name += '.';
            }

            message.question_name.append(reinterpret_cast<const char*>(&bytes[offset + 1]), label_length);

            // 253 characters max
            if (message.question_name.size() > 253) {
                return std::unexpected(ParseError::Malformed);
            }

            offset += 1 + label_length;
        }
        // Top 2 bits set (0xC0) means a 2 byte compression pointer
        else if ((label_length & 0xC0) == 0xC0) {
            const auto pointer_result = read_u16(bytes, offset);
            if (!pointer_result) {
                return std::unexpected(ParseError::Truncated);
            }

            // prevent infinite pointing around from a broken or malicious packet
            ++jumps;
            if (jumps > 16) {
                return std::unexpected(ParseError::Malformed);
            }

            const std::size_t target_offset = *pointer_result & 0x3FFF;
            if (target_offset >= bytes.size()) {
                return std::unexpected(ParseError::Malformed);
            }

            offset = target_offset;
        }
        // 0x40 or 0x80 top bits are invalid
        else {
            return std::unexpected(ParseError::Malformed);
        }
    }

    return message;
}