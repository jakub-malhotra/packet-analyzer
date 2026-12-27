#include <cstddef>
#include <cstdint>
#include <span>
#include "parser.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const std::span<const std::uint8_t> packet_bytes{data, size};

    std::uint8_t transport_protocol = 0;
    std::span<const std::uint8_t> transport_payload{};

    const auto ethernet_frame = parse_ethernet(packet_bytes);

    // ipv4 or ipv6
    if (ethernet_frame && ethernet_frame->ether_type == 0x0800) {
        const auto ipv4_packet = parse_ipv4(ethernet_frame->payload);

        if (ipv4_packet) {
            transport_protocol = ipv4_packet->protocol;
            transport_payload = ipv4_packet->payload;
        }
    } else if (ethernet_frame && ethernet_frame->ether_type == 0x86DD) {
        const auto ipv6_packet = parse_ipv6(ethernet_frame->payload);

        if (ipv6_packet) {
            transport_protocol = ipv6_packet->next_header;
            transport_payload = ipv6_packet->payload;
        }
    }

    // tcp and udp
    if (transport_protocol == 6) {
        (void)parse_tcp(transport_payload);
    } else if (transport_protocol == 17) {
        const auto udp_datagram = parse_udp(transport_payload);

        if (udp_datagram) {
            (void)parse_dns(udp_datagram->payload);
        }
    }

    // dns stress test
    (void)parse_dns(packet_bytes);

    return 0;
}