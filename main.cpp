#include <pcap/pcap.h>
#include <cstdint>
#include <iostream>
#include <string>
#include "parser.hpp"

// unpacks 32 bits 1 byte at a time and formats into a string
std::string format_ipv4(std::uint32_t ip) {
    return std::to_string((ip >> 24) & 0xFF) + "." +
           std::to_string((ip >> 16) & 0xFF) + "." +
           std::to_string((ip >> 8) & 0xFF) + "." +
           std::to_string(ip & 0xFF);
}

int main(int argc, char* argv[]) {
    if (argc < 2) {
        std::cerr << "Usage: " << argv[0] << " <capture.pcap>\n";
        return 1;
    }

    char error_buffer[PCAP_ERRBUF_SIZE];
    pcap_t* handle = pcap_open_offline(argv[1], error_buffer);
    if (handle == nullptr) {
        std::cerr << "Error opening capture file: " << error_buffer << '\n';
        return 1;
    }

    if (pcap_datalink(handle) != DLT_EN10MB) {
        std::cerr << "Unsupported link-layer header type (expected Ethernet).\n";
        pcap_close(handle);
        return 1;
    }

    struct pcap_pkthdr* header = nullptr;
    const u_char* data = nullptr;

    // main parsing loop
    int read_result = 0;
    while ((read_result = pcap_next_ex(handle, &header, &data)) == 1) {
        std::string source_ip;
        std::string destination_ip;
        std::string tcp_source_port;
        std::string tcp_destination_port;

        std::uint8_t transport_protocol = 0;
        std::span<const std::uint8_t> transport_payload{};

        const std::span<const std::uint8_t> packet_bytes{data, header->caplen};
        const auto ethernet_frame = parse_ethernet(packet_bytes);

        // ipv4 or ipv6
        if (ethernet_frame && ethernet_frame->ether_type == 0x0800) {
            const auto ipv4_packet = parse_ipv4(ethernet_frame->payload);

            if (ipv4_packet) {
                source_ip = format_ipv4(ipv4_packet->source_ip);
                destination_ip = format_ipv4(ipv4_packet->destination_ip);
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

        // tcp 
        if (transport_protocol == 6) {
            const auto tcp_segment = parse_tcp(transport_payload);

            if (tcp_segment) {
                tcp_source_port = std::to_string(tcp_segment->source_port);
                tcp_destination_port = std::to_string(tcp_segment->destination_port);
            }
        }

        std::cout << source_ip << '\t' << destination_ip << '\t'
                  << tcp_source_port << '\t' << tcp_destination_port << '\n';
    }

    // error check
    if (read_result == -1) {
        std::cerr << "Error reading packet: " << pcap_geterr(handle) << '\n';
        pcap_close(handle);
        return 1;
    }

    pcap_close(handle);
    return 0;
}