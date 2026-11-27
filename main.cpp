#include <pcap/pcap.h>
#include <cstdint>
#include <iostream>

int main(int argc, char* argv[]) {
    if (argc < 2) {
        std::cerr << "Usage: " << argv[0] << " <capture.pcap>\n";
        return 1;
    }

    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t* handle = pcap_open_offline(argv[1], errbuf);
    if (handle == nullptr) {
        std::cerr << "Error opening capture file: " << errbuf << '\n';
        return 1;
    }

    if (pcap_datalink(handle) != DLT_EN10MB) {
        std::cerr << "Unsupported link-layer header type (expected Ethernet).\n";
        pcap_close(handle);
        return 1;
    }

    struct pcap_pkthdr* header = nullptr;
    const u_char* data = nullptr;

    std::uint64_t ipv4 = 0;
    std::uint64_t ipv6 = 0;
    std::uint64_t arp = 0;
    std::uint64_t other = 0;

    int res = 0;
    while ((res = pcap_next_ex(handle, &header, &data)) == 1) {
        if (header->caplen < 14) {
            continue;
        }

        const std::uint16_t ethertype =
            static_cast<std::uint16_t>(static_cast<std::uint16_t>(data[12]) << 8) |
            static_cast<std::uint16_t>(data[13]);

        switch (ethertype) {
            case 0x0800:
                ++ipv4;
                break;
            case 0x86DD:
                ++ipv6;
                break;
            case 0x0806:
                ++arp;
                break;
            default:
                ++other;
                break;
        }
    }

    if (res == -1) {
        std::cerr << "Error reading packet: " << pcap_geterr(handle) << '\n';
    }

    pcap_close(handle);

    std::cout << "IPv4 (0x0800): " << ipv4 << '\n'
              << "IPv6 (0x86DD): " << ipv6 << '\n'
              << "ARP  (0x0806): " << arp << '\n'
              << "Other:         " << other << '\n';

    return (res == -1) ? 1 : 0;
}