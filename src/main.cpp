#include <arpa/inet.h>
#include <pcap/pcap.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <csignal>
#include <cstdint>
#include <cstring>
#include <format>
#include <functional>
#include <iostream>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <variant>
#include <vector>

#include "flow_tracker.hpp"
#include "ring_buffer.hpp"
#include "parser.hpp"

// Formats an ipv4 and ipv6 address with port 
std::string format_endpoint(const Endpoint& endpoint) {
    std::string address_text;

    if (std::holds_alternative<std::uint32_t>(endpoint.address)) {
        const std::uint32_t ip = std::get<std::uint32_t>(endpoint.address);
        address_text =
            std::to_string((ip >> 24) & 0xFF) + "." +
            std::to_string((ip >> 16) & 0xFF) + "." +
            std::to_string((ip >> 8) & 0xFF) + "." +
            std::to_string(ip & 0xFF);
        return address_text + ":" + std::to_string(endpoint.port);
    }

    const auto& ipv6_bytes = std::get<std::array<std::uint8_t, 16>>(endpoint.address);
    char buffer[INET6_ADDRSTRLEN]{};
    if (inet_ntop(AF_INET6, ipv6_bytes.data(), buffer, sizeof(buffer)) == nullptr) {
        address_text = "invalid-ipv6";
    } else {
        address_text = buffer;
    }

    return "[" + address_text + "]:" + std::to_string(endpoint.port);
}

std::string_view format_tcp_state(TcpState state) {
    switch (state) {
        case TcpState::None:
            return "-";
        case TcpState::New:
            return "NEW";
        case TcpState::Established:
            return "ESTABLISHED";
        case TcpState::Closing:
            return "CLOSING";
        case TcpState::Closed:
            return "CLOSED";
    }
    return "-";
}

struct RankedFlow {
    FlowKey key;
    FlowRecord record;
};

// compares combined trafic from both directions so sorting puts heaviest flows first
bool has_more_bytes(const RankedFlow& left, const RankedFlow& right) {
    const std::uint64_t left_total =
        left.record.bytes_smaller_to_larger + left.record.bytes_larger_to_smaller;
    const std::uint64_t right_total =
        right.record.bytes_smaller_to_larger + right.record.bytes_larger_to_smaller;
    return left_total > right_total;
}

// signal handling
std::atomic<bool> stop_requested{false};

void handle_interrupt_signal(int) {
    stop_requested.store(true);
}

void process_captured_packet(const CapturedPacket& captured_packet, FlowTracker& tracker) {
    std::optional<IpAddress> source_address;
    std::optional<IpAddress> destination_address;

    std::uint8_t transport_protocol = 0;
    std::span<const std::uint8_t> transport_payload{};

    const std::span<const std::uint8_t> packet_bytes{
        captured_packet.bytes.data(), captured_packet.captured_length};
    const auto ethernet_frame = parse_ethernet(packet_bytes);

    // ipv4 or ipv6
    if (ethernet_frame && ethernet_frame->ether_type == 0x0800) {
        const auto ipv4_packet = parse_ipv4(ethernet_frame->payload);

        if (ipv4_packet) {
            source_address = ipv4_packet->source_ip;
            destination_address = ipv4_packet->destination_ip;
            transport_protocol = ipv4_packet->protocol;
            transport_payload = ipv4_packet->payload;
        }
    } else if (ethernet_frame && ethernet_frame->ether_type == 0x86DD) {
        const auto ipv6_packet = parse_ipv6(ethernet_frame->payload);

        if (ipv6_packet) {
            source_address = ipv6_packet->source_ip;
            destination_address = ipv6_packet->destination_ip;
            transport_protocol = ipv6_packet->next_header;
            transport_payload = ipv6_packet->payload;
        }
    }

    if (source_address.has_value() && destination_address.has_value()) {
        if (transport_protocol == 6) {
            const auto tcp_segment = parse_tcp(transport_payload);
            if (tcp_segment) {
                // pass wire_length to match how wireshark tallies bytes
                tracker.record_packet(
                    Endpoint{*source_address, tcp_segment->source_port},
                    Endpoint{*destination_address, tcp_segment->destination_port},
                    6,
                    captured_packet.wire_length,
                    captured_packet.timestamp_microseconds,
                    *tcp_segment);
            }
        } else if (transport_protocol == 17) {
            const auto udp_datagram = parse_udp(transport_payload);
            if (udp_datagram) {
                tracker.record_packet(
                    Endpoint{*source_address, udp_datagram->source_port},
                    Endpoint{*destination_address, udp_datagram->destination_port},
                    17,
                    captured_packet.wire_length,
                    captured_packet.timestamp_microseconds);
            }
        } else {
            tracker.record_packet(
                Endpoint{*source_address, 0},
                Endpoint{*destination_address, 0},
                transport_protocol,
                captured_packet.wire_length,
                captured_packet.timestamp_microseconds);
        }
    }
}

void run_worker(PacketRingBuffer& ring_buffer, const std::atomic<bool>& capture_finished, FlowTracker& tracker) {
    CapturedPacket captured_packet{};
    while (!capture_finished.load(std::memory_order_acquire)) {
        if (ring_buffer.try_pop(captured_packet)) {
            process_captured_packet(captured_packet, tracker);
        } else {
            std::this_thread::yield();
        }
    }

    // Pop any remaining packets after capture finishes
    while (ring_buffer.try_pop(captured_packet)) {
        process_captured_packet(captured_packet, tracker);
    }
}

int main(int argc, char* argv[]) {
    std::signal(SIGINT, handle_interrupt_signal);

    // argument parsing
    std::string capture_path;
    std::string interface_name;
    std::size_t top_count = 10;
    for (int index = 1; index < argc; ++index) {
        const std::string_view argument = argv[index];

        if (argument == "-r" && index + 1 < argc) {
            capture_path = argv[++index];
            continue;
        }

        if (argument == "--top" && index + 1 < argc) {
            top_count = std::stoull(argv[++index]);
            continue;
        }

        if (argument == "-i" && index + 1 < argc) {
            interface_name = argv[++index];
            continue;
        }

        std::cerr << "Usage: " << argv[0] << " -r <capture.pcap> [--top <count>]\n";
        return 1;
    }

    if (capture_path.empty() == interface_name.empty()) {
        std::cerr << "Usage: " << argv[0] << " (-r <capture.pcap> | -i <interface>) [--top <count>]\n";
        return 1;
    }

// pcap setup
    char error_buffer[PCAP_ERRBUF_SIZE]{};
    pcap_t* handle = nullptr;

    if (!capture_path.empty()) {
        handle = pcap_open_offline(capture_path.c_str(), error_buffer);
        if (handle == nullptr) {
            std::cerr << "Error opening capture file: " << error_buffer << '\n';
            return 1;
        }
    } else {
        handle = pcap_create(interface_name.c_str(), error_buffer);
        if (handle == nullptr) {
            std::cerr << "Error creating live capture handle: " << error_buffer << '\n';
            return 1;
        }

        // copy only first 256 bytes of each packet (enough for headers) and wake every 100ms so ctrl+c is responsive
        pcap_set_snaplen(handle, 256);
        pcap_set_promisc(handle, 1);
        pcap_set_timeout(handle, 100);
        pcap_set_immediate_mode(handle, 1);

        const int activate_status = pcap_activate(handle);
        if (activate_status < 0) {
            std::cerr << "Error activating live capture: " << pcap_geterr(handle) << '\n';
            pcap_close(handle);
            return 1;
        }
    }

    if (pcap_datalink(handle) != DLT_EN10MB) {
        std::cerr << "Unsupported link-layer header type (expected Ethernet).\n";
        pcap_close(handle);
        return 1;
    }

    struct bpf_program filter_program{};
    // set filter to capture only ipv4 and ipv6 packets
    if (pcap_compile(handle, &filter_program, "ip or ip6", 1, PCAP_NETMASK_UNKNOWN) == -1) {
        std::cerr << "Error compiling BPF filter: " << pcap_geterr(handle) << '\n';
        pcap_close(handle);
        return 1;
    }

    if (pcap_setfilter(handle, &filter_program) == -1) {
        std::cerr << "Error setting BPF filter: " << pcap_geterr(handle) << '\n';
        pcap_freecode(&filter_program);
        pcap_close(handle);
        return 1;
    }
    pcap_freecode(&filter_program);

    struct pcap_pkthdr* header = nullptr;
    const u_char* data = nullptr;

    // main capture loop
    FlowTracker tracker;
    PacketRingBuffer ring_buffer;
    std::atomic<bool> capture_finished{false};
    std::uint64_t ring_drops = 0;

    std::thread worker_thread(
        run_worker,
        std::ref(ring_buffer),
        std::cref(capture_finished),
        std::ref(tracker));

    int read_result = 0;
    while (!stop_requested.load()) {
        read_result = pcap_next_ex(handle, &header, &data);
        if (read_result == 0) {
            continue;
        }
        if (read_result != 1) {
            break;
        }

        CapturedPacket captured_packet{};
        const std::size_t bytes_to_copy =
            std::min<std::size_t>(header->caplen, captured_packet.bytes.size());
        std::memcpy(captured_packet.bytes.data(), data, bytes_to_copy);
        captured_packet.captured_length = bytes_to_copy;
        captured_packet.wire_length = header->len;
        captured_packet.timestamp_microseconds =
            (static_cast<std::uint64_t>(header->ts.tv_sec) * 1'000'000ULL) +
            static_cast<std::uint64_t>(header->ts.tv_usec);

        if (!interface_name.empty()) {
            if (!ring_buffer.try_push(captured_packet)) {
                ++ring_drops;
            }
        } else {
            while (!ring_buffer.try_push(captured_packet)) {
                std::this_thread::yield();
            }
        }
    }

    // signal the worker so it can drain the ring buffer and exit
    capture_finished.store(true, std::memory_order_release);
    worker_thread.join();

    // error check
    if (read_result == -1 && !stop_requested.load()) {
        std::cerr << "Error reading packet: " << pcap_geterr(handle) << '\n';
        pcap_close(handle);
        return 1;
    }

    pcap_close(handle);

    // hash tables cant be sorted in place so move to vector and sort there
    std::vector<RankedFlow> ranked_flows;
    ranked_flows.reserve(tracker.flows().size());
    for (const auto& [key, record] : tracker.flows()) {
        ranked_flows.push_back(RankedFlow{key, record});
    }

    std::sort(ranked_flows.begin(), ranked_flows.end(), has_more_bytes);

    const std::size_t display_count = std::min(top_count, ranked_flows.size());

    // Header + divider matching row column widths:
    constexpr std::string_view header_format =
        "{:>2}  {:<5}  {:<23}  {:<23}  {:>9}  {:>9}  {:>11}  {:>11}  {:>11}  {:>9}  {:<11}\n";
    constexpr std::string_view row_format =
        "{:>2}  {:<5}  {:<23}  {:<23}  {:>9}  {:>9}  {:>11}  {:>11}  {:>11}  {:>8.3f}s  {:<11}\n";

    std::cout << std::format(
        header_format,
        "#", "Proto", "Endpoint A", "Endpoint B",
        "A->B Pkts", "B->A Pkts", "A->B Bytes", "B->A Bytes", "Total Bytes",
        "Duration", "State");
    std::cout << std::string(143, '-') << '\n';

    for (std::size_t index = 0; index < display_count; ++index) {
        const RankedFlow& flow = ranked_flows[index];
        const std::string_view protocol_name =
            (flow.key.protocol == 6) ? "TCP" :
            (flow.key.protocol == 17) ? "UDP" :
            (flow.key.protocol == 1) ? "ICMP" :
            (flow.key.protocol == 58) ? "ICMP6" : "OTHER";

        const std::uint64_t total_bytes =
            flow.record.bytes_smaller_to_larger + flow.record.bytes_larger_to_smaller;

        const std::uint64_t duration_microseconds =
            (flow.record.last_seen_microseconds >= flow.record.first_seen_microseconds)
                ? (flow.record.last_seen_microseconds - flow.record.first_seen_microseconds)
                : 0ULL;
        const double duration_seconds =
            static_cast<double>(duration_microseconds) / 1'000'000.0;

        std::cout << std::format(
            row_format,
            index + 1,
            protocol_name,
            format_endpoint(flow.key.smaller_endpoint),
            format_endpoint(flow.key.larger_endpoint),
            flow.record.packets_smaller_to_larger,
            flow.record.packets_larger_to_smaller,
            flow.record.bytes_smaller_to_larger,
            flow.record.bytes_larger_to_smaller,
            total_bytes,
            duration_seconds,
            format_tcp_state(flow.record.tcp_state));
    }

    if (tracker.evicted_flows() > 0) {
        std::cout << "Evicted flows: " << tracker.evicted_flows() << '\n';
    }

    if (ring_drops > 0) {
        std::cout << "Ring buffer drops: " << ring_drops << '\n';
    }

    return 0;
}
