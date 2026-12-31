#include <arpa/inet.h>
#include <pcap/pcap.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstring>
#include <format>
#include <functional>
#include <iostream>
#include <memory>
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

std::optional<FlowKey> extract_flow_key(const CapturedPacket& captured_packet) {
    std::optional<IpAddress> source_address;
    std::optional<IpAddress> destination_address;

    std::uint8_t transport_protocol = 0;
    std::span<const std::uint8_t> transport_payload{};

    const std::span<const std::uint8_t> packet_bytes{
        captured_packet.bytes.data(), captured_packet.captured_length};
    const auto ethernet_frame = parse_ethernet(packet_bytes);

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

    if (!source_address.has_value() || !destination_address.has_value()) {
        return std::nullopt;
    }

    std::uint16_t source_port = 0;
    std::uint16_t destination_port = 0;

    if (transport_protocol == 6) {
        const auto tcp_segment = parse_tcp(transport_payload);
        if (!tcp_segment) {
            return std::nullopt;
        }
        source_port = tcp_segment->source_port;
        destination_port = tcp_segment->destination_port;
    } else if (transport_protocol == 17) {
        const auto udp_datagram = parse_udp(transport_payload);
        if (!udp_datagram) {
            return std::nullopt;
        }
        source_port = udp_datagram->source_port;
        destination_port = udp_datagram->destination_port;
    }

    Endpoint source_endpoint{*source_address, source_port};
    Endpoint destination_endpoint{*destination_address, destination_port};
    if (destination_endpoint < source_endpoint) {
        std::swap(source_endpoint, destination_endpoint);
    }

    return FlowKey{source_endpoint, destination_endpoint, transport_protocol};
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

struct WorkerContext {
    PacketRingBuffer ring_buffer;
    FlowTracker tracker;
    std::uint64_t ring_drops = 0;
    std::thread thread;
};

// only called from the capture thread so reading ring_drops needs no atomics
// write live stats to stderr so stdout stays clean for the final top flows table
void print_capture_stats(
    pcap_t* handle,
    const std::vector<std::unique_ptr<WorkerContext>>& worker_contexts) {
    struct pcap_stat capture_stats{};
    if (pcap_stats(handle, &capture_stats) != 0) {
        std::cerr << "Error reading capture stats: " << pcap_geterr(handle) << '\n';
        return;
    }

    std::uint64_t total_ring_drops = 0;
    for (const auto& worker_context : worker_contexts) {
        total_ring_drops += worker_context->ring_drops;
    }

    std::cerr << "[stats] recv=" << capture_stats.ps_recv
              << " kernel_drops=" << capture_stats.ps_drop
              << " if_drops=" << capture_stats.ps_ifdrop
              << " ring_drops=" << total_ring_drops << '\n';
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
    std::size_t worker_count = 1;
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

        if (argument == "--workers" && index + 1 < argc) {
            worker_count = std::stoull(argv[++index]);
            continue;
        }

        std::cerr << "Usage: " << argv[0] << " -r <capture.pcap> [--top <count>] [--workers <count>]\n";
        return 1;
    }

    if (capture_path.empty() == interface_name.empty()) {
        std::cerr << "Usage: " << argv[0] << " (-r <capture.pcap> | -i <interface>) [--top <count>] [--workers <count>]\n";
        return 1;
    }

    if (worker_count == 0) {
        std::cerr << "Error: --workers must be at least 1.\n";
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
    std::atomic<bool> capture_finished{false};
    std::vector<std::unique_ptr<WorkerContext>> worker_contexts;
    worker_contexts.reserve(worker_count);

    for (std::size_t worker_index = 0; worker_index < worker_count; ++worker_index) {
        auto worker_context = std::make_unique<WorkerContext>();
        worker_context->thread = std::thread(
            run_worker,
            std::ref(worker_context->ring_buffer),
            std::cref(capture_finished),
            std::ref(worker_context->tracker));

        worker_contexts.push_back(std::move(worker_context));
    }

    int read_result = 0;
    const bool is_live_capture = !interface_name.empty();
    auto last_stats_time = std::chrono::steady_clock::now();
    constexpr auto stats_interval = std::chrono::seconds(2);

    while (!stop_requested.load()) {
        read_result = pcap_next_ex(handle, &header, &data);

        // print kernel and ring-buffer stats even during quiet timeouts
        if (is_live_capture) {
            const auto now = std::chrono::steady_clock::now();
            if (now - last_stats_time >= stats_interval) {
                print_capture_stats(handle, worker_contexts);
                last_stats_time = now;
            }
        }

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

        const std::optional<FlowKey> flow_key = extract_flow_key(captured_packet);
        if (!flow_key.has_value()) {
            continue;
        }

        const std::size_t worker_index = FlowKeyHash{}(*flow_key) % worker_count;
        WorkerContext& target_worker = *worker_contexts[worker_index];

        if (is_live_capture) {
            if (!target_worker.ring_buffer.try_push(captured_packet)) {
                ++target_worker.ring_drops;
            }
        } else {
            while (!target_worker.ring_buffer.try_push(captured_packet)) {
                std::this_thread::yield();
            }
        }
    }

    // print final snapshot before closing the live pcap handle
    if (is_live_capture) {
        print_capture_stats(handle, worker_contexts);
    }

    // signal the workers so they can drain their ring buffers and exit
    capture_finished.store(true, std::memory_order_release);
    for (auto& worker_context : worker_contexts) {
        worker_context->thread.join();
    }

    // error check
    if (read_result == -1 && !stop_requested.load()) {
        std::cerr << "Error reading packet: " << pcap_geterr(handle) << '\n';
        pcap_close(handle);
        return 1;
    }

    pcap_close(handle);

    // hash tables cant be sorted in place so move to vector and sort there
    std::size_t total_flow_count = 0;
    for (const auto& worker_context : worker_contexts) {
        total_flow_count += worker_context->tracker.flows().size();
    }

    std::vector<RankedFlow> ranked_flows;
    ranked_flows.reserve(total_flow_count);
    for (const auto& worker_context : worker_contexts) {
        for (const auto& [key, record] : worker_context->tracker.flows()) {
            ranked_flows.push_back(RankedFlow{key, record});
        }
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

    std::uint64_t total_evicted_flows = 0;
    std::uint64_t total_ring_drops = 0;
    for (const auto& worker_context : worker_contexts) {
        total_evicted_flows += worker_context->tracker.evicted_flows();
        total_ring_drops += worker_context->ring_drops;
    }

    if (total_evicted_flows > 0) {
        std::cout << "Evicted flows: " << total_evicted_flows << '\n';
    }

    if (total_ring_drops > 0) {
        std::cout << "Ring buffer drops: " << total_ring_drops << '\n';
    }

    return 0;
}
