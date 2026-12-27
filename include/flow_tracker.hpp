#pragma once
#include <array>
#include <compare>
#include <cstdint>
#include <variant>
#include <cstddef>
#include <optional>
#include <unordered_map>
#include "parser.hpp"

// Holds either a 4 byte IPv4 number or a 16 byte IPv6 array in one comparable type.
using IpAddress = std::variant<std::uint32_t, std::array<std::uint8_t, 16>>;

struct Endpoint {
    IpAddress address;
    std::uint16_t port;

    constexpr bool operator==(const Endpoint& other) const = default;
    constexpr auto operator<=>(const Endpoint& other) const = default;
};

struct FlowKey {
    Endpoint smaller_endpoint;
    Endpoint larger_endpoint;
    std::uint8_t protocol;

    constexpr bool operator==(const FlowKey& other) const = default;
    constexpr auto operator<=>(const FlowKey& other) const = default;
};

struct DirectionalFlowKey {
    FlowKey key;
    bool is_smaller_to_larger;
};

DirectionalFlowKey make_flow_key(const Endpoint& source,
                                 const Endpoint& destination,
                                 std::uint8_t protocol);

// 1 byte since we only have 5 states
enum class TcpState : std::uint8_t {
    None,
    New,
    Established,
    Closing,
    Closed
};

struct FlowRecord {
    std::uint64_t first_seen_microseconds = 0;
    std::uint64_t last_seen_microseconds = 0;

    // directional counters
    std::uint64_t packets_smaller_to_larger = 0;
    std::uint64_t bytes_smaller_to_larger = 0;
    std::uint64_t packets_larger_to_smaller = 0;
    std::uint64_t bytes_larger_to_smaller = 0;

    // TCP flags
    bool syn_seen = false;
    bool ack_seen = false;
    bool fin_seen = false;
    bool rst_seen = false;
    bool fin_seen_smaller_to_larger = false;
    bool fin_seen_larger_to_smaller = false;
    TcpState tcp_state = TcpState::None;
};

// teaches std::unordered_map how to hash a FlowKey
struct FlowKeyHash {
    std::size_t operator()(const FlowKey& key) const noexcept;
};

using FlowMap = std::unordered_map<FlowKey, FlowRecord, FlowKeyHash>;

class FlowTracker {
public:
    void record_packet(const Endpoint& source, const Endpoint& destination, std::uint8_t protocol, std::uint64_t byte_count, std::uint64_t timestamp_microseconds, const std::optional<TCPSegment>& tcp_segment = std::nullopt);
    const FlowMap& flows() const noexcept;
    std::size_t expire_idle_flows(std::uint64_t current_timestamp_microseconds);
    
    explicit FlowTracker(std::size_t maximum_flows = 1'000'000);
    std::size_t evicted_flows() const noexcept;
        
private:
    FlowMap active_flows;

    // helper to evict and vars
    void evict_oldest_flow();
    std::size_t maximum_flows;
    std::size_t evicted_flow_count = 0;
};