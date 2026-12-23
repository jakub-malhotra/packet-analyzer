#pragma once
#include <array>
#include <compare>
#include <cstdint>
#include <variant>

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