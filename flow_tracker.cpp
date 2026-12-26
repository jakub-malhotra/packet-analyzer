#include "flow_tracker.hpp"

// Sorts the two endpoints so packets going A->B and B->A share the same flow key.
DirectionalFlowKey make_flow_key(const Endpoint& source, const Endpoint& destination, std::uint8_t protocol) {
    if (source <= destination) {
        return {{source, destination, protocol}, true};
    }
    return {{destination, source, protocol}, false};
}

// Helpers to avoid repeating code across smaller_endpoint and larger_endpoint.
namespace {
    std::size_t mix_number(std::size_t hash_value, std::size_t number) {
        // multiplying by an odd prime and adding the number makes sure the resulting hash is different 
        return hash_value * 31 + number;
    }

    std::size_t mix_endpoint(std::size_t hash_value, const Endpoint& endpoint) {
        if (std::holds_alternative<std::uint32_t>(endpoint.address)) {
            hash_value = mix_number(hash_value, std::get<std::uint32_t>(endpoint.address));
        } else {
            const auto& ipv6_bytes = std::get<std::array<std::uint8_t, 16>>(endpoint.address);
            for (std::uint8_t byte : ipv6_bytes) {
                hash_value = mix_number(hash_value, byte);
            }
        }

        hash_value = mix_number(hash_value, endpoint.port);
        return hash_value;
    }
    // 60 seconds for TCP, 30 seconds for UDP
    constexpr std::uint64_t kTcpIdleTimeoutMicroseconds = 60'000'000;
    constexpr std::uint64_t kUdpIdleTimeoutMicroseconds = 30'000'000;
}

std::size_t FlowKeyHash::operator()(const FlowKey& key) const noexcept {
    std::size_t hash_value = 0;
    hash_value = mix_endpoint(hash_value, key.smaller_endpoint);
    hash_value = mix_endpoint(hash_value, key.larger_endpoint);
    return mix_number(hash_value, key.protocol);
}

const FlowMap& FlowTracker::flows() const noexcept {
    return active_flows;
}

FlowTracker::FlowTracker(std::size_t maximum_flows_limit) : maximum_flows(maximum_flows_limit) {}
std::size_t FlowTracker::evicted_flows() const noexcept {
    return evicted_flow_count; 
}



void FlowTracker::record_packet(
    const Endpoint& source,
    const Endpoint& destination,
    std::uint8_t protocol,
    std::uint64_t byte_count,
    std::uint64_t timestamp_microseconds,
    const std::optional<TCPSegment>& tcp_segment
) {
    // Clean up stale flows using the incoming packets capture clock
    expire_idle_flows(timestamp_microseconds);

    // make key in a standard form
    DirectionalFlowKey directional_key = make_flow_key(source, destination, protocol);

    // if the flow table is full, evict the oldest flow only if the room is needed when a new flow arrives
    if (!active_flows.contains(directional_key.key)) {
        if (maximum_flows == 0) {
            ++evicted_flow_count;
            return;
        }
        if (active_flows.size() >= maximum_flows) {
            evict_oldest_flow();
        }
    }

    // find or insert in hash table
    auto [iterator, is_new_flow] = active_flows.try_emplace(directional_key.key);
    FlowRecord& record = iterator->second;

    // timestamps
    if (is_new_flow) {
        record.first_seen_microseconds = timestamp_microseconds;
    }
    if (timestamp_microseconds > record.last_seen_microseconds) {
        record.last_seen_microseconds = timestamp_microseconds;
    }

    // directional counters
    if (directional_key.is_smaller_to_larger) {
        record.packets_smaller_to_larger += 1;
        record.bytes_smaller_to_larger += byte_count;
    } else {
        record.packets_larger_to_smaller += 1;
        record.bytes_larger_to_smaller += byte_count;
    }

    // TCP flags seen, once true stays true
    if (tcp_segment.has_value()) {
        if (tcp_segment->syn) {
            record.syn_seen = true;
        }

        if (tcp_segment->ack) {
            record.ack_seen = true;
        }

        if (tcp_segment->fin) {
            record.fin_seen = true;
            if (directional_key.is_smaller_to_larger) {
                record.fin_seen_smaller_to_larger = true;
            }
            else {
                record.fin_seen_larger_to_smaller = true;
            }
        }

        if (tcp_segment->rst) {
            record.rst_seen = true;
        }
        
        // check finals states (closed, closing) before active states so a trailing ACK during teardown doesn't push the flow back to Established.
        if (record.rst_seen || (record.fin_seen_smaller_to_larger && record.fin_seen_larger_to_smaller)) {
            record.tcp_state = TcpState::Closed;
        }
        else if (record.fin_seen) {
            record.tcp_state = TcpState::Closing;
        }
        else if (record.packets_smaller_to_larger > 0 && record.packets_larger_to_smaller > 0) {
            record.tcp_state = TcpState::Established;
        }
        else {
            record.tcp_state = TcpState::New;
        }
    }
}

std::size_t FlowTracker::expire_idle_flows(std::uint64_t current_timestamp_microseconds) {
    std::size_t expired_count = 0;

    for (auto iterator = active_flows.begin(); iterator != active_flows.end(); ) {
        std::uint64_t idle_timeout = kUdpIdleTimeoutMicroseconds;
        // 6 for TCP
        if (iterator->first.protocol == 6) {
            idle_timeout = kTcpIdleTimeoutMicroseconds;
        }

        // Check that time moved forward first so subtracting never goes negative.
        bool should_expire = current_timestamp_microseconds > iterator->second.last_seen_microseconds && (current_timestamp_microseconds - iterator->second.last_seen_microseconds) > idle_timeout;
        if (should_expire) {
            // erase() destroys the current slot and returns the next safe iterator so the loop wont crash
            iterator = active_flows.erase(iterator);
            ++expired_count;
        } else {
            ++iterator;
        }
    }
    return expired_count;
}

// Drops the flow that has been quiet the longest so random source floods can't exhaust RAM.
void FlowTracker::evict_oldest_flow() {
    if (active_flows.empty()) {
        return;
    }
    auto oldest_iterator = active_flows.begin();
    for (auto iterator = active_flows.begin(); iterator != active_flows.end(); ++iterator) {
        if (iterator->second.last_seen_microseconds < oldest_iterator->second.last_seen_microseconds) {
            oldest_iterator = iterator;
        }
    }
    active_flows.erase(oldest_iterator);
    ++evicted_flow_count;
}
