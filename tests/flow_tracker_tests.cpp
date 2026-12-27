#include <gtest/gtest.h>
#include <array>
#include <cstdint>
#include "parser.hpp"
#include "flow_tracker.hpp"

TEST(FlowTrackerTest, MergesBidirectionalTrafficIntoOneFlow) {
    FlowTracker tracker;
    // smaller ip
    const Endpoint client{std::uint32_t{0x0A000001}, 50000};
    // larger ip
    const Endpoint server{std::uint32_t{0x0A000002}, 443};

    tracker.record_packet(client, server, 6, 100, 1'000);
    tracker.record_packet(server, client, 6, 250, 2'000);

    ASSERT_EQ(tracker.flows().size(), 1);
    const FlowRecord& record = tracker.flows().begin()->second;
    EXPECT_EQ(record.first_seen_microseconds, 1'000);
    EXPECT_EQ(record.last_seen_microseconds, 2'000);
    EXPECT_EQ(record.packets_smaller_to_larger, 1);
    EXPECT_EQ(record.bytes_smaller_to_larger, 100);
    EXPECT_EQ(record.packets_larger_to_smaller, 1);
    EXPECT_EQ(record.bytes_larger_to_smaller, 250);
}

TEST(FlowTrackerTest, TracksTcpStateLifecycle) {
    FlowTracker tracker;
    // smaller ip
    const Endpoint client{std::uint32_t{0x0A000001}, 50000};
    // larger ip
    const Endpoint server{std::uint32_t{0x0A000002}, 443};

    TCPSegment syn_segment{};
    syn_segment.syn = true;

    TCPSegment syn_ack_segment{};
    syn_ack_segment.syn = true;
    syn_ack_segment.ack = true;

    TCPSegment fin_segment{};
    fin_segment.fin = true;
    fin_segment.ack = true;

    tracker.record_packet(client, server, 6, 60, 1'000, syn_segment);
    ASSERT_EQ(tracker.flows().size(), 1);
    EXPECT_EQ(tracker.flows().begin()->second.tcp_state, TcpState::New);

    tracker.record_packet(server, client, 6, 60, 2'000, syn_ack_segment);
    EXPECT_EQ(tracker.flows().begin()->second.tcp_state, TcpState::Established);

    tracker.record_packet(client, server, 6, 52, 3'000, fin_segment);
    EXPECT_EQ(tracker.flows().begin()->second.tcp_state, TcpState::Closing);

    tracker.record_packet(server, client, 6, 52, 4'000, fin_segment);
    EXPECT_EQ(tracker.flows().begin()->second.tcp_state, TcpState::Closed);
}

TEST(FlowTrackerTest, ExpiresUdpBeforeTcpUsingPacketTimestamps) {
    FlowTracker tracker;
    const Endpoint client{std::uint32_t{0x0A000001}, 50000};
    const Endpoint web_server{std::uint32_t{0x0A000002}, 443};
    const Endpoint dns_server{std::uint32_t{0x08080808}, 53};

    tracker.record_packet(client, web_server, 6, 100, 1'000'000);
    tracker.record_packet(client, dns_server, 17, 60, 1'000'000);
    ASSERT_EQ(tracker.flows().size(), 2);

    EXPECT_EQ(tracker.expire_idle_flows(32'000'000), 1);
    EXPECT_EQ(tracker.flows().size(), 1);

    EXPECT_EQ(tracker.expire_idle_flows(62'000'000), 1);
    EXPECT_EQ(tracker.flows().size(), 0);
}

TEST(FlowTrackerTest, EvictsOldestFlowWhenTableLimitReached) {
    FlowTracker tracker(2);
    const Endpoint server{std::uint32_t{0x0A000002}, 443};
    const Endpoint client_one{std::uint32_t{0x0A000001}, 50001};
    const Endpoint client_two{std::uint32_t{0x0A000001}, 50002};
    const Endpoint client_three{std::uint32_t{0x0A000001}, 50003};

    tracker.record_packet(client_one, server, 6, 100, 1'000);
    tracker.record_packet(client_two, server, 6, 100, 2'000);
    EXPECT_EQ(tracker.flows().size(), 2);
    EXPECT_EQ(tracker.evicted_flows(), 0);

    tracker.record_packet(client_three, server, 6, 100, 3'000);
    EXPECT_EQ(tracker.flows().size(), 2);
    EXPECT_EQ(tracker.evicted_flows(), 1);

    const FlowKey oldest_key = make_flow_key(client_one, server, 6).key;
    EXPECT_FALSE(tracker.flows().contains(oldest_key));
}
