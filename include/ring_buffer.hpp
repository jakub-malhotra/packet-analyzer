#pragma once
#include <atomic>
#include <cstddef>
#include <vector>
#include "packet_queue.hpp"

class PacketRingBuffer {
    public:
        explicit PacketRingBuffer(std::size_t slot_count = 4096);
        bool try_push(const CapturedPacket& packet) noexcept;
        bool try_pop(CapturedPacket& out_packet) noexcept;

    private:
        std::size_t capacity;
        std::vector<CapturedPacket> slots;
        alignas(64) std::atomic<std::size_t> write_index{0};
        alignas(64) std::atomic<std::size_t> read_index{0};
};