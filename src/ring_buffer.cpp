#include "ring_buffer.hpp"

PacketRingBuffer::PacketRingBuffer(std::size_t slot_count) {
    if (slot_count < 2) {
        slot_count = 2;
    }
    capacity = slot_count;
    slots.resize(capacity);
}

bool PacketRingBuffer::try_push(const CapturedPacket& packet) noexcept {
    const std::size_t current_write = write_index.load(std::memory_order_relaxed);
    const std::size_t next_write = (current_write + 1) % capacity;

    if (next_write == read_index.load(std::memory_order_acquire)) {
        return false;
    }

    slots[current_write] = packet;
    write_index.store(next_write, std::memory_order_release);

    return true;
}

bool PacketRingBuffer::try_pop(CapturedPacket& out_packet) noexcept {
    const std::size_t current_read = read_index.load(std::memory_order_relaxed);

    if (current_read == write_index.load(std::memory_order_acquire)) {
        return false;
    }

    out_packet = slots[current_read];
    const std::size_t next_read = (current_read + 1) % capacity;
    read_index.store(next_read, std::memory_order_release);

    return true;
}