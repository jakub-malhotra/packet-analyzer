#pragma once
#include <array>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <queue>

struct CapturedPacket {
    std::array<std::uint8_t, 256> bytes{}; 
    std::uint16_t captured_length = 0; 
    std::uint32_t wire_length = 0;  
    std::uint64_t timestamp_microseconds = 0;
};

class PacketQueue {
    public:
        void push(const CapturedPacket& packet);
        bool pop(CapturedPacket& out_packet);
        void close();

    private:
        std::queue<CapturedPacket> packets;
        std::mutex mutex;
        std::condition_variable condition;
        bool is_closed = false;
};