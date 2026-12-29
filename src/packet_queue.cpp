#include "packet_queue.hpp"

void PacketQueue::push(const CapturedPacket& packet) {
    std::lock_guard<std::mutex> lock(mutex);
    if (is_closed) { return; }
    packets.push(packet);
    condition.notify_one();
}

bool PacketQueue::pop(CapturedPacket& out_packet) {
    std::unique_lock<std::mutex> lock(mutex);
    // put the worker thread to sleep until a packet is available or the queue is closed
    condition.wait(lock, [this] {
        return !packets.empty() || is_closed;
    });
    // drain the queue before returning false so offline captures dont drop tail packets
    if (packets.empty()) {
        return false;
    }
    out_packet = packets.front();
    packets.pop();
    return true;
}

void PacketQueue::close() {
    std::lock_guard<std::mutex> lock(mutex);
    is_closed = true;
    condition.notify_all();
}