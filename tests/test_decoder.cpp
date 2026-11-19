#include "packet_headers.hpp"
#include "safe_queue.hpp"
#include "flow_table.hpp"
#include <cstdlib>
#include <iostream>
#include <thread>
#include <vector>

#define CHECK(condition) do { if (!(condition)) { std::cerr << "Check failed at line " << __LINE__ << '\n'; std::abort(); } } while (false)

int main() {
    std::vector<uint8_t> packet(54, 0);
    packet[12] = 8; packet[14] = 0x45; packet[17] = 40;
    packet[22] = 64; packet[23] = 6; packet[26] = 192;
    packet[30] = 10; packet[36] = 1; packet[37] = 187;
    packet[46] = 0x50; packet[47] = 2;
    for (size_t i = 0; i < packet.size(); ++i) CHECK(!decode_packet(packet.data(), i, 1).valid);
    auto p = decode_packet(packet.data(), packet.size(), 100);
    CHECK(p.valid && p.dst_port == 443 && p.tcp_flags == 2 && p.payload_len == 0);
    FlowTable table;
    table.update(p); p.timestamp_us = 50; table.update(p);
    auto flows = table.flush_all();
    CHECK(flows.size() == 1 && flows[0].packets == 2 && flows[0].first_us == 50 && flows[0].last_us == 100);
    CHECK(table.flush_all().empty());
    packet[20] = 0x20;
    CHECK(!decode_packet(packet.data(), packet.size(), 0).valid);
    packet[20] = 0; packet[46] = 0xf0;
    CHECK(!decode_packet(packet.data(), packet.size(), 0).valid);
    packet[46] = 0x50;
    auto vlan = packet;
    vlan[12] = 0x81; vlan[13] = 0;
    vlan.insert(vlan.begin() + 14, {0, 1, 8, 0});
    CHECK(decode_packet(vlan.data(), vlan.size(), 0).valid);
    for (size_t i = 0; i < vlan.size(); ++i) CHECK(!decode_packet(vlan.data(), i, 0).valid);
    auto udp = packet;
    udp.resize(42); udp[17] = 28; udp[23] = 17; udp[38] = 0; udp[39] = 8;
    CHECK(decode_packet(udp.data(), udp.size(), 0).valid);
    udp[39] = 9; CHECK(!decode_packet(udp.data(), udp.size(), 0).valid);
    udp[23] = 1; CHECK(decode_packet(udp.data(), udp.size(), 0).valid);
    SafeQueue<int> queue(1);
    CHECK(queue.try_push(1)); CHECK(!queue.try_push(2)); CHECK(queue.dropped_count() == 1);
    queue.close(); int item = 0; CHECK(queue.pop(item) && item == 1); CHECK(!queue.pop(item));
    SafeQueue<int> stream(100000);
    std::thread producer([&] { for (int i = 0; i < 10000; ++i) stream.try_push(i); stream.close(); });
    int count = 0; while (stream.pop(item)) ++count;
    producer.join(); CHECK(count == 10000);
    std::cout << "Decoder, truncation, VLAN, fragments, counters, and queue tests passed\n";
}
