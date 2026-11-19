#pragma once
#include "packet_headers.hpp"
#include <algorithm>
#include <mutex>
#include <sstream>
#include <unordered_map>
#include <vector>

struct FlowKey {
    uint32_t src_ip, dst_ip;
    uint16_t src_port, dst_port;
    uint8_t proto;
    bool operator==(const FlowKey& b) const {
        return src_ip == b.src_ip && dst_ip == b.dst_ip && src_port == b.src_port &&
               dst_port == b.dst_port && proto == b.proto;
    }
};
struct FlowKeyHash {
    size_t operator()(const FlowKey& k) const {
        size_t h = 0;
        for (uint64_t v : {uint64_t(k.src_ip), uint64_t(k.dst_ip), uint64_t(k.src_port),
                           uint64_t(k.dst_port), uint64_t(k.proto)}) {
            h ^= std::hash<uint64_t>{}(v) + 0x9e3779b9 + (h << 6) + (h >> 2);
        }
        return h;
    }
};
struct FlowStats {
    FlowKey key;
    uint64_t packets = 0, bytes = 0, payload_bytes = 0;
    uint64_t syn = 0, ack = 0, rst = 0, fin = 0, psh = 0;
    uint64_t first_us = UINT64_MAX, last_us = 0;
    uint8_t min_ttl = 255, max_ttl = 0;
};
inline std::string ip_string(uint32_t ip) {
    return std::to_string(ip >> 24) + "." + std::to_string((ip >> 16) & 255) + "." +
           std::to_string((ip >> 8) & 255) + "." + std::to_string(ip & 255);
}
class FlowTable {
    std::unordered_map<FlowKey, FlowStats, FlowKeyHash> flows_;
    std::mutex mutex_;
    const size_t capacity_;
    uint64_t dropped_ = 0;
public:
    explicit FlowTable(size_t capacity = 100000) : capacity_(capacity) {}
    void update(const ParsedPacket& p) {
        if (!p.valid) return;
        std::lock_guard<std::mutex> lock(mutex_);
        FlowKey key{p.src_ip, p.dst_ip, p.src_port, p.dst_port, p.protocol};
        auto it = flows_.find(key);
        if (it == flows_.end()) {
            if (flows_.size() >= capacity_) { ++dropped_; return; }
            it = flows_.emplace(key, FlowStats{key}).first;
        }
        auto& f = it->second;
        ++f.packets; f.bytes += p.pkt_len; f.payload_bytes += p.payload_len;
        f.syn += bool(p.tcp_flags & 2); f.ack += bool(p.tcp_flags & 16);
        f.rst += bool(p.tcp_flags & 4); f.fin += bool(p.tcp_flags & 1); f.psh += bool(p.tcp_flags & 8);
        f.min_ttl = std::min(f.min_ttl, p.ttl); f.max_ttl = std::max(f.max_ttl, p.ttl);
        f.first_us = std::min(f.first_us, p.timestamp_us); f.last_us = std::max(f.last_us, p.timestamp_us);
    }
    uint64_t dropped_count() { std::lock_guard<std::mutex> lock(mutex_); return dropped_; }
    std::vector<FlowStats> flush_all() {
        std::lock_guard<std::mutex> lock(mutex_);
        std::vector<FlowStats> result;
        result.reserve(flows_.size());
        for (const auto& pair : flows_) result.push_back(pair.second);
        flows_.clear();
        return result;
    }
    static std::string serialize_to_json(const std::vector<FlowStats>& flows, double seconds) {
        std::ostringstream o;
        o << "{\"window_seconds\":" << seconds << ",\"flows\":[";
        bool first = true;
        for (const auto& f : flows) {
            if (!first) o << ',';
            first = false;
            o << "{\"src_ip\":\"" << ip_string(f.key.src_ip) << "\",\"dst_ip\":\"" << ip_string(f.key.dst_ip)
              << "\",\"src_port\":" << f.key.src_port << ",\"dst_port\":" << f.key.dst_port
              << ",\"protocol\":" << unsigned(f.key.proto) << ",\"packets\":" << f.packets
              << ",\"bytes\":" << f.bytes << ",\"payload_bytes\":" << f.payload_bytes
              << ",\"syn\":" << f.syn << ",\"ack\":" << f.ack << ",\"rst\":" << f.rst
              << ",\"fin\":" << f.fin << ",\"psh\":" << f.psh << ",\"min_ttl\":" << unsigned(f.min_ttl)
              << ",\"max_ttl\":" << unsigned(f.max_ttl) << ",\"duration_us\":" << f.last_us - f.first_us << '}';
        }
        o << "]}";
        return o.str();
    }
};
