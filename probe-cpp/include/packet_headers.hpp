#pragma once
#include <cstddef>
#include <cstdint>

#pragma pack(push, 1)
struct EthernetHeader { uint8_t dst[6], src[6]; uint16_t type; };
struct VlanHeader { uint16_t tci, type; };
struct IPv4Header {
    uint8_t version_ihl, tos; uint16_t total_length, id, fragment;
    uint8_t ttl, protocol; uint16_t checksum; uint32_t src, dst;
};
struct TCPHeader {
    uint16_t src, dst; uint32_t seq, ack; uint8_t offset, flags;
    uint16_t window, checksum, urgent;
};
struct UDPHeader { uint16_t src, dst, length, checksum; };
struct ICMPHeader { uint8_t type, code; uint16_t checksum; uint32_t rest; };
#pragma pack(pop)
static_assert(sizeof(EthernetHeader) == 14 && sizeof(IPv4Header) == 20 && sizeof(TCPHeader) == 20);

struct ParsedPacket {
    uint64_t timestamp_us = 0;
    uint32_t src_ip = 0, dst_ip = 0;
    uint16_t src_port = 0, dst_port = 0;
    uint8_t protocol = 0, tcp_flags = 0, ttl = 0;
    uint32_t pkt_len = 0, payload_len = 0;
    bool valid = false;
};

inline uint16_t read_be16(const uint8_t* p) {
    return static_cast<uint16_t>((uint16_t(p[0]) << 8) | p[1]);
}
inline uint32_t read_be32(const uint8_t* p) {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | p[3];
}

// Byte-wise reads avoid unaligned access and strict-aliasing violations.
inline ParsedPacket decode_packet(const uint8_t* data, size_t caplen, uint64_t timestamp_us) {
    ParsedPacket p;
    p.timestamp_us = timestamp_us;
    if (caplen < 14) return p;
    size_t offset = 14;
    uint16_t type = read_be16(data + 12);
    unsigned tags = 0;
    while (type == 0x8100 || type == 0x88a8) {
        if (++tags > 2 || caplen - offset < 4) return p;
        type = read_be16(data + offset + 2);
        offset += 4;
    }
    if (type != 0x0800 || caplen - offset < 20) return p;
    const auto* ip = data + offset;
    size_t ihl = (ip[0] & 15u) * 4u;
    size_t total = read_be16(ip + 2);
    if ((ip[0] >> 4) != 4 || ihl < 20 || total < ihl || total > caplen - offset) return p;
    // Fragment reassembly is deliberately outside the probe's contract.
    if (read_be16(ip + 6) & 0x3fff) return p;
    p.src_ip = read_be32(ip + 12); p.dst_ip = read_be32(ip + 16);
    p.protocol = ip[9]; p.ttl = ip[8];
    p.pkt_len = static_cast<uint32_t>(offset + total);
    const auto* l4 = ip + ihl;
    size_t remaining = total - ihl;
    size_t header = 0;
    if (p.protocol == 6) {
        if (remaining < 20) return p;
        header = (l4[12] >> 4) * 4u;
        if (header < 20 || header > remaining) return p;
        p.tcp_flags = l4[13];
    } else if (p.protocol == 17) {
        if (remaining < 8) return p;
        size_t length = read_be16(l4 + 4);
        if (length < 8 || length != remaining) return p;
        header = 8;
    } else if (p.protocol == 1) {
        if (remaining < 8) return p;
        header = 8;
    } else return p;
    if (p.protocol == 6 || p.protocol == 17) {
        p.src_port = read_be16(l4); p.dst_port = read_be16(l4 + 2);
    }
    p.payload_len = static_cast<uint32_t>(remaining - header);
    p.valid = true;
    return p;
}
