#include "flow_table.hpp"
#include "http_exporter.hpp"
#include "safe_queue.hpp"
#include <atomic>
#include <chrono>
#include <cmath>
#include <csignal>
#include <cstring>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <thread>
#ifdef __linux__
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#endif

#if __has_include(<pcap.h>) && !defined(NETGUARD_NO_PCAP)
#include <pcap.h>
#define NETGUARD_PCAP 1
#endif

namespace {
volatile std::sig_atomic_t stopping = 0;
void stop_handler(int) { stopping = 1; }
[[maybe_unused]] uint64_t now_us() {
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count());
}
uint32_t file_u32(const uint8_t* p, bool little) {
    return little ? uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) |
                    (uint32_t(p[3]) << 24) : read_be32(p);
}
uint16_t file_u16(const uint8_t* p, bool little) {
    return little ? static_cast<uint16_t>(p[0] | (uint16_t(p[1]) << 8)) : read_be16(p);
}
struct Capture {
    SafeQueue<ParsedPacket>& queue;
    uint64_t first = UINT64_MAX, last = 0, invalid = 0, accepted = 0;
    void ingest(const uint8_t* bytes, size_t length, uint64_t timestamp) {
        auto p = decode_packet(bytes, length, timestamp);
        if (!p.valid) { ++invalid; return; }
        first = std::min(first, timestamp); last = std::max(last, timestamp);
        ++accepted;
        queue.try_push(p);
    }
};
[[maybe_unused]] void read_pcap(const std::string& path, Capture& capture) {
    std::ifstream input(path, std::ios::binary);
    if (!input) throw std::runtime_error("Cannot open PCAP: " + path);
    uint8_t global[24];
    if (!input.read(reinterpret_cast<char*>(global), 24)) throw std::runtime_error("Truncated PCAP header");
    uint32_t magic = read_be32(global);
    bool little = magic == 0xd4c3b2a1 || magic == 0x4d3cb2a1;
    bool nano = magic == 0xa1b23c4d || magic == 0x4d3cb2a1;
    if (!little && magic != 0xa1b2c3d4 && magic != 0xa1b23c4d)
        throw std::runtime_error("Unsupported PCAP magic; PCAPNG is not supported by the fallback reader");
    uint32_t snaplen = file_u32(global + 16, little);
    if (file_u16(global + 4, little) != 2 || file_u16(global + 6, little) != 4 ||
        file_u32(global + 20, little) != 1 || !snaplen || snaplen > 16 * 1024 * 1024)
        throw std::runtime_error("Expected PCAP 2.4 with Ethernet link type and bounded snaplen");
    uint8_t record[16];
    while (!stopping) {
        input.read(reinterpret_cast<char*>(record), 16);
        if (input.gcount() == 0 && input.eof()) break;
        if (input.gcount() != 16) throw std::runtime_error("Truncated PCAP record header");
        uint32_t length = file_u32(record + 8, little);
        uint32_t original = file_u32(record + 12, little);
        uint32_t fraction = file_u32(record + 4, little);
        if (length > snaplen || length > original || fraction >= (nano ? 1000000000u : 1000000u))
            throw std::runtime_error("Invalid PCAP record lengths or timestamp");
        std::vector<uint8_t> bytes(length);
        if (!input.read(reinterpret_cast<char*>(bytes.data()), length)) throw std::runtime_error("Truncated PCAP packet");
        uint64_t timestamp = uint64_t(file_u32(record, little)) * 1000000 + fraction / (nano ? 1000 : 1);
        capture.ingest(bytes.data(), bytes.size(), timestamp);
    }
}
[[maybe_unused]] void capture_raw(const std::string& interface_name, Capture& capture) {
#ifdef __linux__
    unsigned index = if_nametoindex(interface_name.c_str());
    if (!index) throw std::runtime_error("Unknown interface: " + interface_name);
    int fd = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, htons(ETH_P_ALL));
    if (fd < 0) throw std::runtime_error("AF_PACKET socket failed; CAP_NET_RAW or root is required");
    struct Guard { int fd; ~Guard() { close(fd); } } guard{fd};
    sockaddr_ll address{}; address.sll_family = AF_PACKET;
    address.sll_protocol = htons(ETH_P_ALL); address.sll_ifindex = static_cast<int>(index);
    if (bind(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) < 0)
        throw std::runtime_error("Cannot bind capture socket");
    std::vector<uint8_t> bytes(262144);
    while (!stopping) {
        pollfd p{fd, POLLIN, 0};
        int result = poll(&p, 1, 200);
        if (result < 0 && errno == EINTR) continue;
        if (result < 0) throw std::runtime_error("Capture poll failed");
        if (!result) continue;
        ssize_t count = recv(fd, bytes.data(), bytes.size(), MSG_TRUNC);
        if (count < 0 && errno == EINTR) continue;
        if (count < 0) throw std::runtime_error("Capture receive failed");
        if (static_cast<size_t>(count) <= bytes.size()) capture.ingest(bytes.data(), static_cast<size_t>(count), now_us());
        else ++capture.invalid;
    }
#else
    (void)interface_name; (void)capture;
    throw std::runtime_error("Live raw capture requires Linux; offline PCAP mode is available on this platform");
#endif
}
#ifdef NETGUARD_PCAP
void capture_libpcap(const std::string& interface_name, const std::string& path, Capture& capture) {
    char error[PCAP_ERRBUF_SIZE]{};
    pcap_t* handle = path.empty() ? pcap_open_live(interface_name.c_str(), 262144, 1, 200, error) :
                                  pcap_open_offline(path.c_str(), error);
    if (!handle) throw std::runtime_error(error);
    struct Guard { pcap_t* p; ~Guard() { pcap_close(p); } } guard{handle};
    if (pcap_datalink(handle) != DLT_EN10MB) throw std::runtime_error("Only Ethernet captures are supported");
    int selectable = path.empty() ? pcap_get_selectable_fd(handle) : -1;
    if (path.empty() && selectable < 0) throw std::runtime_error("Live capture requires a pollable capture descriptor");
    if (path.empty() && pcap_setnonblock(handle, 1, error) < 0) throw std::runtime_error(error);
    while (!stopping) {
        pcap_pkthdr* header = nullptr;
        const u_char* bytes = nullptr;
        int result = pcap_next_ex(handle, &header, &bytes);
        if (result == -2) break;
        if (result == -1) throw std::runtime_error(pcap_geterr(handle));
        if (result == 1) capture.ingest(bytes, header->caplen,
            uint64_t(header->ts.tv_sec) * 1000000 + static_cast<uint64_t>(header->ts.tv_usec));
        if (result == 0 && selectable >= 0) {
            pollfd p{selectable, POLLIN, 0};
            int ready = poll(&p, 1, 200);
            if (ready < 0 && errno != EINTR) throw std::runtime_error("libpcap poll failed");
        }
    }
}
#endif
}

int main(int argc, char** argv) {
    try {
        std::string interface_name, pcap, output, host = "127.0.0.1";
        unsigned port = 8000;
        double window = 10;
        for (int i = 1; i < argc; ++i) {
            std::string arg = argv[i];
            if (arg == "--help") {
                std::cout << "Usage: netguard-probe (-i INTERFACE | -r PCAP) [-o JSONL] [-H IPv4] [-p PORT] [-w SECONDS]\n";
                return 0;
            }
            if (i + 1 == argc) throw std::invalid_argument("Missing option value");
            std::string value = argv[++i];
            size_t end = 0;
            if (arg == "-i" || arg == "--interface") interface_name = value;
            else if (arg == "-r" || arg == "--pcap") pcap = value;
            else if (arg == "-o" || arg == "--out-json") output = value;
            else if (arg == "-H" || arg == "--host") host = value;
            else if (arg == "-p" || arg == "--port") {
                auto parsed = std::stoul(value, &end);
                if (end != value.size() || !parsed || parsed > 65535) throw std::invalid_argument("Invalid port");
                port = static_cast<unsigned>(parsed);
            } else if (arg == "-w" || arg == "--window") {
                window = std::stod(value, &end);
                if (end != value.size() || !std::isfinite(window) || window <= 0 || window > 86400)
                    throw std::invalid_argument("Invalid window");
            } else throw std::invalid_argument("Unknown option: " + arg);
        }
        if (pcap.empty() == interface_name.empty()) throw std::invalid_argument("Choose exactly one of --interface and --pcap");
        HttpExporter http(host, static_cast<uint16_t>(port));
        std::ofstream file;
        if (!output.empty()) {
            file.open(output, std::ios::app);
            if (!file) throw std::runtime_error("Cannot open JSONL output");
        }
        SafeQueue<ParsedPacket> queue(65536);
        FlowTable table;
        Capture capture{queue};
        std::atomic<bool> exporter_done{false}, export_failed{false};
        std::mutex timer_mutex;
        std::condition_variable timer_cv;
        std::signal(SIGINT, stop_handler); std::signal(SIGTERM, stop_handler);
        auto emit = [&](double seconds) {
            auto flows = table.flush_all();
            if (flows.empty()) return;
            auto json = FlowTable::serialize_to_json(flows, seconds);
            if (file.is_open()) {
                file << json << '\n'; file.flush();
                if (!file) { export_failed = true; std::cerr << "JSONL write failed\n"; }
            }
            if (!http.post(json)) {
                export_failed = true;
                std::cerr << "HTTP export failed; inspect JSONL output if configured\n";
            }
        };
        std::thread worker([&] { ParsedPacket p; while (queue.pop(p)) table.update(p); });
        std::thread exporter;
        auto last_export = std::chrono::steady_clock::now();
        if (pcap.empty()) exporter = std::thread([&] {
            std::unique_lock<std::mutex> lock(timer_mutex);
            while (!timer_cv.wait_for(lock, std::chrono::duration<double>(window), [&] { return exporter_done.load(); })) {
                auto now = std::chrono::steady_clock::now();
                emit(std::chrono::duration<double>(now - last_export).count());
                last_export = now;
            }
        });
        std::string capture_error;
        try {
#ifdef NETGUARD_PCAP
            capture_libpcap(interface_name, pcap, capture);
#else
            if (!pcap.empty()) read_pcap(pcap, capture);
            else capture_raw(interface_name, capture);
#endif
        } catch (const std::exception& e) { capture_error = e.what(); }
        queue.close(); worker.join();
        exporter_done = true; timer_cv.notify_all();
        if (exporter.joinable()) exporter.join();
        double seconds = pcap.empty() ? std::max(0.001, std::chrono::duration<double>(
            std::chrono::steady_clock::now() - last_export).count()) :
            (capture.first == UINT64_MAX ? 1.0 : std::max(0.001, double(capture.last - capture.first) / 1000000.0));
        // Never submit partial offline captures after a structural PCAP error.
        if (capture_error.empty() || pcap.empty()) emit(seconds);
        std::cerr << "Accepted=" << capture.accepted << " invalid=" << capture.invalid
                  << " queue_dropped=" << queue.dropped_count() << " flow_dropped=" << table.dropped_count() << '\n';
        if (!capture_error.empty()) throw std::runtime_error(capture_error);
        return export_failed || queue.dropped_count() || table.dropped_count() ? 2 : 0;
    } catch (const std::exception& e) {
        std::cerr << "Error: " << e.what() << '\n';
        return 1;
    }
}
