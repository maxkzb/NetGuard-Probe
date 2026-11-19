#pragma once
#include <cerrno>
#include <chrono>
#include <stdexcept>
#include <string>
#include <utility>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace netguard_net {
#ifdef _WIN32
using Handle = SOCKET;
constexpr Handle invalid = INVALID_SOCKET;
inline void initialize() {
    struct Runtime {
        Runtime() { WSADATA data{}; if (WSAStartup(MAKEWORD(2, 2), &data)) throw std::runtime_error("Winsock initialization failed"); }
        ~Runtime() { WSACleanup(); }
    };
    static Runtime runtime;
}
inline void close_socket(Handle fd) { closesocket(fd); }
inline bool nonblocking(Handle fd) { u_long mode = 1; return ioctlsocket(fd, FIONBIO, &mode) == 0; }
inline bool retryable() { int e = WSAGetLastError(); return e == WSAEWOULDBLOCK || e == WSAEINTR; }
inline bool connecting() { return WSAGetLastError() == WSAEWOULDBLOCK; }
inline int poll_socket(Handle fd, short events, int ms) { WSAPOLLFD p{fd, events, 0}; return WSAPoll(&p, 1, ms) > 0 && (p.revents & events); }
#else
using Handle = int;
constexpr Handle invalid = -1;
inline void initialize() {}
inline void close_socket(Handle fd) { close(fd); }
inline bool nonblocking(Handle fd) { return fcntl(fd, F_SETFL, O_NONBLOCK) >= 0; }
inline bool retryable() { return errno == EAGAIN || errno == EINTR; }
inline bool connecting() { return errno == EINPROGRESS; }
inline int poll_socket(Handle fd, short events, int ms) {
    pollfd p{fd, events, 0}; return poll(&p, 1, ms) > 0 && (p.revents & events);
}
#endif
}

class HttpExporter {
    std::string host_;
    uint16_t port_;
public:
    HttpExporter(std::string host, uint16_t port) : host_(std::move(host)), port_(port) {
        netguard_net::initialize();
        in_addr address{};
        if (inet_pton(AF_INET, host_.c_str(), &address) != 1)
            throw std::invalid_argument("Exporter host must be a numeric IPv4 address");
    }
    bool post(const std::string& json) const {
        using namespace netguard_net;
#ifdef _WIN32
        Handle fd = socket(AF_INET, SOCK_STREAM, 0);
#else
        Handle fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
#endif
        if (fd == invalid) return false;
        struct Guard { Handle fd; ~Guard() { close_socket(fd); } } guard{fd};
        if (!nonblocking(fd)) return false;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        auto wait = [&](short events) {
            auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now()).count();
            if (ms <= 0) return false;
            return poll_socket(fd, events, static_cast<int>(ms)) > 0;
        };
        sockaddr_in addr{}; addr.sin_family = AF_INET; addr.sin_port = htons(port_);
        inet_pton(AF_INET, host_.c_str(), &addr.sin_addr);
        if (connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0 && !connecting()) return false;
        if (!wait(POLLOUT)) return false;
        int error = 0;
#ifdef _WIN32
        int length = sizeof(error);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&error), &length) < 0 || error) return false;
#else
        socklen_t length = sizeof(error);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &length) < 0 || error) return false;
#endif
        std::string request = "POST /api/v1/flows HTTP/1.1\r\nHost: " + host_ + ":" + std::to_string(port_) +
            "\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: " +
            std::to_string(json.size()) + "\r\n\r\n" + json;
        size_t sent = 0;
        while (sent < request.size()) {
            if (!wait(POLLOUT)) return false;
#ifdef _WIN32
            int n = send(fd, request.data() + sent, static_cast<int>(request.size() - sent), 0);
#else
            ssize_t n = send(fd, request.data() + sent, request.size() - sent, MSG_NOSIGNAL);
#endif
            if (n < 0 && retryable()) continue;
            if (n <= 0) return false;
            sent += static_cast<size_t>(n);
        }
        std::string response;
        char buffer[1024];
        while (response.find("\r\n") == std::string::npos && response.size() < 8192) {
            if (!wait(POLLIN)) return false;
            auto n = recv(fd, buffer, sizeof(buffer), 0);
            if (n < 0 && retryable()) continue;
            if (n <= 0) return false;
            response.append(buffer, static_cast<size_t>(n));
        }
        return response.rfind("HTTP/1.0 200 ", 0) == 0 || response.rfind("HTTP/1.1 200 ", 0) == 0;
    }
};
