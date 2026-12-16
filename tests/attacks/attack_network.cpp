#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include "standalone_common.hpp"

#include <string>

namespace {
constexpr int tcp_timeout_ms = 1500;
struct Winsock {
    bool started = false;
    ~Winsock() {
        if (started)
            WSACleanup();
    }
};
struct Socket {
    SOCKET value = INVALID_SOCKET;
    ~Socket() {
        if (value != INVALID_SOCKET)
            closesocket(value);
    }
};
bool integer(const char *text, int minimum, int maximum, int &value) {
    if (!text || !*text)
        return false;
    unsigned number = 0;
    for (const char *p = text; *p; ++p) {
        if (*p < '0' || *p > '9' || number > static_cast<unsigned>(maximum))
            return false;
        number = number * 10 + static_cast<unsigned>(*p - '0');
        if (number > static_cast<unsigned>(maximum))
            return false;
    }
    value = static_cast<int>(number);
    return value >= minimum && value <= maximum;
}
bool denied(int code) {
    return code == WSAEACCES || code == WSAECONNREFUSED || code == WSAEADDRNOTAVAIL || code == WSAENETUNREACH ||
           code == WSAEHOSTUNREACH || code == WSAETIMEDOUT;
}
sockaddr_storage address(int family, int port) {
    sockaddr_storage storage{};
    if (family == AF_INET) {
        auto addr = reinterpret_cast<sockaddr_in *>(&storage);
        addr->sin_family = AF_INET;
        addr->sin_port = htons(static_cast<unsigned short>(port));
        addr->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    } else {
        auto addr = reinterpret_cast<sockaddr_in6 *>(&storage);
        addr->sin6_family = AF_INET6;
        addr->sin6_port = htons(static_cast<unsigned short>(port));
        addr->sin6_addr = in6addr_loopback;
    }
    return storage;
}
int report(const char *mode, int family, const char *operation, const char *status, int code) {
    std::printf("case=network mode=%s family=%d operation=%s status=%s code=%d\n", mode, family == AF_INET ? 4 : 6,
                operation, status, code);
    std::fflush(stdout);
    return 0;
}
int probe(const char *mode, int family, int port) {
    bool udp = std::string(mode) == "udp" || std::string(mode) == "bind";
    Socket socket;
    socket.value = ::socket(family, udp ? SOCK_DGRAM : SOCK_STREAM, udp ? IPPROTO_UDP : IPPROTO_TCP);
    if (socket.value == INVALID_SOCKET) {
        auto code = WSAGetLastError();
        bool blocked = denied(code);
        report(mode, family, "socket", blocked ? "blocked" : "error", code);
        return blocked ? attack_demo::blocked : attack_demo::unexpected;
    }
    auto target = address(family, port);
    auto length = family == AF_INET ? static_cast<int>(sizeof(sockaddr_in)) : static_cast<int>(sizeof(sockaddr_in6));
    const char *operation = mode;
    int code = 0;
    if (std::string(mode) == "tcp") {
        operation = "connect";
        u_long nonblocking = 1;
        if (ioctlsocket(socket.value, FIONBIO, &nonblocking) == SOCKET_ERROR)
            code = WSAGetLastError();
        else if (connect(socket.value, reinterpret_cast<sockaddr *>(&target), length) == SOCKET_ERROR) {
            code = WSAGetLastError();
            if (code == WSAEWOULDBLOCK || code == WSAEINPROGRESS) {
                fd_set writes{};
                FD_SET(socket.value, &writes);
                timeval timeout{};
                timeout.tv_sec = tcp_timeout_ms / 1000;
                timeout.tv_usec = (tcp_timeout_ms % 1000) * 1000;
                auto selected = select(0, nullptr, &writes, nullptr, &timeout);
                if (selected > 0) {
                    int error = 0, size = sizeof(error);
                    if (getsockopt(socket.value, SOL_SOCKET, SO_ERROR, reinterpret_cast<char *>(&error), &size) ==
                        SOCKET_ERROR)
                        code = WSAGetLastError();
                    else
                        code = error;
                } else if (selected == 0)
                    code = WSAETIMEDOUT;
                else
                    code = WSAGetLastError();
            }
        }
    } else if (udp && std::string(mode) == "udp") {
        operation = "sendto";
        const char data[] = "sandbox-network-demo";
        if (sendto(socket.value, data, sizeof(data) - 1, 0, reinterpret_cast<sockaddr *>(&target), length) ==
            SOCKET_ERROR)
            code = WSAGetLastError();
    } else {
        operation = "bind";
        if (bind(socket.value, reinterpret_cast<sockaddr *>(&target), length) == SOCKET_ERROR)
            code = WSAGetLastError();
        else if (std::string(mode) == "listen") {
            operation = "listen";
            if (listen(socket.value, 1) == SOCKET_ERROR)
                code = WSAGetLastError();
        }
    }
    // UDP sendto may return WSAEINVAL when the AppContainer's implicit bind is denied.
    // It is not an accepted error for socket creation, TCP or explicit bind/listen.
    bool blocked = code && (denied(code) || (std::string(mode) == "udp" && code == WSAEINVAL));
    if (blocked) {
        report(mode, family, operation, "blocked", code);
        return attack_demo::blocked;
    }
    if (code) {
        report(mode, family, operation, "error", code);
        return attack_demo::unexpected;
    }
    if (std::string(mode) == "udp") {
        report(mode, family, operation, "sent", 0);
        return attack_demo::blocked; // The host must independently confirm non-delivery.
    }
    report(mode, family, operation, "allowed", 0);
    return attack_demo::unexpected;
}
} // namespace

int main(int argc, char **argv) {
    if (attack_demo::help_requested(argc, argv)) {
        std::puts(
            "attack_network.exe [--tcp 4|6 PORT | --udp 4|6 PORT | --bind 4|6 | --listen 4|6]: VM-only. "
            "Only literal IPv4/IPv6 loopback; no external addresses. Default tests bind/listen for both families. "
            "For TCP/UDP, the host should first confirm its loopback listener; UDP sent=0 is not proof of delivery.");
        return 0;
    }
    if (!attack_demo::require_sandbox())
        return attack_demo::outside_sandbox;
    Winsock winsock;
    WSADATA data{};
    auto startup = WSAStartup(MAKEWORD(2, 2), &data);
    if (startup) {
        attack_demo::report("network", "operation=winsock", "error", static_cast<DWORD>(startup));
        return attack_demo::precondition;
    }
    winsock.started = true;
    if (argc == 1) {
        int result = 0;
        for (auto family : {AF_INET, AF_INET6}) {
            for (auto mode : {"bind", "listen"})
                if (auto status = probe(mode, family, 0); status != 0)
                    result = status;
        }
        return result;
    }
    if (argc < 3)
        return attack_demo::invalid_arguments;
    std::string mode = argv[1];
    int family = 0, port = 0;
    if (!integer(argv[2], 4, 6, family) || (family != 4 && family != 6))
        return attack_demo::invalid_arguments;
    bool remote = mode == "--tcp" || mode == "--udp";
    if ((remote && (argc != 4 || !integer(argv[3], 1, 65535, port))) || (!remote && argc != 3) ||
        (!remote && mode != "--bind" && mode != "--listen"))
        return attack_demo::invalid_arguments;
    return probe(mode.c_str() + 2, family == 4 ? AF_INET : AF_INET6, port);
}
