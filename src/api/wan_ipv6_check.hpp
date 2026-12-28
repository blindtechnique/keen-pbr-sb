#pragma once

#include <arpa/inet.h>
#include <net/if.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <algorithm>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <string>
#include <nlohmann/json.hpp>
#include "../dns/dns_wire.hpp"
#include "../http/http_transport.hpp"

namespace keen_pbr3::wan_ipv6 {

inline bool eligible_address(const std::string& value) {
    if (value.find('\0') != std::string::npos) return false;
    const auto slash = value.find('/');
    if (slash != std::string::npos) {
        unsigned prefix{};
        const auto end = value.data() + value.size();
        const auto parsed = std::from_chars(value.data() + slash + 1, end, prefix);
        if (parsed.ec != std::errc{} || parsed.ptr != end || prefix > 128) return false;
    }
    in6_addr ip{};
    if (inet_pton(AF_INET6, value.substr(0, slash).c_str(), &ip) != 1) return false;
    const auto& a = ip.s6_addr;
    return (a[0] & 0xe0) == 0x20 &&
           !(a[0] == 0x20 && a[1] == 1 && a[2] == 0x0d && a[3] == 0xb8) &&
           !(a[0] == 0x3f && a[1] == 0xff && (a[2] & 0xf0) == 0);
}

inline bool valid_interface(const std::string& name) {
    return !name.empty() && name.size() < IFNAMSIZ && name != "lo" &&
           name.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-") ==
               std::string::npos;
}

inline const char* outcome(int error) {
    switch (error) {
        case 0: return "connected";
        case ETIMEDOUT: return "timeout";
        case ENETUNREACH: case EHOSTUNREACH: case ENETDOWN:
        case EADDRNOTAVAIL: return "unreachable";
        case ECONNREFUSED: return "refused";
        case EAFNOSUPPORT: case EPROTONOSUPPORT: return "unsupported";
        default: return "failed";
    }
}

// No name resolution, redirects, request payload, shell or unbound retry.
inline const char* tcp443(const std::string& device, const char* address) {
    if (!valid_interface(device)) return "bind_failed";
    struct Socket {
        int fd;
        ~Socket() { if (fd >= 0) ::close(fd); }
    } sock{::socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_TCP)};
    if (sock.fd < 0) return outcome(errno);
    if (::setsockopt(sock.fd, SOL_SOCKET, SO_BINDTODEVICE, device.c_str(),
                     static_cast<socklen_t>(device.size()+1)) != 0) return "bind_failed";
    sockaddr_in6 remote{};
    remote.sin6_family = AF_INET6;
    remote.sin6_port = htons(443);
    if (inet_pton(AF_INET6, address, &remote.sin6_addr) != 1) return "failed";
    if (::connect(sock.fd, reinterpret_cast<sockaddr*>(&remote), sizeof(remote)) == 0) return "connected";
    if (errno != EINPROGRESS) return outcome(errno);
    pollfd ready{sock.fd, POLLOUT, 0};
    const int count = ::poll(&ready, 1, 1500);
    if (count < 0 || (ready.revents & POLLNVAL)) return "failed";
    if (!count) return "timeout";
    int error = 0;
    socklen_t length = sizeof(error);
    if (::getsockopt(sock.fd, SOL_SOCKET, SO_ERROR, &error, &length)) return "failed";
    return (error == 0 && !(ready.revents & POLLOUT)) ? "failed" : outcome(error);
}

template<class Probe>
nlohmann::json check(const std::string& device, Probe probe) {
    using namespace std::chrono;
    auto attempts = nlohmann::json::array();
    for (const auto* address : {"2606:4700:4700::1111", "2001:4860:4860::8888"}) {
        const auto start = steady_clock::now();
        const std::string result = probe(device, address);
        const auto elapsed = duration_cast<milliseconds>(steady_clock::now()-start).count();
        attempts.push_back({{"address", address}, {"result", result}, {"elapsed_ms", elapsed}});
        if (result == "bind_failed" || result == "unsupported") break;
    }
    return {{"interface_name", device}, {"attempts", attempts}};
}

// Opt-in only. Do not query the user's domains or the configured resolver.
// The same fixed AAAA question is sent by HTTPS over TCP and by HTTP/3.
inline nlohmann::json extended(const std::string& device, HttpTransport& transport, bool http3) {
    using namespace std::chrono;
    auto attempts = nlohmann::json::array();
    for (const bool quic : {false, true}) {
        const auto start = steady_clock::now();
        const std::string host = quic ? "dns.google" : "cloudflare-dns.com";
        const std::string address = quic ? "2001:4860:4860::8888" : "2606:4700:4700::1111";
        nlohmann::json row{{"address", address}, {"protocol", quic ? "http3" : "doh"},
                           {"result", "failed"}};
        if (!valid_interface(device)) row["result"] = "bind_failed";
        else if (quic && !http3) row["result"] = "unsupported";
        else try {
            HttpTransportRequest request;
            request.url = "https://" + host + "/dns-query?dns=AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAAcAAE";
            request.bind_interface = device;
            request.resolve_entries = {host + ":443:[" + address + "]"};
            request.destination_filter = [address](const std::string& actual) {
                in6_addr a{}, b{};
                return inet_pton(AF_INET6, actual.c_str(), &a) == 1 &&
                       inet_pton(AF_INET6, address.c_str(), &b) == 1 && IN6_ARE_ADDR_EQUAL(&a, &b);
            };
            request.headers = {"Accept: application/dns-message"};
            request.timeout_ms = 2200;
            request.max_response_size = 4096;
            request.max_header_size = 16384;
            request.follow_redirects = false;
            request.https_only = true;
            request.http3_only = quic;
            const auto response = transport.perform(request);
            if (response.primary_ip && request.destination_filter(*response.primary_ip)) {
                row["tls"] = true;
                dns_wire::ParsedResponse answer;
                const auto& body = response.body;
                const bool valid = response.status_code == 200 &&
                    dns_wire::parse_response({reinterpret_cast<const uint8_t*>(body.data()), body.size()}, answer) &&
                    answer.id == 0 && !answer.truncated && answer.rcode == 0 &&
                    answer.qname == "example.com" && answer.qtype == 28 && answer.qclass == 1 &&
                    std::any_of(answer.addresses.begin(), answer.addresses.end(),
                                [](const auto& a) { return a.family == 6; });
                row["dns"] = valid;
                if (valid) row["result"] = "connected";
            }
        } catch (const HttpTransportBindError&) {
            row["result"] = "bind_failed";
        } catch (const HttpTransportError& error) {
            if (error.reason() == HttpTransportError::Reason::timeout) row["result"] = "timeout";
            if (error.reason() == HttpTransportError::Reason::tls) row["tls"] = false;
        }
        row["elapsed_ms"] = duration_cast<milliseconds>(steady_clock::now() - start).count();
        attempts.push_back(std::move(row));
        if (attempts.back()["result"] == "bind_failed") break;
    }
    return {{"interface_name", device}, {"attempts", attempts}};
}
} // namespace keen_pbr3::wan_ipv6
