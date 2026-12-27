#include "conntrack_event_monitor.hpp"

#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nfnetlink_conntrack.h>
#include <linux/netlink.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <arpa/inet.h>
#include <string_view>
#include <stdexcept>

namespace keen_pbr3 {

namespace {

constexpr std::size_t receive_buffer_size = 64U * 1024U;

std::string_view attr(std::string_view bytes, unsigned type) {
    while (bytes.size() >= sizeof(nlattr)) {
        nlattr a{};
        std::memcpy(&a, bytes.data(), sizeof(a));
        if (a.nla_len < sizeof(a) || a.nla_len > bytes.size()) break;
        if ((a.nla_type & NLA_TYPE_MASK) == type)
            return bytes.substr(sizeof(a), a.nla_len - sizeof(a));
        if (NLA_ALIGN(a.nla_len) > bytes.size()) break;
        bytes.remove_prefix(NLA_ALIGN(a.nla_len));
    }
    return {};
}

std::uint64_t big_endian(std::string_view value) {
    std::uint64_t n = 0;
    for (unsigned char c : value) n = (n << 8U) | c;
    return n;
}

void record_flow(FlowInterval& out, bool start, std::string_view data) {
    if (data.size() < sizeof(nfgenmsg)) { out.partial = true; return; }
    const auto family = static_cast<unsigned char>(data.front());
    if (family != AF_INET && family != AF_INET6) return;
    data.remove_prefix(sizeof(nfgenmsg));
    const auto tuple = attr(data, CTA_TUPLE_ORIG);
    const auto proto = attr(tuple, CTA_TUPLE_PROTO);
    const auto number = attr(proto, CTA_PROTO_NUM);
    if (number.size() != 1 || (number[0] != IPPROTO_TCP && number[0] != IPPROTO_UDP)) return;
    const auto ip = attr(tuple, CTA_TUPLE_IP);
    const bool v4 = family == AF_INET;
    const auto source = attr(ip, v4 ? CTA_IP_V4_SRC : CTA_IP_V6_SRC);
    const auto dest = attr(ip, v4 ? CTA_IP_V4_DST : CTA_IP_V6_DST);
    const auto sport = attr(proto, CTA_PROTO_SRC_PORT);
    const auto dport = attr(proto, CTA_PROTO_DST_PORT);
    char src[INET6_ADDRSTRLEN]{}, dst[INET6_ADDRSTRLEN]{};
    if (source.size() != (v4 ? 4u : 16u) || dest.size() != source.size() ||
        sport.size() != 2 || dport.size() != 2 ||
        !inet_ntop(family, source.data(), src, sizeof(src)) ||
        !inet_ntop(family, dest.data(), dst, sizeof(dst))) {
        out.partial = true;
        return;
    }
    auto key = std::string(number[0] == IPPROTO_TCP ? "tcp|" : "udp|") + src + '|' +
               std::to_string(big_endian(sport)) + '|' + dst + '|' + std::to_string(big_endian(dport));
    if (start) {
        if (out.started.size() >= out.limit) out.partial = true;
        else out.started.emplace(std::move(key));
        return;
    }
    const auto tx = attr(attr(data, CTA_COUNTERS_ORIG), CTA_COUNTERS_BYTES);
    const auto rx = attr(attr(data, CTA_COUNTERS_REPLY), CTA_COUNTERS_BYTES);
    if (tx.size() != 8 || rx.size() != 8 || out.closed.size() >= out.limit ||
        !out.closed.emplace(std::move(key), FlowInterval::Closed{src, big_endian(tx), big_endian(rx)}).second)
        out.partial = true;
}

std::string system_error(const char* operation) {
    return std::string(operation) + ": " + std::strerror(errno);
}

} // namespace

std::uint32_t conntrack_multicast_groups() noexcept {
    return (1U << (NFNLGRP_CONNTRACK_NEW - 1U)) |
           (1U << (NFNLGRP_CONNTRACK_UPDATE - 1U)) |
           (1U << (NFNLGRP_CONNTRACK_DESTROY - 1U));
}

static std::uint64_t parse_messages(const void* data, std::size_t size, FlowInterval* interval) {
    if (data == nullptr || size < sizeof(nlmsghdr)) return 0;

    std::uint64_t count = 0;
    auto remaining = static_cast<int>(size);
    for (auto* header =
             reinterpret_cast<const nlmsghdr*>(data);
         NLMSG_OK(header, remaining);
         header = NLMSG_NEXT(header, remaining)) {
        if (interval && (header->nlmsg_type == NLMSG_ERROR || header->nlmsg_type == NLMSG_OVERRUN))
            interval->partial = true;
        if (header->nlmsg_type == NLMSG_ERROR ||
            header->nlmsg_type == NLMSG_DONE) {
            continue;
        }
        if (NFNL_SUBSYS_ID(header->nlmsg_type) != NFNL_SUBSYS_CTNETLINK) {
            continue;
        }
        const auto message_type = NFNL_MSG_TYPE(header->nlmsg_type);
        if (message_type == IPCTNL_MSG_CT_NEW ||
            message_type == IPCTNL_MSG_CT_DELETE) {
            ++count;
            if (interval && (message_type == IPCTNL_MSG_CT_DELETE ||
                             (header->nlmsg_flags & NLM_F_CREATE))) {
                record_flow(*interval, message_type == IPCTNL_MSG_CT_NEW,
                            {reinterpret_cast<const char*>(header) + NLMSG_HDRLEN,
                             header->nlmsg_len - NLMSG_HDRLEN});
            }
        }
    }
    if (interval && remaining > 0) interval->partial = true;
    return count;
}

std::uint64_t count_conntrack_messages(const void* data, std::size_t size) noexcept {
    return parse_messages(data, size, nullptr);
}

std::uint64_t FlowInterval::ingest(const void* data, std::size_t size) {
    return parse_messages(data, size, this);
}

ConntrackEventMonitor::ConntrackEventMonitor() {
    fd_ = socket(AF_NETLINK, SOCK_RAW, NETLINK_NETFILTER);
    if (fd_ < 0) {
        error_ = system_error("socket(NETLINK_NETFILTER) failed");
        return;
    }

    const int flags = fcntl(fd_, F_GETFL, 0);
    if (flags < 0 || fcntl(fd_, F_SETFL, flags | O_NONBLOCK) < 0 ||
        fcntl(fd_, F_SETFD, FD_CLOEXEC) < 0) {
        error_ = system_error("setting conntrack socket flags failed");
        close(fd_);
        fd_ = -1;
        return;
    }

    int receive_buffer = static_cast<int>(receive_buffer_size);
    (void)setsockopt(fd_,
                     SOL_SOCKET,
                     SO_RCVBUF,
                     &receive_buffer,
                     sizeof(receive_buffer));

    sockaddr_nl address{};
    address.nl_family = AF_NETLINK;
    address.nl_groups = conntrack_multicast_groups();
    if (bind(fd_,
             reinterpret_cast<const sockaddr*>(&address),
             sizeof(address)) < 0) {
        error_ = system_error("binding conntrack multicast groups failed");
        close(fd_);
        fd_ = -1;
    }
}

ConntrackEventMonitor::~ConntrackEventMonitor() {
    if (fd_ >= 0) close(fd_);
}

bool ConntrackEventMonitor::available() const noexcept {
    return fd_ >= 0;
}

int ConntrackEventMonitor::fd() const noexcept {
    return fd_;
}

const std::string& ConntrackEventMonitor::error() const noexcept {
    return error_;
}

std::uint64_t ConntrackEventMonitor::drain() {
    if (fd_ < 0) return 0;

    alignas(nlmsghdr) std::array<std::byte, receive_buffer_size> buffer{};
    std::uint64_t count = 0;
    while (true) {
        sockaddr_nl sender{};
        socklen_t len = sizeof(sender);
        const auto received = recvfrom(fd_, buffer.data(), buffer.size(), MSG_DONTWAIT | MSG_TRUNC,
                                       reinterpret_cast<sockaddr*>(&sender), &len);
        if (received > 0) {
            if (len != sizeof(sender) || sender.nl_pid != 0) continue;
            if (static_cast<std::size_t>(received) > buffer.size()) { interval_.partial = true; continue; }
            count += interval_.ingest(
                buffer.data(),
                static_cast<std::size_t>(received));
            continue;
        }
        if (received == 0 || errno == EAGAIN || errno == EWOULDBLOCK) {
            break;
        }
        if (errno == EINTR) continue;
        throw std::runtime_error(system_error(
            "reading conntrack netlink events failed"));
    }
    return count;
}

} // namespace keen_pbr3
