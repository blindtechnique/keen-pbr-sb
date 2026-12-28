#include <doctest/doctest.h>

#include "connections/conntrack_event_monitor.hpp"

#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nfnetlink_conntrack.h>
#include <linux/netlink.h>

#include <array>
#include <arpa/inet.h>
#include <cstring>

using namespace keen_pbr3;

TEST_CASE("conntrack interval matches new and destroy and requires both byte counters") {
    const auto attr = [](unsigned type, const std::string& value) {
        nlattr a{};
        a.nla_type = type;
        a.nla_len = sizeof(a) + value.size();
        auto out = std::string(reinterpret_cast<const char*>(&a), sizeof(a)) + value;
        out.resize(NLA_ALIGN(a.nla_len));
        return out;
    };
    const auto ip = attr(CTA_IP_V4_SRC, {10,0,0,2}) + attr(CTA_IP_V4_DST, {1,1,1,1});
    const auto proto = attr(CTA_PROTO_NUM, {17}) + attr(CTA_PROTO_SRC_PORT, {4,0}) +
                       attr(CTA_PROTO_DST_PORT, {0,53});
    const auto tuple = attr(CTA_TUPLE_ORIG, attr(CTA_TUPLE_IP, ip) + attr(CTA_TUPLE_PROTO, proto));
    const auto orig = attr(CTA_COUNTERS_ORIG, attr(CTA_COUNTERS_BYTES, {0,0,0,1,0,0,0,9}));
    const auto reply = attr(CTA_COUNTERS_REPLY, attr(CTA_COUNTERS_BYTES, {0,0,0,0,0,0,1,7}));
    FlowInterval events;
    const auto inject = [&](bool start, const std::string& bytes) {
        nlmsghdr h{};
        nfgenmsg g{};
        g.nfgen_family = AF_INET;
        h.nlmsg_type = (NFNL_SUBSYS_CTNETLINK << 8U) | (start ? IPCTNL_MSG_CT_NEW : IPCTNL_MSG_CT_DELETE);
        h.nlmsg_flags = start ? NLM_F_CREATE : 0;
        h.nlmsg_len = sizeof(h) + sizeof(g) + bytes.size();
        alignas(nlmsghdr) std::array<char, 512> buf{};
        std::memcpy(buf.data(), &h, sizeof(h));
        std::memcpy(buf.data()+sizeof(h), &g, sizeof(g));
        std::memcpy(buf.data()+sizeof(h)+sizeof(g), bytes.data(), bytes.size());
        CHECK(events.ingest(buf.data(), h.nlmsg_len) == 1);
    };
    inject(true, tuple);
    inject(false, tuple + orig + reply);
    const std::string key = "udp|10.0.0.2|1024|1.1.1.1|53";
    REQUIRE(events.started.count(key) == 1);
    CHECK(events.closed.at(key).sent == 4294967305ULL);
    CHECK(events.closed.at(key).received == 263);
    CHECK_FALSE(events.partial);
    events = {};
    inject(false, tuple + orig);
    CHECK(events.partial);
    CHECK(events.closed.empty());
}

TEST_CASE("conntrack monitor subscribes to lifecycle multicast groups") {
    const auto groups = conntrack_multicast_groups();
    CHECK((groups & (1U << (NFNLGRP_CONNTRACK_NEW - 1U))) != 0);
    CHECK((groups & (1U << (NFNLGRP_CONNTRACK_UPDATE - 1U))) != 0);
    CHECK((groups & (1U << (NFNLGRP_CONNTRACK_DESTROY - 1U))) != 0);
}

TEST_CASE("conntrack monitor counts only conntrack lifecycle messages") {
    std::array<nlmsghdr, 4> messages{};
    for (auto& message : messages) {
        message.nlmsg_len = sizeof(nlmsghdr);
    }
    messages[0].nlmsg_type =
        (NFNL_SUBSYS_CTNETLINK << 8U) | IPCTNL_MSG_CT_NEW;
    messages[1].nlmsg_type =
        (NFNL_SUBSYS_CTNETLINK << 8U) | IPCTNL_MSG_CT_DELETE;
    messages[2].nlmsg_type =
        (NFNL_SUBSYS_CTNETLINK_EXP << 8U) | IPCTNL_MSG_CT_NEW;
    messages[3].nlmsg_type = NLMSG_DONE;

    CHECK(count_conntrack_messages(messages.data(),
                                  sizeof(messages)) == 2);
    CHECK(count_conntrack_messages(nullptr, 0) == 0);
}
