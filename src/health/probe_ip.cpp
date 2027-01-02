#include "probe_ip.hpp"
#include "probe_candidates.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <ctime>
#include <fcntl.h>
#include <ifaddrs.h>
#include <map>
#include <sstream>
#include <sys/stat.h>
#include <tuple>
#include <unistd.h>

namespace keen_pbr3 {
namespace {
constexpr std::uint64_t kMinute = 60000;
constexpr std::size_t kMaxRows = 16;

std::string canonical(const std::string& ip) {
    unsigned char bytes[16]{};
    char text[INET6_ADDRSTRLEN]{};
    if (ip.find('\0') != std::string::npos) return {};
    const int family = ip.find(':') == std::string::npos ? AF_INET : AF_INET6;
    if (inet_pton(family, ip.c_str(), bytes) != 1 ||
        !inet_ntop(family, bytes, text, sizeof(text))) return {};
    return text;
}

bool client_ip(const std::string& ip) {
    unsigned char b[16]{};
    if (inet_pton(AF_INET, ip.c_str(), b) == 1) {
        return b[0] == 10 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) ||
               (b[0] == 192 && b[1] == 168);
    }
    return inet_pton(AF_INET6, ip.c_str(), b) == 1 &&
           ((b[0] & 0xfe) == 0xfc || public_probe_ip(ip));
}
} // namespace

bool public_probe_ip(const std::string& ip) {
    if (ip.empty() || canonical(ip) != ip) return false;
    unsigned char b[16]{};
    if (inet_pton(AF_INET, ip.c_str(), b) == 1) {
        if (b[0] == 0 || b[0] == 10 || b[0] == 127 || b[0] >= 224) return false;
        if (b[0] == 100 && (b[1] & 192) == 64) return false;
        if (b[0] == 169 && b[1] == 254) return false;
        if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return false;
        if (b[0] == 192 && (b[1] == 0 || b[1] == 168 ||
            (b[1] == 88 && b[2] == 99))) return false;
        if (b[0] == 198 && (b[1] == 18 || b[1] == 19 ||
            (b[1] == 51 && b[2] == 100))) return false;
        return !(b[0] == 203 && b[1] == 0 && b[2] == 113);
    }
    if (inet_pton(AF_INET6, ip.c_str(), b) != 1 || (b[0] & 0xe0) != 0x20) return false;
    if (b[0] == 0x20 && b[1] == 1 &&
        (b[2] < 2 || (b[2] == 0xd && b[3] == 0xb8))) return false;
    return !(b[0] == 0x20 && b[1] == 2) && !(b[0] == 0x3f && (b[1] & 0xf0) == 0xf0);
}

std::optional<IpProbeTarget> observed_https_target(
        const std::vector<std::string>& lines, std::istream& flows, std::uint64_t now_ms) {
    // At most one bounded table read per pass. Do not retain local client data.
    using Key = std::pair<std::string, std::string>;
    std::map<Key, IpProbeTarget> clients;
    for (auto it = lines.rbegin(); it != lines.rend() && clients.size() < 32; ++it) {
        NfqwsLogEvent event;
        if (!parse_nfqws_log_line(*it, event) ||
            (event.evidence != NfqwsEvidence::retransmissions &&
             event.evidence != NfqwsEvidence::incoming_reset)) continue;
        if (event.host.find_first_not_of("0123456789.") == std::string::npos ||
            event.host.find("..") != std::string::npos) continue;
        std::tm when{};
        when.tm_isdst = -1;
        const auto* suffix = strptime(it->c_str(), "%d.%m.%Y %H:%M:%S", &when);
        if (!suffix || std::string(suffix).substr(0, 3) != " : ") continue;
        const auto timestamp = std::mktime(&when);
        if (timestamp <= 0) continue;
        const auto at = static_cast<std::uint64_t>(timestamp) * 1000;
        if (at > now_ms || now_ms - at > 90000) continue;
        const auto pos = it->find(" : client ");
        if (pos == std::string::npos) continue;
        const auto end = it->find(" : proto tls : ", pos + 10);
        if (end == std::string::npos) continue;
        auto pair = it->substr(pos + 10, end - pos - 10);
        const auto colon = pair.rfind(':');
        if (colon == std::string::npos) continue;
        const auto port = pair.substr(colon + 1);
        auto client = pair.substr(0, colon);
        if (client.size() > 2 && client.front() == '[' && client.back() == ']')
            client = client.substr(1, client.size() - 2);
        client = canonical(client);
        if (!client_ip(client) || port.empty() || port.size() > 5 ||
            port.find_first_not_of("0123456789") != std::string::npos) continue;
        auto [row, inserted] = clients.emplace(Key{client, port}, IpProbeTarget{event.host, {}});
        if (!inserted && row->second.host != event.host) row->second.host.clear();
    }
    if (clients.empty()) return std::nullopt;
    std::string line;
    std::size_t bytes = 0;
    while (std::getline(flows, line)) {
        bytes += line.size() + 1;
        if (bytes > 2U * 1024U * 1024U || line.size() > 4096) return std::nullopt;
        if (line.find(" tcp ") == std::string::npos) continue;
        std::istringstream input(line);
        std::string word, source, dest, sport, dport;
        while (input >> word) {
            if (word.rfind("src=", 0) == 0) {
                if (!source.empty()) break; // reply tuple
                source = word.substr(4);
            } else if (word.rfind("dst=", 0) == 0) dest = word.substr(4);
            else if (word.rfind("sport=", 0) == 0) sport = word.substr(6);
            else if (word.rfind("dport=", 0) == 0) dport = word.substr(6);
        }
        if (dport != "443") continue;
        const auto found = clients.find({canonical(source), sport});
        if (found == clients.end()) continue;
        auto& target = found->second;
        dest = canonical(dest);
        if (!target.address.empty() || !public_probe_ip(dest)) target.host.clear();
        target.address = dest;
    }
    if (!flows.eof() || flows.bad()) return std::nullopt;
    for (const auto& pair : clients) {
        const auto& t = pair.second;
        if (!t.host.empty() && !t.address.empty()) return t;
    }
    return std::nullopt;
}

std::vector<IpProbeTarget> observed_video_targets(
        const nlohmann::json& rows, std::uint64_t now_ms) {
    // The observer records original TCP/443 tuples. Never project a QUIC
    // failure onto HTTPS, or combine partial attempts from different clients.
    using Key = std::tuple<std::string, std::string, std::string>;
    struct Evidence {
        std::int64_t recovered{}, failure{};
        std::map<int, std::int64_t> silent;
    };
    std::map<Key, Evidence> groups;
    const auto now = static_cast<std::int64_t>(now_ms / 1000);
    if (!rows.is_array() || rows.size() > 128) return {};
    for (const auto& row : rows) {
        const auto seen = row.at("seen").get<std::int64_t>();
        const auto sample = row.at("sample").get<std::int64_t>();
        if (row.at("protocol") != "tcp" || !sample || seen > now || now - sample > 120) continue;
        const auto& client = row.at("client").get_ref<const std::string&>();
        const auto& ip = row.at("server").get_ref<const std::string&>();
        const auto& host = row.at("hostname").get_ref<const std::string&>();
        if (!client_ip(client) || !public_probe_ip(ip)) continue;
        auto& evidence = groups[{client, ip, host}];
        const auto& reason = row.at("reason");
        const auto growth = row.at("bytes").get<std::int64_t>() - row.at("base").get<std::int64_t>();
        if (reason == "growth" || growth >= 32768 || row.at("first32") >= 0) {
            evidence.recovered = std::max(evidence.recovered, sample);
        } else if ((reason == "tls_timeout" && row.at("retries") >= 2 && growth < 2048) ||
                   ((reason == "no_rx" || reason == "small_replies" || reason == "stalled") &&
                    row.at("packets") >= 2)) {
            evidence.failure = std::max(evidence.failure, sample);
        } else if ((reason == "unknown" || reason == "retry_series") &&
                   growth == 0 && row.at("retries") >= 1 &&
                   row.at("bytes") < 2048 && sample > row.at("started").get<std::int64_t>()) {
            // Parallel sockets on one variant are not independent retries.
            auto& last = evidence.silent[row.at("variant").get<int>()];
            last = std::max(last, sample);
        }
    }
    std::vector<IpProbeTarget> result;
    for (const auto& [key, evidence] : groups) {
        const auto repeated = std::count_if(evidence.silent.begin(), evidence.silent.end(),
            [&](const auto& slot) { return slot.second > evidence.recovered; });
        if (evidence.failure <= evidence.recovered && repeated < 2) continue;
        const auto& address = std::get<1>(key);
        if (std::none_of(result.begin(), result.end(), [&](const auto& t) { return t.address == address; }))
            result.push_back({std::get<2>(key), address});
        if (result.size() == 4) break;
    }
    return result;
}

bool local_probe_endpoint(const Config& config, const std::string& ip) {
    if (!public_probe_ip(ip)) return true;
    if (config.outbounds) for (const auto& exit : *config.outbounds) {
        if ((exit.gateway && canonical(*exit.gateway) == ip) ||
            (exit.gateway6 && canonical(*exit.gateway6) == ip)) return true;
    }
    ifaddrs* list = nullptr;
    if (::getifaddrs(&list) != 0) return true;
    bool local = false;
    for (const auto* row = list; row && !local; row = row->ifa_next) {
        for (const auto* addr : {row->ifa_addr, row->ifa_dstaddr}) {
            if (!addr) continue;
            const auto family = addr->sa_family;
            if (family != AF_INET && family != AF_INET6) continue;
            const void* ptr = family == AF_INET ?
                static_cast<const void*>(&reinterpret_cast<const sockaddr_in*>(addr)->sin_addr) :
                static_cast<const void*>(&reinterpret_cast<const sockaddr_in6*>(addr)->sin6_addr);
            char text[INET6_ADDRSTRLEN]{};
            if (inet_ntop(family, ptr, text, sizeof(text)) && ip == text) local = true;
        }
    }
    ::freeifaddrs(list);
    return local;
}

// Sources are provisioned independently by root, never by DNS or a probe.
static bool trusted_ip_file(const char* path, const std::string& ip, std::uint64_t now_ms,
                            bool imported = false) {
    const int fd = ::open(path,
                          O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return false;
    struct stat st{};
    const bool trusted = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == 0 &&
                         (st.st_mode & 0022) == 0 && st.st_nlink == 1 &&
                         st.st_size > 0 && st.st_size <= 65536;
    std::string data(trusted ? static_cast<std::size_t>(st.st_size) : 0U, '\0');
    const auto count = trusted ? ::read(fd, data.data(), data.size()) : -1;
    ::close(fd);
    if (count < 0 || static_cast<std::size_t>(count) != data.size()) return false;
    if (imported && data.rfind("# keen-pbr-ip-evidence-v1\n", 0) != 0) return false;
    return confirmed_in_ip_records(data, ip, now_ms);
}

bool independently_confirmed_ip(const std::string& ip, std::uint64_t now_ms) {
    if (!public_probe_ip(ip)) return false;
    return trusted_ip_file("/opt/etc/keen-pbr/probe-ip-confirmations.tsv", ip, now_ms) ||
           trusted_ip_file("/opt/etc/keen-pbr/probe-ip-registry.tsv", ip, now_ms, true);
}

bool confirmed_in_ip_records(const std::string& data, const std::string& ip, std::uint64_t now_ms) {
    if (data.size() > 65536 || !public_probe_ip(ip)) return false;
    std::istringstream input(data);
    std::string line;
    bool found = false;
    while (std::getline(input, line)) {
        if (line.empty() || line[0] == '#') continue;
        const auto tab = line.find('\t');
        if (tab == std::string::npos || !public_probe_ip(line.substr(0, tab))) return false;
        const auto stamp = line.substr(tab + 1);
        if (stamp.size() != 10 || stamp.find_first_not_of("0123456789") != std::string::npos)
            return false;
        const auto at = std::stoull(stamp) * 1000;
        if (line.substr(0, tab) == ip && at <= now_ms && now_ms - at <= 24 * 60 * kMinute)
            found = true;
    }
    return found;
}

void IpObservations::expire(std::uint64_t now) {
    rows_.erase(std::remove_if(rows_.begin(), rows_.end(), [now](const IpObservation& row) {
        const auto at = static_cast<std::uint64_t>(row.observed_at_ms);
        return at > now || now - at > 15 * kMinute;
    }), rows_.end());
}

void IpObservations::observe(const IpProbeTarget& target, const std::string& outbound, std::uint64_t now) {
    if (!public_probe_ip(target.address) || target.host.empty()) return;
    for (const auto& row : rows_)
        if (row.address == target.address && row.host == target.host && row.outbound == outbound)
            return;
    if (rows_.size() == kMaxRows) rows_.erase(rows_.begin());
    IpObservation item;
    item.address = target.address;
    item.host = target.host;
    item.outbound = outbound;
    item.status = "pending";
    item.observed_at_ms = static_cast<std::int64_t>(now);
    rows_.push_back(std::move(item));
}

IpObservation* IpObservations::next(
        std::uint64_t now, const std::function<bool(const IpObservation&)>& eligible) {
    for (auto& row : rows_) {
        if (row.samples >= 3 || row.status == "direct" || row.status == "confirmed") continue;
        if (row.samples > 0 && static_cast<std::uint64_t>(row.observed_at_ms) + kMinute > now) continue;
        if (eligible(row)) return &row;
    }
    return nullptr;
}

bool IpObservations::record(IpObservation& item, const DifferentialProbeReport& report,
                            bool observe_only, std::uint64_t now) {
    const auto describe = [](const DifferentialLeg& leg, auto& code) -> std::string {
        code.reset();
        if (leg.outcome == PathOutcome::unattributed) {
            if (leg.failure_kind == "bind" || leg.failure_kind == "tls" ||
                leg.failure_kind == "resolve") return leg.failure_kind;
            return "unknown";
        }
        if (leg.status_code >= 100 && leg.status_code <= 599) {
            code = leg.status_code;
            return leg.outcome == PathOutcome::reachable ? "response" : "redirect";
        }
        if (leg.failure_kind == "connect" || leg.failure_kind == "timeout")
            return leg.failure_kind;
        return leg.outcome == PathOutcome::unreachable ? "no_response" : "unknown";
    };
    item.direct_result = describe(report.direct, item.direct_http);
    item.tunnel_result = describe(report.tunnel, item.tunnel_http);
    ++item.samples;
    item.observed_at_ms = static_cast<std::int64_t>(now);
    if (report.direct.outcome == PathOutcome::reachable) {
        item.status = "direct";
        return false;
    }
    if (report.direct.outcome != PathOutcome::unreachable || report.direct.status_code != 0 ||
        report.tunnel.outcome != PathOutcome::reachable ||
        report.tunnel.status_code < 200 || report.tunnel.status_code >= 400) {
        item.status = "inconclusive";
        return false;
    }
    ++item.differences;
    item.status = "observing";
    return !observe_only && item.differences >= 2;
}

} // namespace keen_pbr3
