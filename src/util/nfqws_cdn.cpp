#include "nfqws_cdn.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <cstdio>
#include <ctime>
#include <fstream>
#include <limits>
#include <set>
#include <sstream>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace keen_pbr3 {
namespace {
using Json = nlohmann::json;

bool ip(const std::string& text) {
    unsigned char address[16]{};
    char canonical[INET6_ADDRSTRLEN]{};
    const int family = text.find(':') == std::string::npos ? AF_INET : AF_INET6;
    return inet_pton(family, text.c_str(), address) == 1 &&
           inet_ntop(family, address, canonical, sizeof canonical) && text == canonical;
}
bool token(const std::string& s) {
    return !s.empty() && s.size() <= 32 &&
           s.find_first_not_of("abcdefghijklmnopqrstuvwxyz_0123456789") == std::string::npos;
}
bool endpoint(const std::string& client, const std::string& server,
              const std::string& protocol, const std::string& pool) {
    return ip(client) && ip(server) && client != server &&
           ((protocol == "tcp" && (pool == "gv_tcp" || pool == "yt_tcp" || pool == "tcp_general")) ||
            (protocol == "udp" && pool == "yt_quic"));
}
bool slot(int n) { return n >= 0 && n <= 4096; }
bool video_host(const std::string& host) {
    constexpr char suffix[] = ".googlevideo.com";
    constexpr auto length = sizeof(suffix) - 1;
    if (host == "googlevideo.com") return true;
    if (host.size() <= length || host.size() > 253 ||
        host.compare(host.size()-length, length, suffix) != 0 ||
        host.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-.") != std::string::npos)
        return false;
    for (std::size_t start = 0; start <= host.size()-length;) {
        const auto end = host.find('.', start);
        if (end == start || end-start > 63 || host[start]=='-' || host[end-1]=='-') return false;
        start = end+1;
    }
    return true;
}
} // namespace

Json parse_cdn_report(const std::string& text, const std::string& generation, std::int64_t now) {
    std::istringstream input(text);
    std::string line, gen, extra;
    std::int64_t time{}, ack{};
    if (!std::getline(input, line)) return nullptr;
    std::istringstream header(line);
    if (!(header >> gen >> time >> ack) || header >> extra || gen != generation ||
        gen.find_first_not_of("0123456789-") != std::string::npos || gen.size() > 48 ||
        time <= 0 || time > now + 1 || time < now - 8 || ack < 0 || ack > 9007199254740990LL)
        return nullptr;
    Json rows = Json::array(), trial = nullptr, scores = Json::array();
    while (std::getline(input, line)) {
        std::istringstream row(line);
        std::string tag, client, server, protocol, pool;
        if (!(row >> tag)) return nullptr;
        if (tag == "R") {
            int variant{}, good{}, bad{}, skipped{}, delay{};
            if (!(row >> variant >> good >> bad >> skipped >> delay) || row >> extra ||
                !slot(variant) || good < 0 || bad < 0 || skipped < 0 || delay < 0 ||
                scores.size() >= 65) return nullptr;
            scores.push_back({{"variant",variant},{"good",good},{"bad",bad},{"skipped",skipped},{"delay",delay}});
            continue;
        }
        if (!(row >> client >> server >> protocol >> pool) || !endpoint(client,server,protocol,pool)) return nullptr;
        Json item{{"client",client},{"server",server},{"protocol",protocol},{"pool",pool}};
        if (tag == "E") {
            int variant{}, count{}, elapsed{}, failures{}, ttl{};
            std::int64_t bytes{}, seen{};
            std::string reason;
            if (!(row >> variant >> count >> bytes >> elapsed >> reason >> failures >> ttl >> seen) ||
                row >> extra || !slot(variant) || count < 1 || count > 64 || bytes < 0 ||
                elapsed < 0 || !token(reason) || failures < 0 || ttl < 0 || ttl > 900 ||
                seen <= 0 || rows.size() >= 64) return nullptr;
            item.update(Json{{"variant",variant},{"count",count},{"bytes",bytes},{"elapsed",elapsed},
                             {"reason",reason},{"failures",failures},{"ttl",ttl},{"seen",seen}});
            rows.push_back(std::move(item));
        } else if (tag == "T") {
            std::int64_t session{}, bytes{};
            int round{}, variant{}, remaining{}, delay{}, growth{}, winner{};
            std::string mode, stage, proof;
            int ready{};
            if (!trial.is_null() ||
                !(row >> session >> round >> mode >> variant >> stage >> remaining >> delay >> bytes >> growth >> winner >> proof >> ready) ||
                !token(proof) || (ready != 0 && ready != 1) ||
                row >> extra || session <= 0 || session > ack || round < 0 || !token(mode) || !slot(variant) ||
                !token(stage) || remaining < 0 || remaining > 300 || delay < -1 || bytes < 0 ||
                growth < 0 || growth > 2 || (winner != -1 && !slot(winner))) return nullptr;
            trial = std::move(item);
            trial.update(Json{{"session",session},{"round",round},{"mode",mode},{"variant",variant},
                              {"stage",stage},{"remaining",remaining},{"delay",delay},{"bytes",bytes},
                              {"growth",growth},{"winner",winner},{"proof",proof},{"ready",ready==1}});
        } else return nullptr;
    }
    if (!trial.is_null()) trial["scores"] = std::move(scores);
    return {{"generation",gen},{"ack",ack},{"time",time},{"endpoints",rows},{"trial",trial}};
}

Json parse_video_history(const std::string& text, const std::string& generation,
                         std::int64_t published) {
    if (text.empty() || text.size() > 65536 || text.back() != '\n') return nullptr;
    std::istringstream input(text);
    std::string line, gen, extra;
    std::int64_t stamp{};
    if (!std::getline(input, line)) return nullptr;
    std::istringstream header(line);
    if (!(header >> gen >> stamp) || header >> extra || gen != generation ||
        stamp <= 0 || stamp != published) return nullptr;
    constexpr std::int64_t max_safe = 9007199254740991LL;
    std::set<std::int64_t> ids;
    Json rows = Json::array();
    while (std::getline(input,line)) {
        std::istringstream row(line);
        std::string client, server, proto, pool, name, reason;
        std::int64_t id{}, start{}, seen{}, sample{}, base{}, rx{}, tx{};
        int variant{}, retries{}, first{};
        if (!(row >> id >> client >> server >> proto >> pool >> variant >> name >>
              start >> seen >> sample >> base >> rx >> tx >> retries >> first >> reason) ||
            id <= 0 || id > max_safe || rows.size() >= 128 ||
            !ids.insert(id).second || !endpoint(client,server,proto,pool) ||
            !video_host(name) || variant < 1 || variant > 64 ||
            start <= 0 || start > seen || seen > stamp || stamp-seen >= 900 ||
            (sample && (sample < start || sample > seen)) || base < 0 || base > rx ||
            rx > max_safe || tx < 0 || tx > max_safe || retries < 0 ||
            first < -1 || (first >= 0 && (first > sample-start || rx-base < 32768)) ||
            (!sample && (rx || tx)) || !token(reason)) return nullptr;
        // Only confirmed media continuations can outlive the startup window.
        // They report the last real sample, not the age of the publication.
        const auto duration = seen-start;
        if (duration > 95 && (reason != "growth" || sample != seen ||
            first < 0 || first > 90 || rx-base < 2*32768)) return nullptr;
        // T is emitted only after TCP capability negotiation, never by
        // generic HTTPS watches. It carries no QUIC-only timing fields.
        if (duration>95 && proto=="tcp" && (pool!="gv_tcp" || !(row>>extra) || extra!="T")) return nullptr;
        rows.push_back({{"id",id},{"client",client},{"server",server},{"protocol",proto},
            {"pool",pool},{"variant",variant},{"hostname",name},{"started",start},
            {"seen",seen},{"sample",sample},{"base",base},{"bytes",rx},{"packets",tx},
            {"retries",retries},{"first32",first},{"reason",reason}});
        bool more = static_cast<bool>(row >> extra);
        if (more && extra == "R") {
            int bursts{}, longest{}, stalls{};
            if (proto != "udp" || reason != "growth" || !sample ||
                !(row >> bursts >> longest >> stalls) ||
                bursts < 1 || bursts > std::max<std::int64_t>(90,duration) || stalls < 0 || stalls > bursts ||
                longest < -1 || longest > 95000) return nullptr;
            rows.back().update({{"resumes",bursts},{"resume_ms",longest},{"resume_stalls",stalls}});
            more = static_cast<bool>(row >> extra);
        }
        if (more) {
            int a{}, b{}, c{}, slow{}, cycles{};
            if (extra != "Q" || proto != "udp" || reason != "growth" || !sample ||
                !(row >> a >> b >> c >> slow >> cycles) || row >> extra ||
                a <= 0 || a > 95000 || (b != -1 && (b < a || b > 95000)) ||
                (c != -1 && (b == -1 || c < b || c > 95000)) ||
                rx < (c>0 ? 512 : b>0 ? 256 : 128)*1024 ||
                slow < 0 || slow > duration || cycles < 0 || cycles > duration) return nullptr;
            rows.back().update({{"fill128_ms",a},{"fill256_ms",b},{"fill512_ms",c},
                                {"slow_fills",slow},{"paced_runs",cycles}});
        }
    }
    return rows;
}

std::int64_t cdn_uptime_ms() noexcept {
    timespec ts{};
    if (::clock_gettime(CLOCK_BOOTTIME, &ts) != 0) return 0;
    return static_cast<std::int64_t>(ts.tv_sec) * 1000 + ts.tv_nsec / 1000000;
}

std::string cdn_command(const Json& report, const Json& request, std::int64_t uptime_ms) {
    if (!report.is_object() || !request.is_object() || uptime_ms <= 0 ||
        request.value("generation",Json{}) != report.at("generation") ||
        request.value("ack",Json{}) != report.at("ack") || uptime_ms <= report.at("ack").get<std::int64_t>() ||
        !request.contains("op") || !request["op"].is_string()) return {};
    const auto op = request["op"].get<std::string>();
    const auto& trial = report.at("trial");
    const bool active = !trial.is_null() && trial.at("remaining").get<int>() > 0;
    std::ostringstream out;
    out << report.at("generation").get<std::string>() << ' ' << uptime_ms << ' ' << op;
    if (op == "start") {
        if (active || !request.contains("mode") || !request["mode"].is_string()) return {};
        const auto mode = request["mode"].get<std::string>();
        for (const auto& item : report.at("endpoints")) {
            bool match = true;
            for (const auto* key : {"client","server","protocol","pool"}) {
                if (request.value(key,Json{}) != item.at(key)) match = false;
            }
            if (!match || (mode != "auto" && !(mode == "window" && item.at("protocol") == "tcp" &&
                item.at("server").get<std::string>().find(':') == std::string::npos))) continue;
            for (const auto* key : {"client","server","protocol","pool"})
                out << ' ' << item.at(key).get<std::string>();
            out << ' ' << mode;
            return out.str() + "\n";
        }
        return {};
    }
    if (!active || (op != "play" && op != "frame" && op != "stable" && op != "stall" && op != "stop") ||
        request.value("session",Json{}) != trial.at("session") ||
        (op != "stop" && request.value("round",Json{}) != trial.at("round"))) return {};
    out << ' ' << trial.at("session").get<std::int64_t>() << ' ' << trial.at("round").get<int>();
    return out.str() + "\n";
}

// Called under the component mutex. A second tab cannot overwrite a pending
// command. Stop may supersede feedback, and an abandoned mailbox ages out.
bool publish_cdn_command(const std::string& command, std::int64_t acknowledged, const std::string& path) {
    std::istringstream next(command);
    std::string gen, op, prior_gen;
    std::int64_t seq{}, prior{};
    if (!(next >> gen >> seq >> op)) return false;
    std::ifstream old(path);
    if (old >> prior_gen >> prior && gen == prior_gen && prior > acknowledged &&
        (seq <= prior || (seq - prior < 5000 && op != "stop"))) return false;
    std::string tmp = path + ".XXXXXX";
    const int fd = ::mkstemp(tmp.data());
    if (fd < 0) return false;
    const bool ok = ::write(fd, command.data(), command.size()) == static_cast<ssize_t>(command.size()) &&
                    ::fchmod(fd, 0644) == 0;
    if (::close(fd) == 0 && ok && ::rename(tmp.c_str(), path.c_str()) == 0) return true;
    ::unlink(tmp.c_str());
    return false;
}

} // namespace keen_pbr3
