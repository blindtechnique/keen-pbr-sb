#pragma once
#include "nfqws_video_live.hpp"
#include <ctime>

namespace keen_pbr3::video_priority {
// Optional experiment on one LAN client. The daemon owns the tuple. Nothing
// here edits a QUIC connection, changes a route or disables a transport.
class RetryWindow {
    Args remove_;
    std::int64_t last_{};
    static std::string utc(std::time_t time) {
        std::tm tm{};
        char out[32]{};
        if (!gmtime_r(&time,&tm) || !std::strftime(out,sizeof out,"%Y-%m-%dT%H:%M:%S",&tm))
            return {};
        return out;
    }
public:
    static constexpr int seconds=5;
    bool pending() const { return !remove_.empty(); }
    template<class Run>
    void expire(std::int64_t ms,Run run,bool force=false) {
        if (remove_.empty() || (!force && ms-last_<seconds*1000)) return;
        // Keep the exact spec on transient failures. No deletion by index.
        auto status=run(remove_);
        if (status==0 || status==1) remove_.clear();
    }
    template<class Run>
    const char* arm(const Point& p,std::int64_t ms,std::time_t now,const std::string& allowed,Run run) {
        if (allowed.empty() || p.tcp || p.rx<128*1024 || p.rx>UINT64_MAX-1024 ||
            p.member.compare(0,allowed.size()+5,allowed+",udp:")!=0)
            return "retry_disabled";
        const auto start=allowed.size()+5, pos=p.member.find(',',start);
        if (pos==std::string::npos) return "retry_invalid";
        const auto port=p.member.substr(start,pos-start), peer=p.member.substr(pos+1);
        if (member(allowed,port,peer)!=p.member) return "retry_invalid";
        if (!remove_.empty() || (last_ && ms-last_<60000)) return "retry_cooldown";
        const auto from=utc(now),until=utc(now+seconds-1);
        if (now<1700000000 || from.empty() || until.empty()) return "retry_clock";
        // Match only the next large outgoing datagram of the existing
        // tuple. The kernel stops matching on reply progress even between
        // samples, a new connection, timeout, or after a single refusal.
        Args cmd{"iptables","-t","filter","-I","FORWARD","-s",allowed,"-d",peer,
            "-p","udp","--sport",port,"--dport","443","-m","conntrack",
            "--ctdir","ORIGINAL","--ctstate","ESTABLISHED",
            "-m","length","--length","512:65535",
            "-m","connbytes","--connbytes-dir","reply","--connbytes-mode","bytes",
            "--connbytes",std::to_string(p.rx)+":"+std::to_string(p.rx+1023),
            "-m","time","--datestart",from,"--datestop",until,
            "-m","limit","--limit","1/minute","--limit-burst","1",
            "-m","comment","--comment","keenflow-one-retry",
            "-j","REJECT","--reject-with","icmp-port-unreachable"};
        last_=ms;
        remove_=cmd;
        remove_[3]="-D";
        // Never retry with fewer match conditions if a module is absent.
        return run(cmd)==0 ? "retry_armed" : "retry_unavailable";
    }
};
} // namespace keen_pbr3::video_priority
