#pragma once

#include <memory>
#include <sstream>
#include <string>
#include <vector>

namespace keen_pbr3::video_priority {

// Control-loop only. The worker, completion callback or retry timer holds
// the ticket. Cancellation releases admission even without a completion.
class Recovery {
public:
    struct Check {
        unsigned retry{};
        bool urgent{}, dirty{}, waiting{};
    };
    using Ticket=std::shared_ptr<Check>;

    Ticket begin(bool urgent, unsigned retry=0) {
        if (auto old=current_.lock()) {
            if (!urgent) return {};
            if (!old->waiting) {
                old->dirty=true; // netfilter changed during inspection
                return {};
            }
            // Supersede a delayed retry, never a worker in flight.
        }
        auto job=std::make_shared<Check>(Check{retry,urgent});
        current_=job;
        return job;
    }

    unsigned finish(const Ticket& job, bool verified) {
        if (!job || current_.lock()!=job || job->waiting) return 0;
        constexpr unsigned delays[]={100,250,500};
        unsigned delay=0;
        if (job->dirty) {
            job->retry=0;
            delay=1; // zero disarms timerfd
        } else if (job->urgent && !verified && job->retry<3) {
            delay=delays[job->retry++];
        }
        if (delay) job->waiting=true;
        else current_.reset();
        return delay;
    }

    bool take_retry(const Ticket& job) {
        if (!job || current_.lock()!=job || !job->waiting) return false;
        current_.reset();
        return true;
    }
private:
    std::weak_ptr<Check> current_;
};

enum class Mode { off, unavailable, ready, with_ppe };
struct Modes {
    Mode quic{Mode::off}, tcp{Mode::off};
    static bool ready(Mode m) { return m==Mode::ready || m==Mode::with_ppe; }
};
using Args = std::vector<std::string>;
inline constexpr auto name = "KpbrVideoQ4";
inline constexpr auto cpu_name = "KpbrVideoCpu4";
inline constexpr auto seconds = "3";
// Keep the exact, already-problematic socket eligible across a pause
// between Shorts. This is NOT a longer DSCP lease or a wait before marking.
inline constexpr auto cpu_seconds = "12";
inline constexpr auto mark_tag = "keen-pbr-video-q4";
inline constexpr auto seen_tag = "keen-pbr-video-rx4";
inline constexpr auto cpu_out = "keen-pbr-video-cpu-out4";
inline constexpr auto cpu_in = "keen-pbr-video-cpu-in4";
inline constexpr auto tcp_name = "KpbrVideoT4";
inline constexpr auto tcp_cpu_name = "KpbrVideoTcpCpu4";

// Separate counters and references for each transport. A marked QUIC
// download cannot serve as evidence that TCP replies reached the hook.
enum class Pair { priority, cpu, tcp_priority, tcp_cpu };
inline bool is_cpu(Pair p) { return p==Pair::cpu || p==Pair::tcp_cpu; }
inline bool is_tcp(Pair p) { return p==Pair::tcp_priority || p==Pair::tcp_cpu; }
inline const char* set_name(Pair p) {
    if (is_tcp(p)) return is_cpu(p) ? tcp_cpu_name : tcp_name;
    return is_cpu(p) ? cpu_name : name;
}
inline const char* tag(Pair p,bool second) {
    if (p==Pair::tcp_priority) return second ? "keen-pbr-video-trx4" : "keen-pbr-video-t4";
    if (p==Pair::tcp_cpu) return second ? "keen-pbr-video-tcp-in4" : "keen-pbr-video-tcp-out4";
    if (p==Pair::cpu) return second ? cpu_in : cpu_out;
    return second ? seen_tag : mark_tag;
}

inline Args hook(Pair pair, bool second, const char* operation) {
    const bool cpu = is_cpu(pair);
    const bool reply = !cpu || second;
    Args args{"iptables", "-t", "mangle", operation, cpu ? "FORWARD" : "POSTROUTING",
              "-p", is_tcp(pair) ? "tcp" : "udp", reply ? "--sport" : "--dport", "443", "-m", "conntrack",
              "--ctdir", reply ? "REPLY" : "ORIGINAL", "--ctstate", "ESTABLISHED",
              "-m", "set", "--match-set", set_name(pair),
              reply ? "dst,dst,src" : "src,src,dst"};
    if (cpu) {
        // Keenetic xt_PPE is a non-terminal per-connection exception, not
        // a system switch. It cannot recall frames already offloaded.
        args.insert(args.end(), {"-m","comment","--comment",tag(pair,second),"-j","PPE"});
    } else if (second) {
        // Targetless: count the same replies independently of their DSCP.
        args.insert(args.end(), {"-m","comment","--comment",tag(pair,true)});
    } else {
        args.insert(args.end(), {"-m","dscp","--dscp","0","-m","comment","--comment",
                                 tag(pair,false),"-j","DSCP","--set-dscp","34"});
    }
    return args;
}

inline Args rule(const char* operation) { return hook(Pair::priority,false,operation); }

inline bool has_tag(const std::string& text, Pair pair) {
    return text.find(tag(pair,false))!=std::string::npos ||
           text.find(tag(pair,true))!=std::string::npos;
}

inline bool any_tag(const std::string& text) {
    return has_tag(text,Pair::priority) || has_tag(text,Pair::cpu) ||
           has_tag(text,Pair::tcp_priority) || has_tag(text,Pair::tcp_cpu);
}

template<class Result>
bool complete(const Result& r) {
    return !r.truncated && !r.timed_out && !r.termination_uncertain && r.exit_code >= 0;
}

template<class Result>
bool success(const Result& r) {
    return complete(r) && r.exit_code == 0;
}

// Use only an already requested, complete kernel snapshot as a wake-up.
// The firewall owner must still check both exact hooks and their set.
template<class Result>
bool missing_downlink(const Result& r,Modes modes) {
    if (!success(r) || r.stdout_output.find("Chain POSTROUTING ")==std::string::npos) return false;
    const auto missing=[&](Mode mode,Pair pair) {
        return Modes::ready(mode) &&
            (r.stdout_output.find(tag(pair,false))==std::string::npos ||
             r.stdout_output.find(tag(pair,true))==std::string::npos);
    };
    return missing(modes.quic,Pair::priority) || missing(modes.tcp,Pair::tcp_priority);
}

template<class Exec>
bool compatible(Exec& run, const std::string& set, unsigned references) {
    const auto r = run(Args{"ipset","list",set,"-t"});
    if (!success(r)) return false;
    const auto text = "\n" + r.stdout_output + "\n";
    // Revision 6 prints its bucketsize and randomized hash seed. No
    // extra set features (e.g. nomatch, skbinfo or counters) are allowed.
    const std::string prefix="\nHeader: family inet hashsize 64 maxelem 64 timeout 3";
    const auto start=text.find(prefix);
    if (start==std::string::npos) return false;
    const auto pos=start+prefix.size();
    const auto suffix=text.substr(pos,text.find('\n',pos)-pos);
    const std::string seed=" bucketsize 12 initval 0x";
    if (!suffix.empty() && (suffix.compare(0,seed.size(),seed)!=0 ||
        suffix.size()<=seed.size() || suffix.size()>seed.size()+8 ||
        suffix.find_first_not_of("0123456789abcdefABCDEF",seed.size())!=std::string::npos))
        return false;
    return text.find("\nName: " + set + "\n") != std::string::npos &&
        text.find("\nType: hash:ip,port,ip\n") != std::string::npos &&
        text.find("\nReferences: " + std::to_string(references) + "\n") != std::string::npos;
}

struct Hooks {
    bool first{}, second{};
    unsigned refs() const { return unsigned(first)+unsigned(second); }
};

// An ACCEPT verdict from NFQUEUE continues at the next netfilter hook,
// not the next iptables rule. In particular nfqws_pre queues the first
// replies in FORWARD. A PPE rule appended after it misses that opportunity
// to prevent a hardware binding. Keep the LAN match here, after DNAT.
template<class Exec>
bool cpu_order(Exec& run, Hooks& late, Pair pair=Pair::cpu) {
    const auto r=run(Args{"iptables","-t","mangle","-S","FORWARD"});
    if (!success(r)) return false;
    std::istringstream lines(r.stdout_output);
    std::string line;
    bool policy=false, queue=false;
    unsigned out=0, in=0;
    while (std::getline(lines,line)) {
        if (line.compare(0,11,"-P FORWARD ")==0) policy=true;
        if (line.compare(0,11,"-A FORWARD ")!=0) continue;
        if (line.find(tag(pair,false))!=std::string::npos) { ++out; late.first=queue; }
        if (line.find(tag(pair,true))!=std::string::npos) { ++in; late.second=queue; }
        std::istringstream words(line);
        std::string word;
        while (words>>word) {
            if ((word=="-j" || word=="-g") && (words>>word) &&
                (word=="nfqws_pre" || word=="nfqws2_pre" || word=="NFQUEUE")) {
                queue=true;
                break;
            }
        }
    }
    return policy && out==1 && in==1;
}

// Called only after both exact rules and the private two-reference set
// have been verified. Move by specification, never by a stale line number.
template<class Exec>
bool ensure_cpu_order(Exec& run, Pair pair=Pair::cpu) {
    Hooks late;
    if (!cpu_order(run,late,pair)) return false;
    if (!late.refs()) return true;
    for (bool reply : {true,false}) {
        if (!(reply ? late.second : late.first)) continue;
        if (!success(run(hook(pair,reply,"-D")))) return false;
        // On interruption the surviving hook proves ownership; the next
        // reconciliation repairs the missing one without destroying the set.
        if (!success(run(hook(pair,reply,"-I")))) return false;
    }
    Hooks check;
    return cpu_order(run,check,pair) && !check.refs() &&
           success(run(hook(pair,false,"-C"))) && success(run(hook(pair,true,"-C"))) &&
           compatible(run,set_name(pair),2);
}

// Check exact rules, not substrings alone. If a check fails, a complete
// listing must agree with the surviving references. Covers upgrading a
// running one-rule installation and firmware rebuilding only half the pair.
template<class Exec>
bool inspect(Exec& run, Pair pair, Hooks& h) {
    const auto a=run(hook(pair,false,"-C"));
    const auto b=run(hook(pair,true,"-C"));
    // xt_set can report 2 when the set itself is absent. Only the
    // independent listing below can prove absence; a lock error cannot.
    if (!complete(a) || !complete(b) || a.exit_code>2 || b.exit_code>2) return false;
    h={success(a),success(b)};
    if (h.refs()==2) return true;
    const bool cpu=is_cpu(pair);
    const std::string chain=cpu ? "FORWARD" : "POSTROUTING";
    const auto r=run(Args{"iptables","-t","mangle","-S",chain});
    if (!success(r) || r.stdout_output.find("-P "+chain+" ")==std::string::npos) return false;
    const auto matches=[&](const char* token,unsigned expected) {
        const auto i=r.stdout_output.find(token);
        if (!expected) return i==std::string::npos;
        return i!=std::string::npos && r.stdout_output.find(token,i+1)==std::string::npos;
    };
    return matches(set_name(pair),h.refs()) &&
           matches(tag(pair,false),h.first) &&
           matches(tag(pair,true),h.second);
}

// Call under the same lock as apply/STOP. A name without an exact rule
// never grants ownership of a pre-existing set.
template<class Exec>
bool remove(Exec&& run, bool& owned, Pair pair=Pair::priority) {
    const std::string set=set_name(pair);
    Hooks h;
    if (!inspect(run,pair,h) || (!owned && !h.refs())) return false;
    if (!compatible(run,set,h.refs())) {
        if (h.refs()) return false;
        const auto all=run(Args{"ipset","list","-n"});
        if (!success(all) || ("\n"+all.stdout_output+"\n").find("\n"+set+"\n")!=std::string::npos)
            return false;
    } else {
        owned=true;
        if (h.second && !success(run(hook(pair,true,"-D")))) return false;
        if (h.first && !success(run(hook(pair,false,"-D")))) return false;
        if (!inspect(run,pair,h) || h.refs() || !compatible(run,set,0) ||
            !success(run(Args{"ipset","destroy",set}))) return false;
    }
    owned=false;
    return true;
}

template<class Exec>
bool install(Exec&& run, bool& owned, bool* attached_now=nullptr, Pair pair=Pair::priority) {
    if (attached_now) *attached_now=false;
    const std::string set=set_name(pair);
    Hooks h;
    if (!inspect(run,pair,h)) return false;
    bool fresh=false;
    if (h.refs()) {
        if (!compatible(run,set,h.refs())) return false;
        owned=true;
        if (h.refs()==2) return !is_cpu(pair) || ensure_cpu_order(run,pair);
    } else if (!owned || !compatible(run,set,0)) {
        // A DHCP renewal typically drops both mangle hooks, not the
        // ipset. Reattach a verified detached set without recreating it.
        const auto created=run(Args{"ipset","create",set,"hash:ip,port,ip","family","inet",
                                    "hashsize","64","maxelem","64","timeout",seconds});
        if (success(created)) fresh=owned=true;
        else if (!complete(created) || !owned || !compatible(run,set,0)) return false;
    }
    const auto add=[&](bool second) {
        return success(run(hook(pair,second,is_cpu(pair) ? "-I" : "-A")));
    };
    Hooks verified;
    if ((!h.first && !add(false)) || (!h.second && !add(true)) ||
        !inspect(run,pair,verified) || verified.refs()!=2 || !compatible(run,set,2) ||
        (is_cpu(pair) && !ensure_cpu_order(run,pair))) {
        // A second NDM rewrite can interrupt reattachment. Only roll
        // back a set we just created, never discard existing live leases.
        if (fresh) remove(run,owned,pair);
        return false;
    }
    if (attached_now) *attached_now=true;
    return true;
}

template<class Exec>
bool grant(Exec&& run, const Args& member) {
    if (member.size()!=7 || member[0]!="ipset" || member[1]!="add") return false;
    for (auto pair : {Pair::priority,Pair::cpu,Pair::tcp_priority,Pair::tcp_cpu}) {
        if (member[2]!=set_name(pair)) continue;
        if (member[3].find(is_tcp(pair) ? ",tcp:" : ",udp:")==std::string::npos ||
            member[4]!="timeout" || member[5]!=(is_cpu(pair) ? cpu_seconds : seconds) ||
            member[6]!="-exist") return false;
        return run(hook(pair,false,"-C")) && run(hook(pair,true,"-C")) && run(member);
    }
    return false;
}

// A firmware refresh can briefly own xtables between the two read-only
// checks. Retry one resource error per grant, never a missing rule,
// a timed out process, or the ipset mutation itself.
template<class Exec>
bool grant_with_status(Exec&& run, const Args& member, bool* recheck=nullptr) {
    bool retried=false;
    return grant([&](const Args& cmd) {
        int status=run(cmd);
        if (cmd.front()!="iptables") return status==0;
        if (status==4 && !retried) {
            retried=true;
            status=run(cmd);
        }
        // A missing hook can precede SIGUSR1. Request inspection only;
        // never create rules from this worker or repeat a membership write.
        if (recheck && (status==1 || status==2 || status==4)) *recheck=true;
        return status==0;
    },member);
}

} // namespace keen_pbr3::video_priority
