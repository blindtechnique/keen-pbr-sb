#pragma once

#include "../firewall/video_priority.hpp"
#include "keenflow_vote.hpp"
#include <arpa/inet.h>
#include <charconv>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <sstream>
#include <string>

namespace keen_pbr3::video_priority {

// Read the same non-resetting counter as the diagnostic capture. It is
// shared by all clients; a hit is never proof of delivery to one viewer.
struct RuleCounts {
    std::uint64_t marked{}, seen{}, marked_bytes{}, seen_bytes{};
};
using MarkCount = std::optional<RuleCounts>;

struct RuleSnapshot {
    MarkCount quic, tcp;
    RuleSnapshot(MarkCount udp={},MarkCount stream={}) : quic(udp),tcp(stream) {}
};

template<class Result>
MarkCount marked_packets(const Result& r, Pair pair=Pair::priority) {
    if (!success(r)) return {};
    std::istringstream lines(r.stdout_output);
    std::string line;
    RuleCounts result{};
    bool marks=false, seen=false;
    const auto parse=[](const std::string& field, std::uint64_t& value) {
        const auto end=field.data()+field.size();
        const auto parsed=std::from_chars(field.data(),end,value);
        return parsed.ec==std::errc{} && parsed.ptr==end;
    };
    const auto match=std::string("match-set ")+set_name(pair)+" dst,dst,src";
    while (std::getline(lines,line)) {
        if (!has_tag(line,pair)) continue;
        const bool marker=line.find(tag(pair,false))!=std::string::npos;
        auto& count=marker ? marks : seen;
        if (count || line.find(match)==std::string::npos) return {};
        std::istringstream fields(line);
        std::string packets, bytes, target;
        // Targetless: the first token is the protocol, numeric with iptables-nft.
        if (!(fields>>packets>>bytes>>target) ||
            (marker ? target!="DSCP" : is_tcp(pair) ? (target!="tcp" && target!="6") :
                                                      (target!="udp" && target!="17"))) return {};
        if (!parse(packets,marker ? result.marked : result.seen) ||
            !parse(bytes,marker ? result.marked_bytes : result.seen_bytes)) return {};
        count=true;
    }
    if (!marks || !seen) return {};
    return result;
}

inline bool unchanged(const MarkCount& a,const MarkCount& b) {
    return a && b && a->marked==b->marked && a->seen==b->seen &&
           a->marked_bytes==b->marked_bytes && a->seen_bytes==b->seen_bytes;
}

inline bool regressed(const RuleCounts& a,const RuleCounts& b) {
    return b.marked<a.marked || b.seen<a.seen ||
           b.marked_bytes<a.marked_bytes || b.seen_bytes<a.seen_bytes;
}

// Even if every byte counted by the shared rule belonged to this socket,
// a stray packet cannot account for this transfer. Never infer a miss from
// pre-classified replies, a reset, or a small flow with ordinary jitter.
inline bool missed_bulk(const MarkCount& a,const MarkCount& b,std::uint64_t received) {
    if (received<32768 || !a || !b || regressed(*a,*b)) return false;
    if (unchanged(a,b)) return true;
    const auto packets=b->seen-a->seen, bytes=b->seen_bytes-a->seen_bytes;
    return received>=128*1024 && packets>0 && packets<=4 && bytes>=28*packets &&
           bytes<=4096 && packets==b->marked-a->marked && bytes==b->marked_bytes-a->marked_bytes;
}

struct Point {
    std::string member;
    std::uint64_t tx{}, up{}, rx{};
    bool slow{}, fastnat{}, tcp{};
};
using Points = std::map<std::string, Point>;

// Only a baseline: the first watch can precede the observer's "udp live"
// handshake. An upload-heavy opening alone must never write an ipset.
inline bool opening(const Point& p) {
    return p.tx>=16 && p.up>=16384 && p.rx>=4096 && p.rx<32768 && p.up>=2*p.rx;
}

inline bool startup_demand(const Point& first,const Point& now) {
    if (!opening(first) || !now.fastnat || now.member!=first.member ||
        now.tx<first.tx || now.up<first.up || now.rx<first.rx || now.rx>=256*1024)
        return false;
    const auto sent=now.tx-first.tx, up=now.up-first.up;
    return sent>=3 && up>=1024 && up>128*sent &&
           (now.rx-first.rx<4096 || up>=8192);
}

// On a quiet video socket the request and a short first chunk can
// land in the same poll. That chunk also generates ACKs: charging the
// full 128 B *and* another 2 KiB missed all three such phone requests.
// Require both a substantial excess over small ACKs and a high average.
inline bool short_lead(std::uint64_t sent,std::uint64_t up,std::uint64_t gain) {
    return gain>=4096 && gain<65536 && sent>=3 &&
           up>=3072+32*sent && up>128*sent;
}

// Only after silence on an established socket with recent trouble. A
// compact request can share a tick with 64-128 KiB of replies, or many
// ACKs can accompany a large upload. Keep ordinary ACKs out of both cases.
inline bool repeat_lead(std::uint64_t sent,std::uint64_t up,std::uint64_t gain) {
    if (sent<3 || gain<4096 || gain>=128*1024) return false;
    return (gain>=65536 && sent<=6 && up>=2048+128*sent && up>=512*sent) ||
           (up>=8192 && up>=4096+64*sent && up>96*sent);
}

// This is built only from a unique kernel row, not free-form addresses
// supplied by the observer. The tuple must not leave the worker.
inline std::string member(const std::string& client, const std::string& port,
                          const std::string& server, bool tcp=false) {
    unsigned char c[4], s[4];
    unsigned n{};
    const auto parsed = std::from_chars(port.data(),port.data()+port.size(),n);
    if (parsed.ec!=std::errc{} || parsed.ptr!=port.data()+port.size() ||
        n<1024 || n>65535 || port!=std::to_string(n) ||
        inet_pton(AF_INET,client.c_str(),c)!=1 || inet_pton(AF_INET,server.c_str(),s)!=1)
        return {};
    const auto lan=[](const unsigned char* a) {
        return a[0]==10 || (a[0]==192 && a[1]==168) ||
               (a[0]==172 && a[1]>=16 && a[1]<32);
    };
    if (!lan(c) || lan(s) || !s[0] || s[0]==127 || s[0]>=224 ||
        (s[0]==169 && s[1]==254) || (s[0]==100 && s[1]>=64 && s[1]<128)) return {};
    return client+(tcp?",tcp:":",udp:")+port+","+server;
}

// Independent of strategy selection. One bounded lease helps replies on
// THIS port, including before the first two 32 KiB advances. No new socket,
// user-space packet queue, route mutation or conntrack write.
class Live {
    struct Window {
        std::uint64_t initial_rx{};
        MarkCount marks;
        bool active{}, checked{}, requested{}, failed{}, single_window{}, bridged{};
        std::uint64_t verify_base{};
        bool refill{};
        unsigned advances{};
    };
    struct State {
        Point last;
        // A small bidirectional exchange sometimes precedes a real refill.
        // Learn this only on this port, never from keepalives alone.
        struct Refill {
            std::int64_t prefix{}, demand{};
            std::uint64_t base{};

            bool observe(const Point& before,const Point& now,std::int64_t ms,
                         bool quiet,bool request) {
                const auto sent=now.tx-before.tx, up=now.up-before.up, gain=now.rx-before.rx;
                if (demand && (ms-demand>12000 || now.rx-base>=128*1024)) demand=0;
                if (prefix && ms-prefix>12000) prefix=0;
                if (request) {
                    const bool paired=prefix && ms-prefix<=2500 &&
                                      up>=256*sent && gain<128*1024;
                    prefix=0;
                    demand=paired ? ms : 0;
                    base=before.rx;
                    return false;
                }
                if (gain>=4096) prefix=0;
                if (!quiet || gain>=1024) return false;
                // The smaller retry still contains substantial upload.
                // Two unrelated ACK trains cannot satisfy this branch.
                if (prefix && ms-prefix>=6000 && sent>=3 &&
                    up>=1024+128*sent && up>=384*sent) {
                    prefix=demand=0;
                    return true;
                }
                if (sent<2 || sent>4 || up<48*sent || up>=1024) return false;
                // Consume only the first matching exchange. Without a
                // reply it cannot arm a later, unrelated keepalive.
                prefix=gain ? ms : 0;
                if (!demand || ms-demand<6000) return false;
                demand=0;
                return gain!=0;
            }
        } refill;
        std::int64_t sample{}, waiting{}, attempted{}, previous_attempt{}, late{};
        std::int64_t granted{};
        std::uint64_t grant_rx{};
        std::int64_t hidden_ms{}, cpu_ms{}, pending_ms{}, silent_ms{}, bulk_ms{};
        struct Handoff {
            std::int64_t until{};
            MarkCount marks;
        } handoff;
        MarkCount hidden_counts;
        std::uint64_t delayed_base{}, pending_rx{};
        bool slow{}, quiet{}, flowing{}, bridge{}, interrupted{}, eager{};
        bool baseline_only{}, prime{}, refresh{}, rebased{}, compact_pending{};
        Window window;
    };
    std::map<std::string,State> previous_;
    std::string generation_, receipt_;
    RuleSnapshot measured_;
    std::int64_t measured_ms_{};
    std::int64_t budget_start_{}, last_offer_{};
    unsigned issued_{};
public:
    // Optional sidecar telemetry. K remains a per-lease observation, never
    // a packet count. Publish the absolute counters ONCE per rule read,
    // including the most recent midpoint if the primary tick didn't read.
    std::string take_rule_sample() {
        std::string result;
        const auto append=[&](const MarkCount& c,const char* proto) {
            if (c) result+="Y "+std::to_string(measured_ms_)+" "+proto+" "+
                std::to_string(c->marked)+" "+std::to_string(c->marked_bytes)+"\n";
        };
        append(measured_.quic,"udp");
        append(measured_.tcp,"tcp");
        measured_={};
        return result;
    }
    using ReadMarks = std::function<RuleSnapshot()>;
    using Retry = std::function<const char*(const Point&,std::int64_t)>;
    template<class Run>
    std::string sample(const std::string& generation, const Points& points,
                       std::int64_t ms, bool extra, Run run, const ReadMarks& read=nullptr,
                       bool quic_cpu=false, const Points& openings={},bool tcp_cpu=false,
                       const std::optional<KeenFlowVote>& vote=std::nullopt,
                       bool ambiguous=false,const Retry& retry=nullptr) {
        if (generation_!=generation) {
            previous_.clear();
            measured_={};
            receipt_.clear();
            last_offer_=0;
            generation_=generation;
        }
        // A 500 ms measurement can trigger the lease. Send its receipt
        // in the following 1 Hz publication so Lua cannot miss the result.
        std::string reply;
        if (!extra) reply.swap(receipt_);
        auto& output=extra ? receipt_ : reply;
        // Consume once, including refusals. An intermediate tick queues its
        // receipt for the primary publication just like A/K. The proposal's
        // monotonic snapshot, not its file age, identifies the transaction.
        const bool fresh=vote && vote->sample>last_offer_ && vote->sample<ms;
        const char* decision=nullptr;
        bool answered=false;
        auto first=points.end();
        if (fresh) {
            last_offer_=vote->sample;
            const auto select=[&]() -> const char* {
                if (ambiguous) return "ambiguous";
                if (ms-vote->sample>1500) return "expired";
                const auto row=points.find(vote->id);
                const auto base=previous_.find(vote->id);
                if (row==points.end() || base==previous_.end()) return "unavailable";
                const auto& old=base->second;
                const auto& p=row->second;
                const auto& b=old.last;
                if (old.interrupted || old.baseline_only || old.sample!=vote->sample)
                    return "gap";
                if (p.member!=b.member || p.tcp!=b.tcp || p.tx<b.tx || p.up<b.up || p.rx<b.rx ||
                    !vote->matches(row->first,b)) return "mismatch";
                if (vote->progressed(p.rx-b.rx)) {
                    answered=true;
                    return "flow_progress";
                }
                const auto prefix=vote->client+",";
                if (vote->retry && (!retry || p.tcp || p.rx<128*1024 || !old.granted ||
                    ms-old.granted<1500 || ms-old.granted>8000 || p.rx-old.grant_rx>=4096))
                    return "retry_unconfirmed";
                if (vote->startup || vote->retry) {
                    for (const auto& [id,prev] : previous_)
                        if (!prev.interrupted && !prev.baseline_only && prev.sample==old.sample &&
                            prev.last.member.compare(0,prefix.size(),prefix)==0 && !points.count(id))
                            return "incomplete";
                }
                std::uint64_t total=0;
                for (const auto& [id,q] : points) {
                    if (id==vote->id || q.member.compare(0,prefix.size(),prefix)!=0) continue;
                    const auto prev=previous_.find(id);
                    if (prev==previous_.end() || prev->second.interrupted || prev->second.baseline_only ||
                        prev->second.sample!=old.sample || prev->second.last.member!=q.member ||
                        q.rx<prev->second.last.rx || q.tx<prev->second.last.tx || q.up<prev->second.last.up)
                        return "incomplete";
                    if (q.rx-prev->second.last.rx>=(vote->retry ? 4096u : 128*1024u)-total) {
                        answered=true;
                        return "other_progress";
                    }
                    total+=q.rx-prev->second.last.rx;
                }
                if (vote->retry) return retry(p,ms);
                first=row;
                return nullptr;
            };
            decision=select();
        }
        // Share one read across all starts and completions on this tick.
        // Idle ticks and deployments without the reader do no extra work.
        RuleSnapshot count;
        bool read_once=false;
        const auto counters=[&](bool tcp) {
            if (!read_once && read) {
                count=read();
                measured_=count;
                measured_ms_=ms;
            }
            read_once=true;
            return tcp ? count.tcp : count.quic;
        };
        if (ms-budget_start_>=1000) {
            budget_start_=ms;
            issued_=0;
        }
        std::map<std::string,State> next;
        const std::string* partial=nullptr;
        const std::string* refill=nullptr;
        const auto grant=[&](const std::string& id, State& cur) {
            ++issued_;
            const auto& p=cur.last;
            cur.previous_attempt=cur.attempted;
            cur.attempted=ms;
            cur.waiting=0;
            cur.handoff={};
            const auto baseline=counters(p.tcp);
            if (!unchanged(cur.hidden_counts,baseline)) cur.hidden_counts.reset();
            const bool ok=run(Args{"ipset","add",p.tcp ? tcp_name : name,p.member,"timeout",seconds,"-exist"});
            if (ok) { cur.granted=ms; cur.grant_rx=p.rx; }
            if (ok && read) cur.window={p.rx,baseline,true};
            output+="A "+id+(ok?" 1\n":" 0\n");
            return ok;
        };
        // A validated decision gets first use of the shared budget. Process
        // all remaining sockets in native order, never this socket twice.
        bool leading=first!=points.end();
        for (auto it=points.begin(); it!=points.end();) {
            if (!leading && it==first) { ++it; continue; }
            const auto row=leading ? first : it++;
            const bool pilot=leading;
            leading=false;
            const auto& [id,p]=*row;
            const bool cpu_available=p.tcp ? tcp_cpu : quic_cpu;
            const auto counter=[&] { return counters(p.tcp); };
            auto& cur = next[id];
            cur.last=p;
            cur.sample=ms;
            const auto prior = previous_.find(id);
            if (prior==previous_.end()) continue;
            const auto& old=prior->second;
            const auto& b=old.last;
            if (p.member!=b.member || p.tcp!=b.tcp || p.rx<b.rx || p.tx<b.tx || p.up<b.up ||
                ms<=old.sample) continue;
            cur.attempted=old.attempted;
            cur.previous_attempt=old.previous_attempt;
            if (old.interrupted || ms-old.sample>1500) {
                if (old.window.active) output+="K "+id+" 3\n";
                // The first complete row after a hole is a baseline,
                // not evidence of silence. Only the NEXT measured upload
                // can ask for priority. Never carry PPE proof across it.
                cur.rebased=old.interrupted && !p.tcp && ms-old.sample<=2500 &&
                            b.rx>=1024*1024 && p.tx==b.tx && p.up==b.up && p.rx==b.rx;
                // One missing tick cannot prove delivery or carry over
                // the CPU grant. If it interrupted an already measured
                // miss, retain only the opportunity to observe a NEW
                // FASTNAT transition before that grant would expire.
                if (!old.interrupted && !p.tcp && cpu_available && ms-old.sample<=2500 &&
                    b.fastnat && p.fastnat && old.window.active && old.window.requested &&
                    old.cpu_ms && ms-old.cpu_ms<12000 && old.hidden_counts &&
                    p.tx>b.tx && p.up>b.up && p.rx-b.rx>=32768 &&
                    unchanged(old.hidden_counts,counter()))
                    cur.handoff={old.cpu_ms+12000,old.hidden_counts};
                continue;
            }
            cur.granted=old.granted;
            cur.grant_rx=old.grant_rx;
            // Ask for software handling while the opening is still small.
            // A passive sample can never trigger a DSCP grant or establish
            // a delay. The current row must have passed every live check.
            cur.prime=!p.tcp && cpu_available && !old.cpu_ms && !old.attempted && startup_demand(b,p);
            if (old.baseline_only) continue;
            cur.window=old.window;
            if (cpu_available && old.cpu_ms && ms-old.cpu_ms<12000)
                cur.cpu_ms=old.cpu_ms;
            if (cpu_available && old.hidden_counts && ms-old.hidden_ms<30000) {
                cur.hidden_counts=old.hidden_counts;
                cur.hidden_ms=old.hidden_ms;
            }
            auto& w=cur.window;
            const auto age=ms-cur.attempted;
            const auto gain=p.rx-b.rx;
            const auto sent=p.tx-b.tx;
            const auto uploaded=p.up-b.up;
            if (!p.tcp && cpu_available && (b.fastnat || !p.fastnat) && old.handoff.until>=ms)
                cur.handoff=old.handoff;
            if (!p.tcp && cpu_available)
                cur.bulk_ms=gain>=32768 ? ms : old.bulk_ms;
            // Two simultaneous grants can consume the whole write budget.
            // Keep the PPE intent for at most one regular interval, and
            // only while this very request is still unanswered.
            // A previously flowing port can go quiet without a FASTNAT hint.
            // Confirm the wait on a fresh measurement, not on the upload
            // itself. One chance only; a gap or progress cancels it.
            const bool verify=w.verify_base && age>=500 && p.rx-w.verify_base<4096;
            if (age>=500) w.verify_base=0;
            if (cpu_available && (old.eager || verify) && w.active && !w.requested && !w.failed &&
                age<=1500 && p.rx-w.initial_rx<4096 && w.marks)
                cur.eager=unchanged(w.marks,counter());
            // Look before expiry, not when the following burst has begun.
            // Retry an inconclusive small sample once more at 128 KiB.
            if (w.active && !w.checked && w.marks && cpu_available &&
                age<3000 && p.rx-w.initial_rx>=32768) {
                const auto now=counter();
                const bool missed=missed_bulk(w.marks,now,p.rx-w.initial_rx);
                w.checked=missed || !now || regressed(*w.marks,*now) || p.rx-w.initial_rx>=128*1024;
                cur.hidden_counts=missed ? now : MarkCount{};
                cur.hidden_ms=ms;
            }
            // PPE can start seeing packets later than the initial lease.
            // One fresh grant near expiry only while THIS transfer is
            // still growing and the rules still miss the bulk of it.
            // A poll after expiry may already include the NEXT burst.
            const auto in_window=(age>3000 ? b.rx : p.rx)-w.initial_rx;
            bool extend=false;
            if (w.active && w.requested && !w.single_window && cpu_available &&
                age>=2850 && age<=3500 && gain>=32768 && cur.hidden_counts) {
                const auto now=counter();
                // Re-evaluate the whole window. A single packet can
                // arrive AFTER the initial check, not only before it.
                extend=now && !regressed(*cur.hidden_counts,*now) &&
                       missed_bulk(w.marks,now,in_window);
                if (extend) {
                    cur.hidden_counts=now;
                    cur.hidden_ms=ms;
                }
            }
            // A quiet QUIC port can deliver the next clip in a paced
            // ~4 s burst. A hit on the shared counter doesn't mean the
            // clip has finished. Cover the tail once, on this tuple only.
            if (w.active && w.refill && !w.single_window) {
                if (gain<32768 || !sent || !uploaded || uploaded>=4096+128*sent)
                    w.refill=false;
                else if (++w.advances>=3 && age>=2500 && age<=3500 &&
                         p.rx-w.initial_rx>=256*1024 && w.marks) {
                    const auto now=counter();
                    if (now && !regressed(*w.marks,*now)) extend=true;
                }
            }
            // A bridge can replace the grant before 3 s. Report the first
            // interval separately and rebase both counters on the same tick.
            const auto finish=[&]() {
                const auto before=w.marks, after=counter();
                const bool data=in_window>=4096;
                const bool valid=before && after && !regressed(*before,*after);
                const bool missed=missed_bulk(before,after,in_window);
                // A shared hit (possibly a tiny reply or a different
                // download) cannot turn a silent port into a success.
                const char* status=!valid ? "3" : !data ? "0" :
                    after->marked>before->marked ? (missed ? "7" : "2") :
                    after->seen>before->seen ? "4" : w.requested ? "5" :
                    w.failed ? "6" : "1";
                output+="K "+id+" "+status+"\n";
                // The first sample beyond expiry may already show recovery,
                // even though it cannot be counted inside the interval.
                if (cpu_available && w.bridged && valid && !data && age>=3000 && gain<4096)
                    cur.silent_ms=ms;
                if (!valid) cur.handoff={};
                if (cpu_available && w.requested && missed) {
                    // The FASTNAT hint and the first visible packet can
                    // change on adjacent polls. While closing THIS window
                    // only, incorporate its confirmed partial hit into the
                    // existing handoff. Never move its deadline or accept a
                    // later change to the shared counters as evidence.
                    if (cur.handoff.marks && !p.fastnat && w.single_window &&
                        after->marked>before->marked && unchanged(cur.handoff.marks,before))
                        cur.handoff.marks=after;
                    cur.hidden_counts=after;
                    cur.hidden_ms=ms;
                } else if (!unchanged(cur.hidden_counts,after)) cur.hidden_counts.reset();
                w={};
            };
            if (w.active && age>=3000) finish();
            // Ultra: the exact tuple can lose FASTNAT several seconds AFTER
            // its CPU request. A missed window followed by that transition
            // gets one opportunity to cover the continuing transfer. This
            // is not proof of offload or permission to renew while idle.
            if (!p.tcp && cpu_available && b.fastnat && !p.fastnat) {
                if (cur.cpu_ms && cur.hidden_counts && ms-cur.hidden_ms<12000)
                    cur.handoff={cur.cpu_ms+12000,cur.hidden_counts};
                if (cur.handoff.until>ms+3500) cur.handoff.until=ms+3500;
            }
            cur.refresh=cur.cpu_ms && ms-cur.cpu_ms>=9100 && gain>=32768 && sent && uploaded &&
                        cur.hidden_counts && ms-cur.hidden_ms<12000;
            // Stream requests can fit in one TCP segment. Reserve more
            // than both maximum IPv4/TCP headers for *every* packet,
            // then require actual upload even in a long train of ACKs.
            const bool request=p.tcp ? sent && uploaded>=1024+128*sent :
                                     sent>=3 && uploaded>=2048+128*sent;
            // A confirmed recovery is a decision, not a missing watcher.
            // Do not renew that same wait through the fallback. Preserve
            // existing grants and independent new uploads on this port.
            if (answered && vote->id==id && !request) {
                cur.quiet=gain<4096;
                cur.flowing=gain>=256*1024;
                cur.slow=p.slow;
                continue;
            }
            const bool burst=request && gain<1024;
            // On an established video port the next request can be the
            // next Short. Don't spend another poll waiting for its reply.
            // Evaluate each exact tuple: other downloads may be prefetches.
            cur.quiet=gain<4096;
            cur.flowing=gain>=256*1024;
            const bool strong=request && uploaded>=(p.tcp ? 2048+128*sent : 8192);
            // A confirmed socket can sit at just the handshake for seconds.
            // A large new request after silence need not wait for 128 KiB.
            // A dedicated TCP watch starts only after 8 KiB. Its first
            // fresh, unanswered upload need not wait for an idle baseline.
            const bool cold=strong && (old.quiet || (p.tcp && gain<4096)) &&
                            b.rx>=8192 && b.rx<128*1024 && gain<32768;
            // One QUIC connection can serve the previous clip and the next
            // request concurrently. Require a pronounced drop in delivery.
            const bool overlap=strong && old.flowing && gain<128*1024;
            const bool resumed=old.quiet && strong && gain<256*1024;
            // A swipe on a warm QUIC socket can put the request and a
            // partial first chunk into one poll. Limit the extra window
            // to a distinct upload after silence, never mere download ACKs.
            const bool partial_fill=!p.tcp && old.quiet && strong && ms-old.sample>=750 && b.rx>=1024*1024 &&
                                    gain>=256*1024 && gain<512*1024;
            const bool recent=cur.cpu_ms || cur.hidden_counts;
            const bool lead=old.quiet && (p.tcp ?
                (request && b.rx>=128*1024 && gain>=4096 && gain<128*1024 && (strong || recent)) :
                (((b.rx>=128*1024 || opening(b)) && short_lead(sent,uploaded,gain)) ||
                 (recent && b.rx>=128*1024 && repeat_lead(sent,uploaded,gain))));
            // A pre-opened video socket may have only the handshake.
            // A dense request after silence is not a train of tiny ACKs.
            const bool compact_start=!p.tcp && old.quiet && burst && b.rx>=8192 &&
                                     b.rx<32768 && sent<=6 && uploaded>=512*sent && !strong;
            const bool early=compact_start || lead || cold || overlap || (b.rx>=128*1024 && request &&
                (cur.quiet || resumed));
            // The first bulk reply can already be in the counters by
            // the time we detect the next upload. Reserve at most one
            // low-priority candidate across all viewers, never on a timer.
            if (!p.tcp && cpu_available && read && b.rx>=1024*1024) {
                cur.refill=old.refill;
                if (cur.refill.observe(b,p,ms,old.quiet,request) &&
                    !refill && !w.active && (!cur.attempted || age>=3000) &&
                    (!cur.previous_attempt || ms-cur.previous_attempt>=8000) && counter())
                    refill=&id;
            }
            // Two consecutive quiet windows on this exact socket. Prepare
            // only its next real request, never just because a timer fired.
            const bool silent=cpu_available && old.silent_ms && ms-old.silent_ms<30000;
            // A previous per-flow PPE request can itself remove the
            // FASTNAT hint. A compact, unanswered retry after BOTH
            // intervals is stronger evidence than the missing flag.
            const bool retry=silent && old.quiet && early &&
                             (strong || lead || (request && b.fastnat && p.fastnat) ||
                              (burst && uploaded>=512*sent));
            if (silent && !retry && cur.quiet) cur.silent_ms=old.silent_ms;
            if (burst) cur.waiting=ms;
            else if (old.waiting && ms-old.waiting<500 && gain<4096) cur.waiting=old.waiting;
            const bool waiting=old.waiting && ms-old.waiting>=500 && gain<4096;
            cur.slow=p.slow;
            const bool slow=p.slow && !old.slow && gain>=4096 && gain<256*1024;
            // A lease can expire entirely in silence. One more lease on
            // the first actual response, never every second during idle.
            const bool late=old.late && ms-old.late<=10000;
            if (late && p.rx-old.delayed_base<4096) {
                cur.late=old.late;
                cur.delayed_base=old.delayed_base;
                cur.bridge=old.bridge;
            }
            // Bridge a short/empty first window once, *before* the large
            // response rather than trying to mark data already delivered.
            // With a recent software lease the first three seconds are
            // already covered. Spend the second grant near expiry, not a
            // full poll early. Allow one more poll only when the CPU
            // lease will still cover the bridge plus scheduling jitter.
            const bool covered=!p.tcp && old.window.requested && cur.cpu_ms &&
                               old.bulk_ms && old.late>=old.bulk_ms && old.late-old.bulk_ms<=12000 &&
                               ms-cur.cpu_ms<12000-3000-2*1500;
            // If the deferred poll catches the start of a reply, cover
            // its remaining data. A full chunk needs no extra grant.
            const bool filling_at_edge=covered && old.bridge && late && !cur.late &&
                                       ms-old.late>=2500 && ms-old.late<=3500 && gain<256*1024;
            const bool native_bridge=filling_at_edge || (cur.bridge && ms-old.late>=(covered ? 2500 : 1800) &&
                                     ms-old.late<=3500);
            // The sidecar confirms demand independently of the heuristic
            // that opened the window. It may own one unanswered renewal,
            // never a forecast, a partial transfer or a second renewal.
            const bool pilot_bridge=pilot && !vote->slow && w.active && !w.single_window &&
                !w.bridged && old.late==cur.attempted && age>=(covered ? 2500 : 1800) &&
                p.rx-w.initial_rx<4096;
            const bool bridge=native_bridge || pilot_bridge;
            const bool returning=late && !old.bridge && !cur.late && ms-old.late>=3000 && gain<256*1024;
            // A three-tick interval can be 2997 ms. Allow a new burst
            // during the last half-second, not a fresh 3 s of waiting.
            // Retain a strong request held at a budget boundary, never
            // the old permission. Recheck all limits and the same tuple.
            const bool pending=old.pending_ms && ms-old.pending_ms<=1500 &&
                               p.rx-old.pending_rx<(old.compact_pending ? 4096 : 256*1024);
            // Ultra 00:01:00: 2901 B in five packets on the same live
            // socket after a gap. The half-tick used to consume "waiting"
            // before the 6 s cooldown elapsed. Recheck the 2/8 s cap below.
            const bool dense_retry=!p.tcp && (old.rebased || old.quiet) && b.rx>=1024*1024 &&
                                   burst && !strong && sent<=6 && uploaded>=512*sent;
            const bool fresh_retry=old.rebased && dense_retry;
            const auto cooldown=bridge ? 1800 :
                ((early && (old.quiet || overlap || fresh_retry)) || pending ? 2500 : returning ? 3000 : 6000);
            // At most two grants per tuple per eight seconds, including
            // renewals. Never turn ongoing ACKs into permanent priority.
            // Confirm the transition with a second fresh sample. A gap,
            // disappearing tuple, different counters or a return to the
            // old path cannot grant priority on their own.
            const bool handoff=cur.handoff.marks && !b.fastnat && !p.fastnat && !w.active &&
                               gain>=32768 && sent && uploaded && unchanged(cur.handoff.marks,counter());
            // A confirmed request can reuse a recent grant. Do not write a
            // second lease just to get a V. Transfer a due renewal to the
            // sidecar, keeping the very same expiry and all native limits.
            if (pilot && w.active && !bridge && !extend && age<2500) {
                decision="covered";
                continue;
            }
            const bool native=early || pending || waiting || slow || returning || native_bridge || extend || handoff;
            if (!pilot && !native) {
                if (!partial && partial_fill && !w.active &&
                    (!cur.attempted || age>=3000) &&
                    (!cur.previous_attempt || ms-cur.previous_attempt>=8000)) partial=&id;
                continue;
            }
            const auto retry_after=handoff || (pilot && cooldown>3000) ? 3000 : cooldown;
            if (issued_>=2 ||
                (cur.previous_attempt && ms-cur.previous_attempt<8000) ||
                (!extend && cur.attempted && age<retry_after)) {
                if (pilot) decision=w.active ? "covered" : issued_>=2 ? "budget" : "cooldown";
                if (pending || (early && (strong || lead || retry || dense_retry) && (!cur.attempted || age>=2500))) {
                    cur.pending_ms=pending ? old.pending_ms : ms;
                    cur.pending_rx=pending ? old.pending_rx : p.rx;
                    cur.compact_pending=pending ? old.compact_pending : dense_retry;
                    if (retry && cur.quiet) cur.silent_ms=old.silent_ms;
                }
                continue;
            }
            const bool renewing=w.active || bridge || extend;
            if (w.active) finish();
            const bool ok=grant(id,cur);
            if (pilot) {
                decision=!ok ? "write_error" : renewing ? "renewed" : "applied";
                output+="V "+id+(ok ? " 1\n" : " 0\n");
            }
            if (pilot && !native && !ok) {
                cur.attempted=old.attempted;
                cur.previous_attempt=old.previous_attempt;
            }
            if (ok && read) {
                const auto& baseline=w.marks;
                w.bridged=bridge && !filling_at_edge && old.window.active && old.window.marks && baseline &&
                          !regressed(*old.window.marks,*baseline);
                // On an overlapping transfer we cannot attribute continued
                // bytes to the new request. Reserve the next slot for a
                // real burst, not an automatic extension of the old clip.
                cur.window.single_window=extend || overlap || pending || bridge || (pilot && !native);
                w.refill=!p.tcp && early && old.quiet && strong && b.rx>=1024*1024 &&
                         uploaded>=4096+128*sent && gain<256*1024;
                // Keenetic exposes eligibility, NOT proof of hardware
                // forwarding. Only advance PPE for an already delayed,
                // established video socket, never on this flag alone.
                const bool filling=gain>=32768 && p.rx>=128*1024 &&
                                   (slow || (early && strong) || pending);
                const bool stalled=old.quiet && early && strong && gain<4096;
                // Once data is flowing, require the normal counter evidence
                // instead of extending PPE solely because it was active.
                const bool renew=cur.cpu_ms && gain<4096 && (bridge || (early && old.quiet) || pending);
                // A compact post-buffer request can be followed by the
                // entire reply in the very next sample. Prepare the same
                // port now only with two FASTNAT hints and prior bulk.
                const bool compact=old.quiet && burst && uploaded>=512*sent;
                const bool preloaded=!p.tcp && compact && b.rx>=1024*1024;
                cur.eager=cpu_available && baseline && !extend &&
                    (cur.prime || retry || (pending && silent) || renew ||
                     (b.fastnat && p.fastnat && (lead || stalled || cold || filling || preloaded)));
                // Short clips also request ~2.8 KiB in four packets.
                // Use the compact-retry density only after recent payload
                // and silence. ACK trains and answered bursts do not arm it.
                const bool recent_payload=old.bulk_ms && ms-old.bulk_ms<=12000;
                if (cpu_available && !p.tcp && !cur.eager && baseline &&
                    !bridge && !extend && b.rx>=1024*1024 && recent_payload &&
                    (compact || stalled || (overlap && gain<4096)))
                    w.verify_base=b.rx;
            }
            if (!ok) {
                cur.window={};
                // A failed rule check during a rebuild did not grant a
                // lease. Admit one retry, still checking the hooks and
                // counting each write against the per-tick budget.
                if (early && (strong || lead || retry) && !pending && !extend) {
                    cur.attempted=old.attempted;
                    cur.previous_attempt=old.previous_attempt;
                    cur.pending_ms=ms;
                    cur.pending_rx=p.rx;
                    if (retry && cur.quiet) cur.silent_ms=old.silent_ms;
                }
            }
            cur.late=0;
            cur.bridge=false;
            if (ok && (early || waiting || slow) && !returning && !bridge && !extend) {
                cur.late=ms;
                cur.delayed_base=p.rx;
                // If this upload followed a prefix, leave the second
                // slot for a new exchange after silence. A blind bridge
                // here exhausted the 2/8 s budget just before recovery.
                // A compact pre-media request gets an earlier window,
                // not a second one merely because nothing came back.
                cur.bridge=!compact_start && !fresh_retry && (early || (slow && b.rx>=128*1024)) &&
                           !(burst && cur.refill.demand==ms);
            }
        }
        // A partially filled stream must never take a write from a
        // waiting one, even if it happens to be first in map order.
        if (partial && !issued_) {
            auto& cur=next.at(*partial);
            if (grant(*partial,cur) && read) {
                cur.window.single_window=true;
                cur.eager=quic_cpu && cur.window.marks && cur.last.fastnat &&
                          previous_.at(*partial).last.fastnat;
            }
        }
        // Never displace a real request. No bridge or automatic renewal
        // for the anticipatory window. Ask for software handling on the
        // exact same port now, not a poll after its first chunk arrives.
        if (refill && !issued_) {
            auto& cur=next.at(*refill);
            if (grant(*refill,cur)) {
                cur.window.single_window=true;
                cur.eager=true;
                cur.late=0;
                cur.bridge=false;
            }
        }
        // Give the actual priority requests first use of the shared budget.
        // On a repeat on this exact socket, don't wait for another 32 KiB:
        // a returning reply may be the last one before offload binds again.
        // Reuse evidence only across continuous, monotone samples with the
        // same two counters. Never renew while idle or on another port.
        for (auto& entry : next) {
            auto& cur=entry.second;
            auto& w=cur.window;
            const bool cpu_available=cur.last.tcp ? tcp_cpu : quic_cpu;
            if (!w.active || w.requested || w.failed || !cpu_available) continue;
            if (!cur.eager && !cur.hidden_counts) continue;
            if (!cur.eager && !unchanged(cur.hidden_counts,counters(cur.last.tcp))) {
                cur.hidden_counts.reset();
                continue;
            }
            // Cover the whole new 3 s grant plus one valid poll (<=1.5 s),
            // not just the instant when it was requested. In particular
            // a silent bridge can straddle the end of the 12 s CPU lease.
            if (cur.cpu_ms && ms-cur.cpu_ms<12000-3000-1500) {
                w.requested=true;
                continue;
            }
            if (issued_>=2) continue;
            ++issued_;
            w.requested=run(Args{"ipset","add",cur.last.tcp ? tcp_cpu_name : cpu_name,
                                 cur.last.member,"timeout",cpu_seconds,"-exist"});
            if (w.requested) cur.cpu_ms=ms;
            else w.failed=true;
        }
        // Lowest priority in the existing write budget. Never grant DSCP
        // here. Refresh only while a recently missed transfer is still
        // bidirectional, with no reset or new hit since that observation.
        for (auto& [id,cur] : next) {
            if (issued_>=2) break;
            if (cur.window.failed || cur.cpu_ms==ms) continue;
            if (cur.prime && !cur.attempted) {
                if (!counters(cur.last.tcp)) continue;
            } else if (!cur.refresh || !unchanged(cur.hidden_counts,counters(cur.last.tcp))) continue;
            ++issued_;
            if (run(Args{"ipset","add",cur.last.tcp ? tcp_cpu_name : cpu_name,
                         cur.last.member,"timeout",cpu_seconds,"-exist"}))
                cur.cpu_ms=ms;
        }
        // A watch can lose its priority suffix for a poll. Keep only the
        // cooldown, not the proof, and report an interrupted observation
        // instead of silently losing the result or renewing on stale data.
        for (const auto& [id,old] : previous_) {
            if (next.count(id) || !old.attempted) continue;
            if (old.window.active) output+="K "+id+" 3\n";
            if (ms<=old.sample || ms-old.attempted>=8000) continue;
            auto& cooldown=next[id];
            cooldown.last=old.last;
            cooldown.sample=old.sample;
            cooldown.interrupted=true;
            cooldown.attempted=old.attempted;
            cooldown.previous_attempt=old.previous_attempt;
        }
        if (quic_cpu) for (const auto& [id,p] : openings) {
            if (next.count(id) || !opening(p)) continue;
            auto& base=next[id];
            base.last=p;
            base.sample=ms;
            base.baseline_only=true;
        }
        if (fresh) output+="Z "+vote->id+" "+std::to_string(vote->sample)+" "+
            (decision ? decision : "unavailable")+"\n";
        previous_=std::move(next);
        return reply;
    }
};

} // namespace keen_pbr3::video_priority
