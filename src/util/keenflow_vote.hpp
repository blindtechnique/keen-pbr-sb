#pragma once

#include <array>
#include <charconv>
#include <cstdint>
#include <cstdlib>
#include <fcntl.h>
#include <optional>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

namespace keen_pbr3::video_priority {
// The watcher supplies evidence, never an address/port to put in a rule.
// One vote is bound to the exact preceding sample. No persistent owner.
struct KeenFlowVote {
    std::string client, id;
    std::int64_t sample{};
    std::uint64_t tx{},up{},rx{};
    bool tcp{},slow{},startup{},retry{};

    template<class Row>
    bool matches(const std::string& key, const Row& old) const {
        return id==key &&
               old.member.compare(0,client.size()+1,client+",")==0 && old.tcp==tcp &&
               old.tx==tx && old.up==up && old.rx==rx;
    }
    // Only a distinct measured startup can survive a paced partial reply.
    // Byte counts are a reason to stop the extra lease, not proof of playback.
    bool progressed(std::uint64_t gain) const {
        return retry ? gain >= 1024u : gain >= (startup ? 1024u : slow ? 256u : 32u)*1024u;
    }
};

inline std::optional<KeenFlowVote> parse_vote(const std::string& data,
        const std::string& client, const std::string& generation) {
    if (client.empty() || client.size()>15 || data.size()>192 || data.empty() ||
        data.find('\n')!=data.size()-1)
        return {};
    std::istringstream input(data);
    KeenFlowVote vote;
    std::string version,gen,stamp,proto,tx,up,rx,kind,tail;
    if (!(input>>version>>gen>>stamp>>vote.client>>vote.id>>proto>>tx>>up>>rx>>kind) ||
        input>>tail || version!="KF1" || gen!=generation || vote.client!=client ||
        (proto!="tcp" && proto!="udp") ||
        (kind!="slow" && kind!="wait" && kind!="startup" && !(kind=="retry" && proto=="udp"))) return {};
    auto number=[](const std::string& s,auto& n) {
        if (s.empty() || s[0]<'0' || s[0]>'9') return false;
        const auto end=s.data()+s.size();
        const auto r=std::from_chars(s.data(),end,n);
        return r.ec==std::errc{} && r.ptr==end;
    };
    std::uint32_t id{};
    if (!number(stamp,vote.sample) || !vote.sample || !number(vote.id,id) || !id ||
        !number(tx,vote.tx) || !number(up,vote.up) || !number(rx,vote.rx)) return {};
    vote.tcp=proto=="tcp";
    vote.retry=kind=="retry";
    vote.startup=kind=="startup";
    vote.slow=kind=="slow" || vote.startup;
    return vote;
}

inline std::optional<KeenFlowVote> read_keenflow_vote(const std::string& generation) {
    const auto client=std::getenv("KEEN_PBR_KEENFLOW_CLIENT");
    if (!client || !*client) return {};
    const int fd=::open("/var/run/keenflow-priority",O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    if (fd<0) return {};
    std::array<char,193> buf{};
    struct stat s{};
    const auto size=::fstat(fd,&s)==0 && S_ISREG(s.st_mode) && s.st_uid==0 &&
        !(s.st_mode&0077) && s.st_nlink==1 && s.st_size>0 && s.st_size<=192
        ? ::read(fd,buf.data(),buf.size()) : -1;
    ::close(fd);
    if (size<=0 || size!=s.st_size) return {};
    return parse_vote(std::string(buf.data(),size),client,generation);
}
} // namespace keen_pbr3::video_priority
