#include "../src/util/nfqws_rotator_state.hpp"
#include "../src/util/nfqws_video_sampler.hpp"
#include "../src/util/keenflow_retry.hpp"
#include "../src/api/nfqws_status_view.hpp"
#include "../src/util/nfqws_cdn.hpp"

#include <doctest/doctest.h>

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <map>
#include <sstream>
#include <stdexcept>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

namespace keen_pbr3 {
namespace {

namespace fs = std::filesystem;

constexpr NfqwsProcessGeneration kGeneration{321, 987654};

TEST_CASE("KeenFlow accepts evidence only for the selected client, generation and protocol") {
    using namespace video_priority;
    const std::string client="192.168.50.10";
    const std::string line="KF1 5-9 2000 "+client+" 7 udp 32 22000 900000 retry\n";
    auto vote=parse_vote(line,client,"5-9");
    REQUIRE(vote.has_value());
    CHECK(vote->retry);
    CHECK_FALSE(vote->progressed(1023));
    CHECK(vote->progressed(1024));
    CHECK_FALSE(parse_vote(line,"","5-9"));
    CHECK_FALSE(parse_vote(line,"192.168.50.11","5-9"));
    CHECK_FALSE(parse_vote(line,client,"5-10"));
    CHECK_FALSE(parse_vote(line+line,client,"5-9"));
    CHECK_FALSE(parse_vote("KF1 5-9 2000 "+client+" 7 tcp 32 22000 900000 retry\n",client,"5-9"));
}

TEST_CASE("KeenFlow recovery is opt-in, per device, time-limited and not retried on missing support") {
    using namespace video_priority;
    const std::string client="192.168.50.10";
    Point point{client+",udp:51000,198.51.100.8",32,22000,900000};
    RetryWindow window;
    std::vector<Args> calls;
    auto fake=[&](const Args& args) { calls.push_back(args); return 0; };
    const std::time_t now=1800000000;
    CHECK(std::string(window.arm(point,1000,now,"",fake))=="retry_disabled");
    CHECK(std::string(window.arm(point,1000,now,"192.168.50.11",fake))=="retry_disabled");
    point.tcp=true;
    CHECK(std::string(window.arm(point,1000,now,client,fake))=="retry_disabled");
    point.tcp=false;
    REQUIRE(calls.empty());
    CHECK(std::string(window.arm(point,1000,now,client,fake))=="retry_armed");
    window.expire(5999,fake);
    REQUIRE(calls.size()==1);
    window.expire(6000,fake);
    REQUIRE(calls.size()==2);
    auto removal=calls.front();
    removal.at(3)="-D";
    CHECK(calls.back()==removal);
    CHECK_FALSE(window.pending());
    CHECK(std::string(window.arm(point,6000,now+5,client,fake))=="retry_cooldown");
    CHECK(std::string(window.arm(point,61000,now+60,client,[&](const Args& args) {
        calls.push_back(args);
        return 2;
    }))=="retry_unavailable");
    CHECK(calls.size()==3);
}

TEST_CASE("nfqws status uses the active config and matching process generation") {
    std::istringstream configured("# NFQUEUE_NUM=66\nNFQUEUE_NUM=\"781\"\n");
    CHECK(nfqws_status::queue_number(configured) == 781);
    CHECK(nfqws_status::queue_number(configured.str()) == 781);
    CHECK(nfqws_status::queue_number("NFQUEUE_NUM=0") == 0);
    CHECK(nfqws_status::queue_number("NFQUEUE_NUM=12345678901234567890") == 300);
    std::istringstream missing("NFQUEUE_NUM=70000\n");
    CHECK(nfqws_status::queue_number(missing) == 300);
    const std::string row = "100 pool 192.0.2.1 tcp 1 2 timeout 65536\n";
    CHECK(nfqws_status::rotator_events(kGeneration, "321-987653\n" + row).empty());
    const auto events = nfqws_status::rotator_events(kGeneration, "321-987654\n" + row);
    REQUIRE(events.size() == 1);
    CHECK(events.at(0).at("next") == 2);
}

TEST_CASE("video accounting uses original client and reply bytes; stale and ambiguous samples fail closed") {
    const std::string row = "ipv4 2 udp 17 60 src=192.0.2.5 dst=192.0.2.10 sport=5555 dport=443 packets=41 bytes=8192 "
        "src=192.0.2.10 dst=198.51.100.4 sport=443 dport=4567 packets=1422 bytes=1734949 [ASSURED]\n";
    const auto sample = [](std::string rows, int now=100) {
        std::istringstream watch("100 42-123\n7 192.0.2.5 5555 192.0.2.10\n");
        std::istringstream table(rows);
        return sample_video_counters(watch,table,now);
    };
    CHECK(sample(row) == "42-123 100\n7 41 1734949\n");
    CHECK(sample(row+row) == "42-123 100\n");
    auto other = row;
    other.replace(other.find("5555"), 4, "55550");
    other.replace(other.find("4567"), 4, "5555");
    CHECK(sample(other + row) == "42-123 100\n7 41 1734949\n");
    other.replace(other.find("55550"), 5, "5555");
    other.replace(other.find("192.0.2.5"), 9, "192.0.2.6");
    CHECK(sample(other + row) == "42-123 100\n7 41 1734949\n");
    std::istringstream reused("100 42-123\n7 192.0.2.5 5555 192.0.2.10\n"
                              "8 192.0.2.5 5555 192.0.2.11\n"
                              "9 192.0.2.5 5555 192.0.2.11\n");
    std::istringstream table(row);
    CHECK(sample_video_counters(reused, table, 100) == "42-123 100\n7 41 1734949\n");
    CHECK(sample(row,106).empty());
    CHECK(sample(row.substr(0,row.find("bytes=1734949"))) == "42-123 100\n");
    std::istringstream watch("100 42-123\n1 2001:db8::1 77 2001:db8::2\n");
    std::istringstream ipv6("ipv6 10 udp 17 60 src=2001:db8:0::1 dst=2001:db8::2 sport=77 dport=443 packets=5 bytes=1 "
        "src=2001:db8::2 dst=2001:db8::1 sport=443 dport=77 packets=15 bytes=9874\n");
    CHECK(sample_video_counters(watch,ipv6,100) == "42-123 100\n1 5 9874\n");
}

std::string snapshot(std::uint64_t sequence,
                     std::int64_t observed_at,
                     const std::string& pools,
                     std::uint64_t pool_count,
                     std::uint64_t tracked_total,
                     bool truncated = false,
                     NfqwsProcessGeneration generation = kGeneration) {
    return "V1\t" + std::to_string(sequence) + "\t" +
           std::to_string(generation.pid) + "\t" +
           std::to_string(generation.start_ticks) + "\t" +
           std::to_string(observed_at) + "\t" +
           (truncated ? "1\n" : "0\n") + pools + "END\t" +
           std::to_string(sequence) + "\t" +
           std::to_string(pool_count) + "\t" +
           std::to_string(tracked_total) + "\n";
}

NfqwsRotatorStateSelection selection_at(std::int64_t now) {
    NfqwsRotatorStateSelection selection;
    selection.reporter_expected = true;
    selection.process_generation = kGeneration;
    selection.process_age_seconds = 60;
    selection.now_unix = now;
    return selection;
}

struct TemporaryDirectory {
    fs::path path;

    TemporaryDirectory() {
        char pattern[] = "/tmp/keen-pbr-rotator-state-XXXXXX";
        const auto created = ::mkdtemp(pattern);
        if (!created) throw std::runtime_error("mkdtemp failed");
        path = created;
    }

    ~TemporaryDirectory() {
        std::error_code error;
        fs::remove_all(path, error);
    }
};

void write_file(const fs::path& path, const std::string& content) {
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    REQUIRE(output.good());
    output << content;
    output.close();
    REQUIRE(output.good());
    REQUIRE(::chmod(path.c_str(), 0644) == 0);
}

} // namespace

TEST_CASE("nfqws rotator snapshot exposes a slot only for a unanimous pool") {
    const auto parsed = parse_nfqws_rotator_snapshot(snapshot(
        7, 1000,
        "P\t79745f746370\t3\t3=3\t9=3\t0=2,1=1\n",
        1, 3));

    REQUIRE_MESSAGE(parsed.snapshot.has_value(), parsed.error);
    REQUIRE(parsed.snapshot->pools.size() == 1U);
    const auto& pool = parsed.snapshot->pools.front();
    CHECK(pool.key == "yt_tcp");
    CHECK(pool.tracked_targets == 3U);
    CHECK(pool.unanimous_slot() == 3U);
    CHECK(pool.unanimous_slot_count() == 9U);
    CHECK_FALSE(pool.unanimous_pending_failures().has_value());
    CHECK(pool.max_pending_failures() == 1U);
    CHECK(pool.pending_failure_histogram ==
          std::map<std::uint32_t, std::uint64_t>{{0U, 2U}, {1U, 1U}});
}

TEST_CASE("nfqws rotator snapshot preserves divergent host-level slots") {
    const auto parsed = parse_nfqws_rotator_snapshot(snapshot(
        8, 1000,
        "P\t6d61696e5f746370\t3\t1=2,3=1\t9=3\t0=1,1=2\n"
        "P\t79745f71756963\t2\t2=2\t7=1,9=1\t0=2\n",
        2, 5));

    REQUIRE_MESSAGE(parsed.snapshot.has_value(), parsed.error);
    REQUIRE(parsed.snapshot->pools.size() == 2U);
    const auto& main = parsed.snapshot->pools[0];
    CHECK(main.key == "main_tcp");
    CHECK_FALSE(main.unanimous_slot().has_value());
    CHECK(main.slot_histogram ==
          std::map<std::uint32_t, std::uint64_t>{{1U, 2U}, {3U, 1U}});
    CHECK(main.unanimous_slot_count() == 9U);

    const auto& youtube = parsed.snapshot->pools[1];
    CHECK(youtube.unanimous_slot() == 2U);
    CHECK_FALSE(youtube.unanimous_slot_count().has_value());
}

TEST_CASE("nfqws rotator aggregate validation does not pair unrelated hosts") {
    // Host A may validly be on slot 2 of 2 while host B is on slot 3 of 4.
    // Separate aggregate histograms intentionally cannot preserve that
    // pairing, so comparing max(slot) with min(slot_count) would reject a
    // truthful snapshot.
    const auto parsed = parse_nfqws_rotator_snapshot(snapshot(
        9, 1000,
        "P\t6d61696e5f71756963\t2\t2=1,3=1\t2=1,4=1\t0=2\n",
        1, 2));

    REQUIRE_MESSAGE(parsed.snapshot.has_value(), parsed.error);
    REQUIRE(parsed.snapshot->pools.size() == 1U);
    CHECK_FALSE(parsed.snapshot->pools.front().unanimous_slot().has_value());
    CHECK_FALSE(
        parsed.snapshot->pools.front().unanimous_slot_count().has_value());
}

TEST_CASE("nfqws rotator state chooses the newest complete double buffer") {
    auto selection = selection_at(1010);
    selection.snapshot_candidates = {
        snapshot(11, 1008,
                 "P\t79745f746370\t1\t2=1\t9=1\t0=1\n", 1, 1),
        "V1\t12\t321\t987654\t1009\t0\n"
        "P\t79745f746370\t1\t3=1\t9=1\t0=1\n",
    };

    const auto state = select_nfqws_rotator_state(selection);
    CHECK(state.status == NfqwsRotatorStateStatus::ready);
    REQUIRE(state.snapshot.has_value());
    CHECK(state.snapshot->sequence == 11U);
    CHECK(state.snapshot->pools.front().unanimous_slot() == 2U);
}

TEST_CASE("nfqws rotator state fences snapshots by pid and start ticks") {
    auto selection = selection_at(1010);
    selection.process_age_seconds = 5;
    selection.snapshot_candidates = {
        snapshot(9, 1009, {}, 0, 0, false, {322, 987654}),
        snapshot(10, 1009, {}, 0, 0, false, {321, 987655}),
    };

    auto state = select_nfqws_rotator_state(selection);
    CHECK(state.status == NfqwsRotatorStateStatus::warming_up);
    CHECK_FALSE(state.snapshot.has_value());

    selection.process_age_seconds = 60;
    state = select_nfqws_rotator_state(selection);
    CHECK(state.status == NfqwsRotatorStateStatus::stale);
    CHECK_FALSE(state.snapshot.has_value());
}

TEST_CASE("nfqws rotator state distinguishes unsupported warming and stale") {
    auto selection = selection_at(1100);
    selection.reporter_expected = false;
    CHECK(select_nfqws_rotator_state(selection).status ==
          NfqwsRotatorStateStatus::unsupported);

    selection.reporter_expected = true;
    selection.process_generation.reset();
    CHECK(select_nfqws_rotator_state(selection).status ==
          NfqwsRotatorStateStatus::stale);

    selection.process_generation = kGeneration;
    selection.process_age_seconds = 3;
    CHECK(select_nfqws_rotator_state(selection).status ==
          NfqwsRotatorStateStatus::warming_up);

    selection.process_age_seconds = 60;
    selection.snapshot_candidates = {snapshot(4, 1000, {}, 0, 0)};
    const auto stale = select_nfqws_rotator_state(selection);
    CHECK(stale.status == NfqwsRotatorStateStatus::stale);
    REQUIRE(stale.snapshot.has_value());
    CHECK(stale.snapshot->sequence == 4U);
}

TEST_CASE("nfqws rotator snapshot carries an explicit bounded truncation flag") {
    const auto parsed = parse_nfqws_rotator_snapshot(
        snapshot(3, 1000, {}, 0, 0, true));
    REQUIRE_MESSAGE(parsed.snapshot.has_value(), parsed.error);
    CHECK(parsed.snapshot->truncated);
}

TEST_CASE("nfqws rotator snapshot rejects malformed and partial publications") {
    CHECK_FALSE(parse_nfqws_rotator_snapshot(
                    "V1\t1\t321\t987654\t1000\t0\n")
                    .snapshot.has_value());
    CHECK_FALSE(parse_nfqws_rotator_snapshot(snapshot(
                    1, 1000,
                    "P\t79745f746370\t2\t1=2\t9=2\t0=1\n",
                    1, 2))
                    .snapshot.has_value());
    CHECK_FALSE(parse_nfqws_rotator_snapshot(
                    "V1\t1\t321\t987654\t1000\t0\n"
                    "P\t79745f746370\t1\t1=1\t9=1\t0=1\n"
                    "END\t2\t1\t1\n")
                    .snapshot.has_value());
    CHECK_FALSE(parse_nfqws_rotator_snapshot(snapshot(
                    1, 1000,
                    "P\t79745f746370\t1\t1=1\t9=1\t0=1\n"
                    "P\t79745f746370\t1\t1=1\t9=1\t0=1\n",
                    2, 2))
                    .snapshot.has_value());

    const std::string oversized(kMaxNfqwsRotatorSnapshotSize + 1U, 'x');
    CHECK_FALSE(parse_nfqws_rotator_snapshot(oversized).snapshot.has_value());
}

TEST_CASE("nfqws process generation parser fences pid and start ticks") {
    const std::string process_stat =
        "321 (nfqws2 worker) S 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 "
        "19 20 21 987654 23 24\n";
    CHECK(parse_nfqws_process_stat(process_stat, 321) == kGeneration);
    CHECK_FALSE(parse_nfqws_process_stat(process_stat, 322).has_value());
    CHECK_FALSE(parse_nfqws_process_stat("321 (broken) S 1 2", 321)
                    .has_value());
}

TEST_CASE("nfqws snapshot reader accepts only bounded regular owned leaves") {
    TemporaryDirectory temporary;
    const auto valid = snapshot(1, 1000, {}, 0, 0);
    write_file(temporary.path / "rotator-state.1", valid);
    write_file(temporary.path / "ignored", valid);

    auto candidates = read_nfqws_rotator_snapshot_candidates(
        temporary.path.string());
    REQUIRE(candidates.size() == 1U);
    CHECK(candidates.front() == valid);

    fs::create_symlink(
        temporary.path / "rotator-state.1",
        temporary.path / "rotator-state.0");
    REQUIRE(fs::is_symlink(temporary.path / "rotator-state.0"));
    candidates = read_nfqws_rotator_snapshot_candidates(
        temporary.path.string());
    CHECK(candidates.size() == 1U);

    REQUIRE(fs::remove(temporary.path / "rotator-state.0"));
    fs::create_hard_link(
        temporary.path / "rotator-state.1",
        temporary.path / "rotator-state.0");
    REQUIRE(fs::hard_link_count(temporary.path / "rotator-state.1") == 2U);
    candidates = read_nfqws_rotator_snapshot_candidates(
        temporary.path.string());
    CHECK(candidates.empty());
}

TEST_CASE("nfqws snapshot reader rejects oversize non-regular and unsafe paths") {
    TemporaryDirectory temporary;
    const auto state_zero = temporary.path / "rotator-state.0";
    const auto state_one = temporary.path / "rotator-state.1";
    write_file(
        state_zero,
        std::string(kMaxNfqwsRotatorSnapshotSize + 1U, 'x'));
    REQUIRE(::mkfifo(state_one.c_str(), 0600) == 0);
    CHECK(read_nfqws_rotator_snapshot_candidates(temporary.path.string())
              .empty());

    const auto link = temporary.path.parent_path() /
                      (temporary.path.filename().string() + "-link");
    fs::create_directory_symlink(temporary.path, link);
    REQUIRE(fs::is_symlink(link));
    CHECK(read_nfqws_rotator_snapshot_candidates(link.string()).empty());
    REQUIRE(fs::remove(link));

    REQUIRE(::chmod(temporary.path.c_str(), 0777) == 0);
    CHECK(read_nfqws_rotator_snapshot_candidates(temporary.path.string())
              .empty());
}

TEST_CASE("video counters keep the same UDP and TCP tuple separate") {
    std::istringstream watch("100 42-123\n1 192.168.50.10 1234 198.51.100.12\n"
                             "2 192.168.50.10 1234 198.51.100.12 tcp\n");
    const std::string tuple = " src=192.168.50.10 dst=198.51.100.12 sport=1234 dport=443 packets=11 "
                              "bytes=1000 src=198.51.100.12 dst=192.168.50.10 sport=443 dport=1234 packets=5 bytes=";
    std::istringstream table("ipv4 2 udp 17 60" + tuple + "9874\nipv4 2 tcp 6 60 ESTABLISHED" + tuple + "1700000\n");
    CHECK(sample_video_counters(watch, table, 100) == "42-123 100\n2 11 1700000\n1 11 9874\n");
    VideoSamples details;
    for (const bool available : {false,true}) {
        std::istringstream clients("100 42-123\n1 192.168.50.10 1234 198.51.100.12 udp\n");
        auto fields = tuple;
        if (!available) fields.erase(fields.find("bytes=1000 "),11);
        std::istringstream counters("ipv4 2 udp 17 60" + fields + "9874\n");
        const auto text=sample_video_counters(clients,counters,100,&details);
        CHECK(text == std::string("42-123 100\n1 11 9874\nQ 1\n") + (available ? "U 1 1000\n" : ""));
    }
}

TEST_CASE("YouTube TCP priority requires the video signal and a unique established return path") {
    using namespace video_priority;
    const std::string tuple=" src=192.168.50.10 dst=198.51.100.8 sport=53123 dport=443 packets=53 bytes=43702 "
        "src=198.51.100.8 dst=203.0.113.1 sport=443 dport=4567 packets=16 bytes=500016 ";
    std::string flag="tcp video", state="ESTABLISHED", extra, tags="[ASSURED] [FASTNAT]";
    int now=100;
    bool ok=false;
    SUBCASE("same port also carries UDP") { ok=true; extra="ipv4 2 udp 17 42"+tuple+tags+"\n"; }
    SUBCASE("generic TCP") { flag="tcp"; }
    SUBCASE("QUIC suffix is not a TCP opt-in") { flag="tcp live"; }
    SUBCASE("no reply") { tags="[UNREPLIED]"; }
    SUBCASE("closing") { state="FIN_WAIT"; }
    SUBCASE("not established") { state="SYN_SENT"; }
    SUBCASE("multiple zones") { extra="ipv4 2 tcp 6 42 ESTABLISHED"+tuple+tags+"\n"; }
    SUBCASE("old watch") { now=103; }
    std::istringstream watch("100 42-123\n7 192.168.50.10 53123 198.51.100.8 "+flag+"\n");
    std::istringstream table("ipv4 2 tcp 6 42 "+state+tuple+tags+"\n"+extra);
    VideoSamples details;
    const auto text=sample_video_counters(watch,table,now,&details);
    CHECK(text.find("192.168.")==std::string::npos);
    REQUIRE(details.eligible.size()==(ok?1:0));
    if (ok) {
        const auto& p=details.eligible.at("7");
        CHECK(p.tcp);
        CHECK(p.fastnat);
        CHECK(p.up==43702);
        CHECK(p.member=="192.168.50.10,tcp:53123,198.51.100.8");
        CHECK(details.continued.count("7")==1);
    }
}

TEST_CASE("QUIC live priority binds only an assured, unique return tuple and keeps addresses private") {
    const std::string row = "ipv4 2 udp 17 42 src=192.168.50.10 dst=198.51.100.8 sport=53123 dport=443 packets=53 bytes=43702 "
        "src=198.51.100.8 dst=203.0.113.1 sport=443 dport=4567 packets=16 bytes=10816 [ASSURED]\n";
    const auto sample = [](std::string rows,std::string suffix="udp live",int now=100) {
        std::istringstream watch("100 42-123\n7 192.168.50.10 53123 198.51.100.8 "+suffix+"\n");
        std::istringstream table(rows);
        VideoSamples batch;
        const auto raw=sample_video_counters(watch,table,now,&batch);
        CHECK(raw.find("192.168.")==std::string::npos);
        return batch.eligible;
    };
    REQUIRE(sample(row).size()==1);
    CHECK(sample(row).at("7").member=="192.168.50.10,udp:53123,198.51.100.8");
    CHECK(sample(row,"udp slow").at("7").slow);
    CHECK_FALSE(sample(row).at("7").fastnat);
    CHECK(sample(row.substr(0,row.size()-1)+" [FASTNAT] mark=0\n").at("7").fastnat);
    CHECK_FALSE(sample(row.substr(0,row.size()-1)+" [NOT_FASTNAT]\n").at("7").fastnat);
    CHECK(sample(row,"udp").empty());
    CHECK(sample(row,"tcp live").empty());
    CHECK(sample(row,"udp live extra").empty());
    CHECK(sample(row,"udp live",103).empty());
    CHECK(sample(row.substr(0,row.find("[ASSURED]"))).empty());
    CHECK(sample(row+row).empty());
    CHECK(video_priority::member("192.168.50.10","22","198.51.100.8").empty());
    CHECK(video_priority::member("192.168.50.10","99999","198.51.100.8").empty());
    CHECK(video_priority::member("192.168.50.10","53123","10.0.0.2").empty());
    CHECK(video_priority::member("198.51.100.8","53123","198.51.100.9").empty());
}

TEST_CASE("Ultra 00:00:58: only a whole, unambiguous second walk can restore a missing live socket") {
    const auto row=[](unsigned port,unsigned rx) {
        return "ipv4 2 udp 17 42 src=192.168.50.10 dst=198.51.100.8 sport="+std::to_string(port)+
            " dport=443 packets=628 bytes=100247 src=198.51.100.8 dst=203.0.113.1 sport=443 "
            "dport=4567 packets=16 bytes="+std::to_string(rx)+" [ASSURED]\n";
    };
    const auto one=row(53010,9734763),other=row(53011,123456);
    auto scan=[](const std::string& data) {
        std::istringstream watch("100 42-123\n10 192.168.50.10 53010 198.51.100.8 udp live\n"
                                 "11 192.168.50.10 53011 198.51.100.8 udp live\n");
        std::istringstream table(data);
        VideoSamples s;
        REQUIRE_FALSE(sample_video_counters(watch,table,100,&s).empty());
        return s;
    };
    auto prior=scan(one+other);
    prior.continued.at("10").video_upload=100247;
    const auto first=scan(other);
    std::string out;
    VideoSampler sampler;
    sampler.observe(prior,10000,1,out);
    CHECK_FALSE(sampler.retry_missing(scan(one+other),11000,1));
    CHECK_FALSE(sampler.retry_missing(scan(one+one+other),11000,1));
    CHECK_FALSE(sampler.retry_missing(first,11000,10));
    CHECK_FALSE(sampler.retry_missing(first,12000,1));
    auto foreign=first;
    foreign.generation="10-456";
    CHECK_FALSE(sampler.retry_missing(foreign,11000,1));
    REQUIRE(sampler.retry_missing(first,11000,1));
    CHECK_FALSE(sampler.retry_missing(first,11001,1));
    CHECK(prior.recovers(first,prior));
    CHECK_FALSE(prior.recovers(foreign,prior));
    CHECK_FALSE(first.recovers(first,prior));
    CHECK_FALSE(scan(one+one+other).recovers(first,prior));
    CHECK_FALSE(scan(one).recovers(first,prior));
    CHECK_FALSE(scan(one+row(53011,42)).recovers(first,prior));
    CHECK_FALSE(scan(one.substr(0,one.find("[ASSURED]"))+"\n"+other).recovers(first,prior));
    CHECK_FALSE(scan(row(53010,1234)+other).recovers(first,prior));
    auto unknown=prior;
    unknown.continued.at("10").video_upload=0;
    CHECK_FALSE(prior.recovers(first,unknown));

    // At :56 a different phone socket caused an extra read. The missing
    // established row at :58 and the next burst at :00 still fit the budget.
    VideoSampler timed;
    auto start=prior;
    start.continued.at("11").tx-=9;
    start.continued.at("11").rx-=2883;
    timed.observe(start,5000,1,out);
    REQUIRE(timed.observe(prior,6000,1,out));
    timed.observe(prior,7000,1,out);
    CHECK_FALSE(timed.retry_missing(first,7100,1));
    REQUIRE(timed.retry_missing(first,8001,1));
    timed.observe(prior,8002,2,out);
    timed.observe(prior,9000,1,out);
    CHECK_FALSE(timed.retry_missing(first,10000,1));
    auto request=prior;
    request.continued.at("10").tx+=5;
    request.continued.at("10").rx+=208;
    CHECK(timed.observe(request,10001,1,out));
}

TEST_CASE("QUIC Ultra: only a live second sample can prepare the opening video socket") {
    using namespace video_priority;
    static MarkCount counts;
    counts=RuleCounts{};
    const auto sample=[](const std::string& suffix, const std::string& flags, bool duplicate=false) {
        std::istringstream watch("100 42-123\n48 192.168.50.10 53123 198.51.100.8 "+suffix+"\n");
        const std::string row="ipv4 2 udp 17 42 src=192.168.50.10 dst=198.51.100.8 sport=53123 dport=443 "
            "packets=39 bytes=33787 src=198.51.100.8 dst=203.0.113.1 sport=443 dport=4567 "
            "packets=16 bytes=10580 "+flags+"\n";
        std::istringstream table(duplicate ? row+row : row);
        VideoSamples batch;
        const auto text=sample_video_counters(watch,table,100,&batch);
        CHECK(text.find("192.168.")==std::string::npos);
        return batch;
    };
    auto first=sample("udp","");
    CHECK(first.eligible.empty());
    REQUIRE(first.openings.size()==1);
    CHECK(sample("","").continued.empty());
    CHECK(sample("udp","",true).openings.empty());
    CHECK(sample("udp live","[FASTNAT]").eligible.empty());
    auto next=sample("udp live","[ASSURED] [FASTNAT]");
    REQUIRE(next.eligible.size()==1);
    auto& p=next.eligible.at("48");
    p.tx+=55; p.up+=11455; p.rx+=181570;
    const auto exact=p.member;
    int at=11000;
    bool cpu=true, expected=false;
    SUBCASE("15:30:16 passive, then a confirmed but small first response") { expected=true; }
    SUBCASE("ordinary first reply") { p.rx+=500000; }
    SUBCASE("ACKs alone") { p.up=34519; }
    SUBCASE("no hardware hint") { p.fastnat=false; }
    SUBCASE("no active watch") { next.eligible.clear(); }
    SUBCASE("different port") { p.member=member("192.168.50.10","53014","198.51.100.8"); }
    SUBCASE("new generation") { next.generation="43-123"; }
    SUBCASE("observation gap") { at=11501; }
    SUBCASE("counters regressed") { p.tx=3; }
    SUBCASE("missing rules") { counts.reset(); }
    SUBCASE("priority only") { cpu=false; }
    Live live;
    std::vector<Args> actions;
    const auto tick=[&](const VideoSamples& frame,int ms) {
        return live.sample(frame.generation,frame.eligible,ms,false,[&](const Args& cmd) {
            actions.push_back(cmd);
            return true;
        },[]{return counts;},cpu,frame.openings);
    };
    CHECK(tick(first,10000).empty());
    CHECK(actions.empty());
    CHECK(tick(next,at).empty());
    CHECK(tick(next,at+1000).empty());
    REQUIRE(actions.size()==(expected ? 1 : 0));
    if (expected) CHECK(actions.front()==Args{"ipset","add",cpu_name,exact,"timeout","12","-exist"});
}

TEST_CASE("QUIC same-port delay leases priority without another Initial or a strategy change") {
    using namespace video_priority;
    Live live;
    std::vector<Args> actions;
    const auto apply=[&](const Args& cmd) {
        actions.push_back(cmd);
        return true;
    };
    Points rows{{"7",{"192.168.50.10,udp:53123,198.51.100.8",53,43702,10816,false}}};
    auto& p=rows.at("7");
    auto tick=[&](int ms,bool extra=false) { return live.sample("42-123",rows,ms,extra,apply); };
    tick(10000);
    p.tx+=5; p.up+=3038; p.rx+=115;
    tick(11000);
    CHECK(actions.empty());
    CHECK(tick(11500,true).empty());
    REQUIRE(actions.size()==1);
    const Args expected={"ipset","add","KpbrVideoQ4",p.member,"timeout","3","-exist"};
    CHECK(actions.front()==expected);
    CHECK(tick(12000)=="A 7 1\n");
    p.tx+=5; p.up+=4027; p.rx+=295;
    CHECK(tick(13000).empty());
    tick(14000);
    CHECK(actions.size()==1);
    for (int ms=15000;ms<=19000;ms+=1000) tick(ms);
    CHECK(actions.size()==1);
    p.slow=true; p.rx+=110000;
    CHECK(tick(20000)=="A 7 1\n");
    p.rx+=165000;
    CHECK(tick(21000).empty());
    CHECK(actions.size()==2);
}

TEST_CASE("QUIC same flow can reacquire once on actual data after an empty lease") {
    using namespace video_priority;
    Live live;
    int actions=0;
    Points rows{{"7",{"192.168.50.10,udp:53123,198.51.100.8",53,43702,10816,false}}};
    auto& p=rows.at("7");
    const auto tick=[&](int ms,bool extra=false) {
        live.sample("42-123",rows,ms,extra,[&](const Args&){ ++actions; return true; });
    };
    tick(10000);
    p.tx+=5; p.up+=3038; p.rx+=115;
    tick(11000);
    tick(11499,true);
    CHECK(actions==0);
    tick(12000);
    tick(13000);
    tick(14000);
    CHECK(actions==1);
    p.rx+=23405;
    tick(15000);
    CHECK(actions==2);
    for (int ms=16000;ms<=24000;ms+=1000) {
        p.rx+=9000;
        tick(ms);
    }
    CHECK(actions==2);
}

TEST_CASE("QUIC live priority ignores prompt replies, small ACKs, gaps, resets and recycled IDs") {
    using namespace video_priority;
    for (int scenario=0;scenario<8;++scenario) {
        Live live;
        int n=0;
        auto apply=[&](const Args&){ ++n; return false; };
        Points rows{{"9",{"192.168.50.10,udp:53123,198.51.100.8",53,43702,10816,false}}};
        auto& p=rows.at("9");
        live.sample("42-123",rows,10000,false,apply);
        p.tx+=5; p.up+=scenario==1 ? 250 : 3038; p.rx+=115;
        live.sample("42-123",rows,11000,false,apply);
        if (scenario==0) p.rx+=4096;
        if (scenario==2) p.tx=1;
        if (scenario==3) p.member="192.168.50.11,udp:53123,198.51.100.8";
        if (scenario==4) p.up=0;
        const auto result=live.sample(scenario==5?"42-124":"42-123",rows,
                                      scenario==6?13000:12000,false,apply);
        CHECK(n==(scenario==7?1:0));
        CHECK(result==(scenario==7?"A 9 0\n":""));
    }
}

TEST_CASE("Ultra 22:52:19: compact demand on a quiet QUIC port receives help on the first observation") {
    using namespace video_priority;
    for (int scenario=0;scenario<7;++scenario) {
        Live live;
        Points rows{{"24",{"192.168.50.10,udp:53124,198.51.100.8",33,26920,12221}}};
        auto& p=rows.at("24");
        int writes=0;
        const auto grant=[&](const Args& cmd) {
            CHECK(cmd[3]==p.member);
            ++writes;
            return true;
        };
        live.sample("42-123",rows,10000,false,grant);
        if (scenario!=1) live.sample("42-123",rows,11000,false,grant);
        p.tx+=4;
        p.up+=scenario==2 ? 300 : 2831;
        p.rx+=scenario==3 ? 12000 : 248;
        if (scenario==4) p.member="192.168.50.11,udp:53124,198.51.100.8";
        if (scenario==5) p.tcp=true;
        live.sample("42-123",rows,scenario==6 ? 13000 : 12000,false,grant);
        if (scenario==0) {
            for (int ms=13000;ms<=19000;ms+=1000)
                live.sample("42-123",rows,ms,false,grant);
        }
        CHECK(writes==(scenario==0 ? 1 : 0));
    }
}

TEST_CASE("Ultra 22:53:12: one paced refill extension despite shared hits, never on a stale window") {
    using namespace video_priority;
    for (int scenario=0;scenario<8;++scenario) {
        CAPTURE(scenario);
        Live live;
        Points rows{{"23",{"192.168.50.10,udp:53123,198.51.100.8",1449,107960,10582324}}};
        auto& p=rows.at("23");
        if (scenario==1) p.tcp=true;
        RuleCounts marks{50,50,64000,64000};
        std::vector<int> grants;
        auto tick=[&](int ms,unsigned sent,unsigned up,unsigned rx) {
            p.tx+=sent; p.up+=up; p.rx+=rx;
            live.sample("42-123",rows,ms,false,[&](const Args& cmd) {
                CHECK(cmd[3]==p.member);
                grants.push_back(ms);
                return true;
            },[&]{ return RuleSnapshot{marks,marks}; });
        };
        tick(10000,0,0,0);
        tick(11000,0,0,0);
        tick(12000,59,14253,159488);
        REQUIRE(grants.size()==1);
        tick(12996,59,3777,275014);
        if (scenario==2) p.rx=0;
        if (scenario==3) p.member="192.168.50.10,udp:53125,198.51.100.8";
        if (scenario!=4) tick(14000,69,4375,scenario==5 ? 1024 : 261422);
        marks=scenario==6 ? RuleCounts{} : RuleCounts{55,55,70000,70000};
        tick(15001,63,4110,scenario==7 ? 0 : 264469);
        for (int ms=16000;ms<=23000;ms+=1000) tick(ms,60,3700,180000);
        CHECK(grants.size()==(scenario==0 ? 2 : 1));
        if (!scenario) CHECK(grants.back()==15001);
    }
}

TEST_CASE("QUIC Ultra swipe: the first request can beat a multi-megabyte response on an open port") {
    using namespace video_priority;
    Live live;
    Points flows{{"6",{"192.168.50.10,udp:53123,198.51.100.8",312,16000,2345928,false}},
                 {"4",{"192.168.50.10,udp:53124,198.51.100.9",150,7000,2095918,false}}};
    std::vector<std::string> writes;
    auto tick=[&](int ms) {
        return live.sample("42-123",flows,ms,false,[&](const Args& cmd) {
            writes.push_back(cmd.at(3));
            return true;
        });
    };
    auto& a=flows.at("6");
    auto& b=flows.at("4");
    tick(10000);
    tick(11000);
    // 12:47:29: five requests, 120 B back; next poll already has 4.17 MB.
    a.tx+=5; a.up+=3025; a.rx+=120;
    CHECK(tick(12000)=="A 6 1\n");
    a.tx+=158; a.up+=5453; a.rx+=4172607;
    b.tx+=22; b.up+=15176; b.rx+=1785;
    CHECK(tick(13003)=="A 4 1\n");
    b.rx+=2260490;
    CHECK(tick(14000).empty());
    // Clock jitter at the boundary must not swallow a distinct new request.
    a.tx+=5; a.up+=3025; a.rx+=120;
    CHECK(tick(14997)=="A 6 1\n");
    for(int ms=16000;ms<=19000;ms+=1000) {
        a.tx+=5; a.up+=3025;
        CHECK(tick(ms).empty());
    }
    REQUIRE(writes.size()==3);
    CHECK(writes[0]==a.member);
    CHECK(writes[1]==b.member);
    CHECK(writes[2]==a.member);
}

TEST_CASE("QUIC Ultra: fresh slow data, ACKs and simultaneous traffic are not interchangeable") {
    using namespace video_priority;
    Live live;
    Points flows{{"6",{"192.168.50.10,udp:53123,198.51.100.8",80,16000,2345928,false}}};
    auto& a=flows.at("6");
    int n=0;
    const auto tick=[&](int ms) {
        return live.sample("42-123",flows,ms,false,[&](const Args&){++n; return true;});
    };
    tick(10000);
    tick(11000);
    SUBCASE("12:48:30: first small response, not the third slow sample") {
        a.tx+=22; a.up+=10926; a.rx+=112839;
        CHECK(tick(12000)=="A 6 1\n");
        a.tx+=17; a.up+=328; a.rx+=143999;
        tick(13000);
        a.slow=true; a.rx+=152140;
        tick(14000);
        CHECK(n==1);
    }
    SUBCASE("a full response is already here") {
        a.tx+=22; a.up+=10926; a.rx+=1024*1024;
        CHECK(tick(12000).empty());
    }
    SUBCASE("ACKs alone stay ordinary") {
        a.tx+=20; a.up+=600; a.rx+=120;
        tick(12000); tick(13000);
        CHECK(n==0);
    }
    SUBCASE("the reply arrives only in the extension; silence never renews again") {
        a.tx+=6; a.up+=3374; a.rx+=762;
        CHECK(tick(12000)=="A 6 1\n");
        CHECK(tick(13000).empty());
        CHECK(tick(13999)=="A 6 1\n");
        for(int ms=15000;ms<=25000;ms+=1000) tick(ms);
        CHECK(n==2);
    }
}

TEST_CASE("QUIC Ultra: a request and a short first response can share one poll") {
    using namespace video_priority;
    Live live;
    const auto exact=member("192.168.50.10","53014","198.51.100.8");
    Points rows{{"10",{exact,37,33102,10344,false,true}}};
    auto& p=rows.at("10");
    std::vector<Args> actions;
    auto tick=[&](int t) {
        return live.sample("42-123",rows,t,false,[&](const Args& cmd) {
            actions.push_back(cmd);
            return true;
        },[]()->MarkCount{return RuleCounts{};},true);
    };
    bool warm=true, pause=true, expected=false, cpu=true;
    unsigned packets=32, upload=4721, received=31054;
    SUBCASE("16:17:40 small opening followed by the request") { warm=false; expected=true; }
    SUBCASE("16:17:50 established port") { packets=26; upload=4563; received=30853; expected=true; }
    SUBCASE("16:18:08 another download is already flowing") {
        packets=21; upload=4002; received=36402; expected=true;
        rows["5"]={member("192.168.50.10","53015","198.51.100.8"),50,21000,10000000,false,true};
    }
    SUBCASE("QUIC ACKs while streaming") { packets=60; }
    SUBCASE("not enough upload") { packets=6; upload=3050; }
    SUBCASE("no quiet interval") { pause=false; }
    SUBCASE("bulk already arrived") { received=65536; }
    SUBCASE("no hardware hint") { cpu=false; expected=true; }
    if (warm) p.rx+=1000000;
    p.fastnat=cpu;
    tick(10000);
    if (!pause) p.rx+=50000;
    tick(11000);
    REQUIRE(actions.empty());
    if (rows.count("5")) rows.at("5").rx+=738941;
    p.tx+=packets; p.up+=upload; p.rx+=received;
    CHECK(tick(12000)==(expected?"A 10 1\n":""));
    REQUIRE(actions.size()==(expected ? (cpu ? 2 : 1) : 0));
    if (expected) CHECK(actions.front()==Args{"ipset","add",name,exact,"timeout","3","-exist"});
    if (expected && cpu) CHECK(actions.back()==Args{"ipset","add",cpu_name,exact,"timeout","12","-exist"});
    p.rx+=4196851;
    CHECK(tick(13000).empty());
}

TEST_CASE("QUIC Ultra: recognize a request before bulk delivery and during another download") {
    using namespace video_priority;
    Live live;
    Points rows{{"37",{member("192.168.50.10","53014","198.51.100.8"),26,20810,10491,false,true}}};
    auto& p=rows.at("37");
    std::vector<Args> actions;
    auto tick=[&](int t) {
        return live.sample("42-123",rows,t,false,[&](const Args& cmd) {
            actions.push_back(cmd);
            return true;
        },[]{return MarkCount{RuleCounts{}};},true);
    };
    tick(10000);
    bool expected=false, cpu=false;
    SUBCASE("14:52:40 first substantial request after a pause on a warm socket") {
        tick(11000);
        p.tx+=22; p.up+=11908; p.rx+=8491;
        expected=cpu=true;
    }
    SUBCASE("14:53:26 new request overlaps the previous response") {
        p.fastnat=false;
        p.rx+=347559;
        tick(11000);
        p.tx+=52; p.up+=11758; p.rx+=123436;
        expected=true;
    }
    SUBCASE("streaming ACKs with declining rate") {
        p.rx+=347559;
        tick(11000);
        p.tx+=52; p.up+=1701; p.rx+=123436;
    }
    SUBCASE("14:53:28 small exchange on a second socket without a video burst") {
        p.rx+=22000000;
        tick(11000); tick(11500);
        p.tx+=6; p.up+=3050; p.rx+=32878;
    }
    SUBCASE("fast response on the warm socket") {
        tick(11000);
        p.tx+=22; p.up+=11908; p.rx+=1048576;
    }
    CHECK(tick(12000)==(expected?"A 37 1\n":""));
    REQUIRE(actions.size()==(cpu?2u:expected?1u:0u));
    if (expected) CHECK(actions.front()[2]==name);
    if (cpu) CHECK(actions.back()[2]==cpu_name);
}

TEST_CASE("QUIC Ultra: keep a new request only to the next eligible tick after the two-grant cap") {
    using namespace video_priority;
    Live live;
    Points rows{{"37",{member("192.168.50.10","53014","198.51.100.8"),88,63000,1000000}}};
    auto& p=rows.at("37");
    int calls=0;
    auto tick=[&](int t) {
        return live.sample("42-123",rows,t,false,[&](const Args&) { ++calls; return true; });
    };
    tick(10000); tick(11000);
    p.tx+=48; p.up+=11680; p.rx+=131888;
    tick(12000);
    p.rx+=462292;
    tick(13000); tick(14000);
    p.tx+=20; p.up+=12000; p.rx+=163208;
    tick(15001);
    tick(16001); tick(17001); tick(18001);
    REQUIRE(calls==2);
    p.tx+=21; p.up+=11709; p.rx+=45669;
    CHECK(tick(19001).empty());
    bool expected=false;
    SUBCASE("same socket still filling") { p.rx+=206555; expected=true; }
    SUBCASE("a full response is already here") { p.rx+=1048576; }
    SUBCASE("a port was reused") { p.member=member("192.168.50.10","53456","198.51.100.8"); }
    SUBCASE("history lost") { p.tx=1; }
    SUBCASE("interrupted watch") { rows.clear(); }
    CHECK(tick(20001)==(expected?"A 37 1\n":""));
    CHECK(tick(21001).empty());
    CHECK(calls==(expected?3:2));
}

TEST_CASE("Ultra 00:01:00: a new compact QUIC upload after one missed snapshot gets its own window") {
    using namespace video_priority;
    for (int scenario=0; scenario<10; ++scenario) {
        CAPTURE(scenario);
        Live live;
        Points rows{{"10", {member("192.168.50.10","53010","198.51.100.10"),624,97601,9734677}}};
        auto& p=rows.at("10");
        std::vector<int> grants;
        auto tick=[&](int t,bool missing=false,bool extra=false) {
            return live.sample("42-123",missing ? Points{} : rows,t,extra,[&](const Args& cmd) {
                if (cmd[2]==name) grants.push_back(t);
                return true;
            },[]{return RuleSnapshot{RuleCounts{3098,3098,3873064,3873064}};},true);
        };
        // The last real media block was seven ticks before the first
        // upload. It causes the PPE confirmation at the midpoint and
        // defers the second priority window to t+2999, not t+2000.
        p.tx=599; p.up=95798; p.rx=9639380; tick(4000);
        p.tx=616; p.up=96081; p.rx=9734539; tick(5000);
        p.tx=618; p.up=96111; p.rx=9734589; tick(6000);
        p.tx=621; p.up=96855; p.rx=9734633; tick(7000);
        p.tx=624; p.up=97601; p.rx=9734677; tick(8000);
        tick(8508,false,true); tick(9000); tick(10000); tick(11000);
        p.tx+=4; p.up+=2646; p.rx+=86;
        tick(12001); tick(12510,false,true); tick(13000); tick(14001); tick(15000);
        tick(16000); tick(17000);
        REQUIRE(grants.size()==2);
        REQUIRE(grants[1]==15000);
        const bool restored=scenario==7 || scenario==8;
        CHECK(tick(18001,!restored).find(restored ? "K 10 0" : "K 10 3")!=std::string::npos);
        tick(19000);
        if (scenario==1) p.member=member("192.168.50.10","53011","198.51.100.10");
        if (scenario==2) p.rx=100;
        p.tx+=5; p.up+=scenario==3 ? 340 : 2901; p.rx+=scenario==4 ? 524288 : 208;
        const bool edge=scenario==5 || scenario==8 || scenario==9;
        tick(edge ? 19999 : 20001,scenario==6);
        if (edge) CHECK(grants.size()==2);
        p.tx+=1; p.up+=65; p.rx+=scenario==9 ? 32768 : 54;
        tick(20509,false,true); tick(21000);
        CHECK(grants.size()==((scenario==0 || scenario==5 || restored) ? 3 : 2));
        if (!scenario && grants.size()==3) CHECK(grants.back()==20001);
    }
}

TEST_CASE("QUIC Ultra: retry a failed priority check once only on a continuous unsatisfied request") {
    using namespace video_priority;
    Live live;
    Points rows{{"37",{member("192.168.50.10","53014","198.51.100.8"),50,27100,500000}}};
    auto& p=rows.at("37");
    int calls=0;
    bool restored=false;
    auto tick=[&](int t) {
        return live.sample("42-123",rows,t,false,[&](const Args&) { ++calls; return restored; });
    };
    tick(10000); tick(11000);
    p.tx+=21; p.up+=11709; p.rx+=45669;
    CHECK(tick(12000)=="A 37 0\n");
    int expected=2;
    SUBCASE("both rules restored") { restored=true; p.rx+=206555; }
    SUBCASE("still missing") {}
    SUBCASE("recovered before retry") { p.rx+=1048576; expected=1; }
    SUBCASE("another socket") { p.member=member("192.168.50.10","53015","198.51.100.8"); expected=1; }
    CHECK(tick(13000)==(expected==1?"":restored?"A 37 1\n":"A 37 0\n"));
    for (int t=14000;t<=19000;t+=1000) CHECK(tick(t).empty());
    CHECK(calls==expected);
}

TEST_CASE("QUIC receipts distinguish a grant, quiet port, unmarked traffic, shared counter and lost evidence") {
    using namespace video_priority;
    static int reads;
    static MarkCount marks;
    for(int scenario=0;scenario<5;++scenario) {
        reads=0;
        marks=RuleCounts{7,9};
        Live live;
        Points flows{{"6",{"192.168.50.10,udp:53123,198.51.100.8",80,16000,2345928,false}}};
        auto& a=flows.at("6");
        const auto tick=[&](int ms) {
            return live.sample("42-123",flows,ms,false,[](const Args&){return true;},
                               []{++reads;return marks;});
        };
        tick(10000); tick(11000);
        CHECK(reads==0);
        a.tx+=5; a.up+=3025;
        CHECK(tick(12000)=="A 6 1\n");
        if(scenario!=0) a.rx+=166692;
        tick(13000);
        CHECK(tick(14000)==(scenario==0 ? "K 6 0\nA 6 1\n" : ""));
        if(scenario==0) {tick(15000); tick(16000);}
        CHECK(reads==(scenario==0 ? 2 : 1));
        if(scenario==2) marks=RuleCounts{8,10};
        if(scenario==3) marks.reset();
        if(scenario==4) marks=RuleCounts{0,0};
        CHECK(tick(scenario==0 ? 17000 : 15000)=="K 6 "+std::to_string(std::min(3,scenario))+"\n");
        CHECK(reads==(scenario==0 ? 3 : 2));
        CHECK(tick(18000).empty());
        CHECK(reads==(scenario==0 ? 3 : 2));
    }
}

TEST_CASE("Ultra 18:31: recheck a silent warm QUIC upload on the first fresh sample") {
    using namespace video_priority;
    Live live;
    Points rows{{"6",{member("192.168.50.10","53014","198.51.100.8"),201,52533,7032581}}};
    auto& p=rows.at("6");
    std::vector<Args> actions;
    MarkCount counts=RuleCounts{4,4,300,300};
    bool cpu=true;
    auto tick=[&](int ms,bool extra=false) {
        return live.sample("42-123",rows,ms,extra,[&](const Args& cmd) {
            actions.push_back(cmd);
            return true;
        },[&]{return counts;},cpu);
    };
    bool overlap=false,request_cpu=false,progress=false,reset=false,changed=false,gap=false;
    int interval=1000;
    SUBCASE("a new request just after the previous chunk") { overlap=request_cpu=true; }
    SUBCASE("still waiting after half a second on a different warm socket") { interval=500; request_cpu=true; }
    SUBCASE("no reply but no permission to change acceleration") { cpu=false; }
    SUBCASE("useful progress") { progress=true; }
    SUBCASE("counter discontinuity") { interval=1600; }
    SUBCASE("rule was rebuilt") { reset=true; }
    SUBCASE("the shared rule has already seen traffic") { changed=true; }
    SUBCASE("a missing poll before the upload invalidates previous growth") { gap=true; }
    tick(10000);
    p.rx+=2105258;
    tick(11000);
    if (!overlap) for (int i=12;i<=16;++i)
        if (!gap || i!=13) tick(i*1000);
    const int t=overlap ? 12000 : 17000;
    p.tx+=14; p.up+=11146; p.rx+=157;
    CHECK(tick(t)=="A 6 1\n");
    REQUIRE(actions.size()==1);
    if (progress) p.rx+=4096-157; // count the initial small reply, too
    if (reset) counts=RuleCounts{};
    if (changed) counts=RuleCounts{5,5,500,500};
    tick(t+interval,interval==500);
    REQUIRE(actions.size()==(request_cpu?2:1));
    if (request_cpu)
        CHECK(actions.back()==Args{"ipset","add",cpu_name,p.member,"timeout","12","-exist"});
    tick(t+interval+250,true);
    CHECK(actions.size()==(request_cpu?2:1));
}

TEST_CASE("Ultra 19:04: compact QUIC requests must still be silent at the midpoint") {
    using namespace video_priority;
    Live live;
    Points rows{{"4",{member("192.168.50.10","53014","198.51.100.8"),1200,170000,11000000}}};
    auto& p=rows.at("4");
    std::vector<Args> actions;
    MarkCount counts=RuleCounts{2459,2459,3030231,3030231};
    const auto tick=[&](int t,bool extra=false) {
        return live.sample("42-123",rows,t,extra,[&](const Args& cmd) {
            actions.push_back(cmd);
            return true;
        },[&]{return counts;},true);
    };
    int interval=6, sent=4, up=2833, response=203;
    bool cpu=false, progress=false, gap=false, changed=false;
    SUBCASE("S4 at 19:04:52") { cpu=true; }
    SUBCASE("S5 at 19:03:56, nine seconds after payload") { interval=9; up=2786; response=88; cpu=true; }
    SUBCASE("ordinary ACK volume") { sent=20; }
    SUBCASE("not enough bytes per packet") { sent=6; }
    SUBCASE("useful bytes in the following half second") { progress=true; }
    SUBCASE("small first chunk instead of silence") { response=1600; }
    SUBCASE("different counters during the wait") { changed=true; }
    SUBCASE("missing measurement after delivery") { gap=true; }
    SUBCASE("old delivery only") { interval=14; }
    tick(10000);
    p.rx+=752039;
    tick(11000);
    const int t=11000+1000*interval;
    for (int i=12000;i<t-1000;i+=1000) if (!gap || i!=13000) tick(i);
    p.tx+=2; p.up+=133; p.rx+=59;
    tick(t-1000);
    p.tx+=sent; p.up+=up; p.rx+=response;
    tick(t);
    for (const auto& cmd:actions) CHECK(cmd[2]!=cpu_name);
    tick(t+450,true);
    if (progress) p.rx+=4096-response;
    if (changed) counts=RuleCounts{2460,2460,3030397,3030397};
    tick(t+516,true);
    tick(t+1000);
    CHECK(std::count_if(actions.begin(),actions.end(),[](const Args& cmd) {
        return cmd[2]==cpu_name;
    })==(cpu?1:0));
    if (cpu) {
        REQUIRE(actions.size()==2);
        CHECK(actions.back()[3]==p.member);
    }
}

TEST_CASE("Ultra 19:05:42: use the last poll of a covered QUIC window without losing the reply") {
    using namespace video_priority;
    Live live;
    Points rows{{"4",{member("192.168.50.10","53014","198.51.100.8"),201,52533,7032581}}};
    auto& p=rows.at("4");
    MarkCount counts=RuleCounts{2461,2461,3031561,3031561};
    std::vector<Args> actions;
    const auto tick=[&](int t) {
        return live.sample("42-123",rows,t,false,[&](const Args& cmd) {
            actions.push_back(cmd);
            return true;
        },[&]{return counts;},true);
    };
    tick(10000); p.rx+=375998; tick(11000);
    for (int i=12;i<=16;++i) tick(i*1000);
    p.tx+=12; p.up+=11100; p.rx+=352;
    CHECK(tick(17000)=="A 4 1\n");
    tick(17991);
    REQUIRE(actions.size()==2);
    CHECK(actions[0][2]==name);
    CHECK(actions[1][2]==cpu_name);
    CHECK(tick(18994).empty());
    SUBCASE("the 124573 byte response at 4998 ms is inside the second grant") {
        CHECK(tick(19995)=="K 4 0\nA 4 1\n");
        p.tx++; p.up+=66; p.rx+=110;
        tick(20992);
        p.tx+=30; p.up+=12940; p.rx+=124573;
        counts=RuleCounts{2554,2554,3113276,3113276};
        tick(21998);
        p.rx+=369203;
        CHECK(tick(23002)=="K 4 2\n");
        CHECK(actions.size()==3);
    }
    SUBCASE("17:56:56: a partial response lands exactly at 3 s") {
        p.rx+=258191;
        CHECK(tick(20000)=="K 4 5\nA 4 1\n");
        CHECK(actions.size()==3);
    }
    SUBCASE("a full response needs no second lease") {
        p.rx+=1048576;
        CHECK(tick(20000)=="K 4 5\n");
        CHECK(actions.size()==2);
    }
}

TEST_CASE("QUIC Ultra: two silent intervals prepare only the next request on the same socket") {
    using namespace video_priority;
    static MarkCount counts;
    counts=RuleCounts{4,4,300,300};
    Live live;
    Points rows{{"5",{member("192.168.50.10","53014","198.51.100.8"),201,52533,7032581}}};
    auto& p=rows.at("5");
    std::vector<Args> actions;
    auto tick=[&](int seconds,int jitter=0) {
        return live.sample("42-123",rows,seconds*1000+jitter,false,[&](const Args& cmd) {
            actions.push_back(cmd);
            return true;
        },[]{return counts;},true);
    };
    bool cpu=false, reset=false, gap=false, changed=false, delivered=false, at_expiry=false;
    int next=35;
    SUBCASE("16:17:01 priority and CPU on the first poll, without a FASTNAT hint") { cpu=true; }
    SUBCASE("16:16:43 smaller repeat on a FASTNAT socket") { next=24; cpu=true; }
    SUBCASE("16:45:38 compact retry after two silent windows without FASTNAT") { next=25; cpu=true; }
    SUBCASE("previously lost marks") { reset=true; }
    SUBCASE("no recent history") { next=47; }
    SUBCASE("interrupted samples") { gap=true; }
    SUBCASE("the earlier request has already recovered") { delivered=true; }
    SUBCASE("the first poll after expiry already shows recovery") { at_expiry=true; }
    SUBCASE("a different tuple uses this id") { changed=true; }
    tick(10); tick(11);
    p.tx+=11; p.up+=10955; p.rx+=305;
    CHECK(tick(12)=="A 5 1\n");
    tick(13);
    CHECK(tick(14)=="K 5 0\nA 5 1\n");
    p.rx+=170;
    counts=reset ? RuleCounts{} : RuleCounts{7,7,640,640};
    tick(15); tick(16);
    if (at_expiry) p.rx+=1000000;
    CHECK(tick(17,at_expiry ? 3 : 0)==(reset?"K 5 3\n":"K 5 0\n"));
    if (changed) p.member=member("192.168.50.10","53015","198.51.100.8");
    if (delivered) p.rx+=1000000;
    if (next==24) p.fastnat=true;
    for (int s=gap ? 19 : 18;s<next;++s) tick(s);
    REQUIRE(actions.size()==2);
    if (next==24) { p.tx+=4; p.up+=2806; p.rx+=107; }
    else if (next==25) { p.tx+=4; p.up+=3055; p.rx+=204; }
    else { p.tx+=44; p.up+=11961; p.rx+=151123; }
    CHECK(tick(next)=="A 5 1\n");
    REQUIRE(actions.size()==(cpu?4:3));
    CHECK(actions[2][2]==name);
    if (cpu) CHECK(actions.back()==Args{"ipset","add",cpu_name,p.member,"timeout","12","-exist"});
}

TEST_CASE("Ultra 17:55:46: a partial warm QUIC fill yields to outstanding requests") {
    using namespace video_priority;
    Live live;
    Points rows{{"3",{member("192.168.50.10","53014","198.51.100.8"),225,38595,1469306,false,true}}};
    auto& p=rows.at("3");
    std::vector<Args> actions;
    const auto tick=[&](int ms) {
        return live.sample("42-123",rows,ms,false,[&](const Args& cmd) {
            actions.push_back(cmd);
            return true;
        },[]()->MarkCount{return RuleCounts{};},true,{},true);
    };
    bool grant=false,competing=false,quiet=true;
    int interval=1000, packets=68, up=11950, rx=462534;
    SUBCASE("first 462 KB in the same interval") { grant=true; }
    SUBCASE("new request while waiting on another socket") {
        rows["5"]={member("192.168.50.10","53015","198.51.100.9"),88,23200,1480000,false,true};
        competing=true;
    }
    SUBCASE("continuous traffic") { quiet=false; }
    SUBCASE("ACKs only") { up=68*100; }
    SUBCASE("half-second sample is already fast") { interval=500; }
    SUBCASE("full buffer in the same poll") { rx=512*1024; }
    SUBCASE("not an established download") { p.rx=260000; }
    SUBCASE("not a QUIC watch") { p.member=member("192.168.50.10","53014","198.51.100.8",true); p.tcp=true; }
    tick(10000);
    if (!quiet) p.rx+=520000;
    tick(11000);
    p.tx+=packets; p.up+=up; p.rx+=rx;
    if (competing) {
        auto& pending=rows.at("5");
        pending.tx+=15; pending.up+=11138; pending.rx+=156;
    }
    CHECK(tick(11000+interval)==(competing?"A 5 1\n":grant?"A 3 1\n":""));
    REQUIRE(actions.size()==((grant||competing)?2:0));
    if (grant || competing) {
        CHECK(actions.front()[3]==rows.at(competing?"5":"3").member);
        CHECK(actions.back()[2]==cpu_name);
    }
    if (grant) {
        for (int t=13000;t<=18000;t+=1000) { p.rx+=371247; tick(t); }
        CHECK(actions.size()==2);
    }
}

TEST_CASE("QUIC Ultra: recognize a repeat inside the first reply only on the same recently affected port") {
    using namespace video_priority;
    Live live;
    Points rows{{"30",{member("192.168.50.10","53014","198.51.100.8"),201,52533,7032581,false,true}}};
    auto& p=rows.at("30");
    std::vector<Args> actions;
    const auto tick=[&](int t) {
        return live.sample("42-123",rows,t,false,[&](const Args& cmd) {
            actions.push_back(cmd);
            return true;
        },[]()->MarkCount{return RuleCounts{};},true);
    };
    int sent=4, up=2642, gain=74631;
    bool grant=false, port_change=false, gap=false, expired=false;
    SUBCASE("16:44:42 small request and 74 KB in the same poll") { grant=true; }
    SUBCASE("16:45:11 large request among ACKs") { sent=93; up=11682; gain=109369; grant=true; }
    SUBCASE("ordinary ACKs") { sent=93; up=7000; gain=109369; }
    SUBCASE("small upload on a short reply") { sent=6; up=3050; gain=32878; }
    SUBCASE("not enough upload above ACK allowance") { up=2540; }
    SUBCASE("bulk already arrived") { gain=131072; }
    SUBCASE("same id, another port") { port_change=true; }
    SUBCASE("interrupted history") { gap=true; }
    SUBCASE("old evidence has expired") { expired=true; }
    tick(10000); tick(11000);
    p.tx+=45; p.up+=12105; p.rx+=82153;
    REQUIRE(tick(12000)=="A 30 1\n");
    REQUIRE(actions.size()==2);
    p.fastnat=false;
    p.rx+=158952; tick(13000);
    p.rx+=66547; tick(14000);
    for (int t=15000;t<=17000;t+=1000) tick(t);
    if (port_change) p.member=member("192.168.50.10","53015","198.51.100.8");
    if (!gap) tick(18000);
    // At 8 s the CPU lease may be renewed for a real grant, but the
    // independent 9.1 s bulk-only refresh is not due yet.
    const int next=expired ? 47000 : 20000;
    for (int t=19000;t<next;t+=1000) tick(t);
    actions.clear();
    p.tx+=sent; p.up+=up; p.rx+=gain;
    CHECK(tick(next)==(grant?"A 30 1\n":""));
    REQUIRE(actions.size()==(grant?2:0));
    if (grant) {
        CHECK(actions.front()[2]==name);
        CHECK(actions.back()==Args{"ipset","add",cpu_name,p.member,"timeout","12","-exist"});
    }
}

TEST_CASE("QUIC Ultra 16:46:15: a short bridge must fit the remaining CPU lease") {
    using namespace video_priority;
    Live live;
    Points rows{{"29",{member("192.168.50.10","53014","198.51.100.8"),201,52533,7032581}}};
    auto& p=rows.at("29");
    std::vector<Args> actions;
    const auto tick=[&](int t) {
        return live.sample("42-123",rows,t,false,[&](const Args& cmd) {
            actions.push_back(cmd);
            return true;
        },[]()->MarkCount{return RuleCounts{};},true);
    };
    tick(10000); tick(11000);
    p.tx+=23; p.up+=10962; p.rx+=13138;
    CHECK(tick(12000)=="A 29 1\n");
    p.rx+=2210893; tick(13000);
    for (int t=14000;t<=18000;t+=1000) tick(t);
    REQUIRE(actions.size()==2);
    CHECK(actions.back()[2]==cpu_name);
    SUBCASE("a pause alone never renews either rule") {
        for (int t=19000;t<=27000;t+=1000) CHECK(tick(t).empty());
        CHECK(actions.size()==2);
    }
    SUBCASE("renew before bulk, even with no FASTNAT flag and 1 ms clock jitter") {
        p.tx+=13; p.up+=10419; p.rx+=160;
        CHECK(tick(19002)=="A 29 1\n");
        tick(20000);
        REQUIRE(actions.size()==3);
        CHECK(tick(20999)=="K 29 0\nA 29 1\n");
        REQUIRE(actions.size()==5);
        CHECK(actions[3][2]==name);
        CHECK(actions[4]==Args{"ipset","add",cpu_name,p.member,"timeout","12","-exist"});
        tick(22000);
        p.rx+=1262307; tick(23000);
        CHECK(actions.size()==5);
    }
    SUBCASE("no bridge after delivery") {
        p.tx+=13; p.up+=10419; p.rx+=160;
        tick(19002);
        p.rx+=1262307; tick(20000); tick(20999);
        CHECK(actions.size()==3);
    }
}

TEST_CASE("QUIC: when two priority grants use both writes only a still silent port can defer its CPU request") {
    using namespace video_priority;
    static MarkCount counts;
    counts=RuleCounts{};
    Live live;
    Points rows{{"29",{member("192.168.50.10","53014","198.51.100.8"),200,60000,7032581,false,true}},
                {"30",{member("192.168.50.10","53015","198.51.100.9"),200,60000,7032581,false,true}}};
    std::vector<Args> actions;
    const auto tick=[&](int t,bool extra=false) {
        return live.sample("42-123",rows,t,extra,[&](const Args& cmd) {
            actions.push_back(cmd);
            return true;
        },[]{return counts;},true);
    };
    tick(10000); tick(11000);
    for (auto& entry : rows) {
        auto& p=entry.second;
        p.tx+=15; p.up+=11000; p.rx+=100;
    }
    CHECK(tick(12000)=="A 29 1\nA 30 1\n");
    tick(12500,true);
    REQUIRE(actions.size()==2);
    CHECK(actions[0][2]==name);
    CHECK(actions[1][2]==name);
    actions.clear();
    int expected=2;
    SUBCASE("both requests still unanswered") {}
    SUBCASE("one has received data") { rows.at("30").rx+=12000; expected=1; }
    SUBCASE("a port changed") { rows.at("30").member=member("192.168.50.10","53016","198.51.100.9"); expected=1; }
    SUBCASE("the shared marks advanced") { counts=RuleCounts{1,1,300,300}; expected=0; }
    SUBCASE("no evidence") { counts.reset(); expected=0; }
    tick(13000);
    REQUIRE(actions.size()==static_cast<std::size_t>(expected));
    for (std::size_t i=0;i<actions.size();++i)
        CHECK(actions[i]==Args{"ipset","add",cpu_name,rows.at(i?"30":"29").member,"timeout","12","-exist"});
}

// Model the Ultra trace: the firmware can replace POSTROUTING without
// destroying the ipset. The test records mutations, not only exit codes.
struct VideoFirewall {
    using Args = video_priority::Args;
    struct Result {
        std::string stdout_output;
        int exit_code = 0;
        bool truncated = false, timed_out = false, termination_uncertain = false;
    };
    bool set = false, attached = false, second = false, incompatible = false, shared = false;
    bool busy = false, stale = false, truncated = false, reject = false, reject_second = false;
    bool late_out = false, late_in = false;
    std::string queued;
    int adds = 0, deletes = 0, destroys = 0, creates = 0;
    video_priority::Pair pair=video_priority::Pair::priority;
    Result operator()(const Args& cmd) {
        using namespace video_priority;
        const bool cpu=is_cpu(pair);
        const std::string key=set_name(pair);
        const std::string chain=cpu ? "FORWARD" : "POSTROUTING";
        for (bool extra : {false,true}) {
            bool& active=extra ? second : attached;
            if (cmd==hook(pair,extra,"-C")) {
                if (busy) return {"",4};
                return {"",!set ? 2 : active && !stale ? 0 : 1};
            }
            if (cmd==hook(pair,extra,cpu ? "-I" : "-A")) {
                ++adds;
                if (reject || (extra && reject_second) || active || !set) return {"",1};
                active=true;
                (extra ? late_in : late_out)=false;
                return {};
            }
            if (cmd==hook(pair,extra,"-D")) {
                ++deletes;
                if (!active) return {"",1};
                active=false;
                return {};
            }
        }
        if (cmd == Args{"iptables","-t","mangle","-S",chain}) {
            std::string data = "-P "+chain+" ACCEPT\n";
            const auto one="-A "+chain+" "+key+" --comment "+tag(pair,false)+"\n";
            const auto two="-A "+chain+" "+key+" --comment "+tag(pair,true)+"\n";
            if (attached && !late_out) data+=one;
            if (second && !late_in) data+=two;
            data+=queued;
            if (attached && late_out) data+=one;
            if (second && late_in) data+=two;
            return {data,0,truncated};
        }
        if (cmd == Args{"ipset","list","-n"})
            return {set ? key+"\n" : ""};
        if (cmd == Args{"ipset","list",key,"-t"}) {
            if (!set) return {"",1};
            return {"Name: "+key+"\nType: hash:ip,port,ip\nRevision: 5\n"
                    "Header: family inet hashsize 64 maxelem 64 timeout " +
                    std::string(incompatible ? "30" : "3") + "\nReferences: " +
                    std::to_string(int(attached) + int(second) + int(shared)) + "\n"};
        }
        if (cmd == Args{"ipset","create",key,"hash:ip,port,ip","family",
                        "inet","hashsize","64","maxelem","64","timeout","3"}) {
            ++creates;
            if (set) return {"",1};
            set = true;
            return {};
        }
        if (cmd == Args{"ipset","destroy",key}) {
            ++destroys;
            if (attached || second || shared || !set) return {"",1};
            set = false;
            return {};
        }
        FAIL("unexpected video firewall command");
        return {"",1};
    }
};

TEST_CASE("YouTube TCP hooks and counters remain independent of UDP, including repair and cleanup") {
    using namespace video_priority;
    for (auto pair : {Pair::tcp_priority,Pair::tcp_cpu}) {
        VideoFirewall fw;
        fw.pair=pair;
        bool owned=false;
        REQUIRE(install(fw,owned,nullptr,pair));
        REQUIRE(owned);
        const auto spec=hook(pair,false,"-C");
        CHECK(spec[6]=="tcp");
        CHECK(spec[8]=="443");
        CHECK(spec[7]==(is_cpu(pair)?"--dport":"--sport"));
        CHECK(hook(pair,true,"-C")[7]=="--sport");
        fw.second=false;
        REQUIRE(install(fw,owned,nullptr,pair));
        CHECK(fw.destroys==0);
        if (is_cpu(pair)) {
            fw.queued="-A FORWARD -j nfqws_pre\n";
            fw.late_in=true;
            REQUIRE(install(fw,owned,nullptr,pair));
            CHECK_FALSE(fw.late_in);
        }
        Args add{"ipset","add",set_name(pair),"192.168.50.10,tcp:53014,198.51.100.8",
                 "timeout",is_cpu(pair)?cpu_seconds:seconds,"-exist"};
        int writes=0;
        auto write=[&](const Args& cmd) {
            if (cmd==add) { ++writes; return true; }
            return fw(cmd).exit_code==0;
        };
        CHECK(grant(write,add));
        add[3]="192.168.50.10,udp:53014,198.51.100.8";
        CHECK_FALSE(grant(write,add));
        CHECK(writes==1);
        CHECK(remove(fw,owned,pair));
        CHECK_FALSE(owned);
        CHECK_FALSE(fw.set);
    }
    VideoFirewall::Result report{
        " 6 699 DSCP tcp -- match-set KpbrVideoT4 dst,dst,src /* keen-pbr-video-t4 */\n"
        " 7 912      tcp -- match-set KpbrVideoT4 dst,dst,src /* keen-pbr-video-trx4 */\n"
        " 1 101 DSCP udp -- match-set KpbrVideoQ4 dst,dst,src /* keen-pbr-video-q4 */\n"
        " 2 202      udp -- match-set KpbrVideoQ4 dst,dst,src /* keen-pbr-video-rx4 */\n"};
    REQUIRE(marked_packets(report,Pair::tcp_priority));
    REQUIRE(marked_packets(report));
    CHECK(marked_packets(report,Pair::tcp_priority)->marked==6);
    CHECK(marked_packets(report)->marked==1);
}

TEST_CASE("YouTube TCP: first upload after video classification does not require an idle tick") {
    using namespace video_priority;
    Live live;
    Points rows{{"13",{member("192.168.50.10","53014","198.51.100.8",true),12,14566,8192,false,true,true}}};
    auto& p=rows.at("13");
    std::vector<Args> actions;
    const auto tick=[&](int t) {
        return live.sample("42-123",rows,t,false,[&](const Args& cmd) {
            actions.push_back(cmd);
            return true;
        },[] { return RuleSnapshot{{},RuleCounts{}}; },false,{},true);
    };
    bool grant=false;
    int up=2452, rx=56, elapsed=1000;
    SUBCASE("first request above header allowance") { grant=true; }
    SUBCASE("17:57:17 the only reply is still 60 bytes") { p.rx=60; }
    SUBCASE("ACK without a video request") { up=60; }
    SUBCASE("already receiving") { rx=32000; }
    SUBCASE("old publication") { elapsed=2000; }
    tick(10000);
    p.tx++; p.up+=up; p.rx+=rx;
    CHECK(tick(10000+elapsed)==(grant?"A 13 1\n":""));
    REQUIRE(actions.size()==(grant?2:0));
    if (grant) {
        CHECK(actions[0][2]==tcp_name);
        CHECK(actions[1][2]==tcp_cpu_name);
    }
}

TEST_CASE("YouTube TCP reuses the bounded priority window but never grants for ACK-only replies") {
    using namespace video_priority;
    static RuleSnapshot counts;
    counts={RuleCounts{},RuleCounts{}};
    Live live;
    Points rows{{"7",{member("192.168.50.10","53014","198.51.100.8",true),201,52533,7032581,false,true,true}}};
    auto& p=rows.at("7");
    std::vector<Args> actions;
    const auto tick=[&](int t) {
        return live.sample("42-123",rows,t,false,[&](const Args& cmd) {
            actions.push_back(cmd);
            return true;
        },[]{return counts;},false,{},true);
    };
    tick(10000); tick(11000);
    SUBCASE("even a long ACK train is not a request") {
        p.tx+=180; p.up+=180*120; p.rx+=1000;
        CHECK(tick(12000).empty());
        p.tx+=93; p.up+=11682; p.rx+=109369;
        CHECK(tick(13000).empty());
        CHECK(actions.empty());
    }
    SUBCASE("one substantial request, no response, QUIC hits cannot prove TCP delivery") {
        ++p.tx; p.up+=3100;
        CHECK(tick(12000)=="A 7 1\n");
        REQUIRE(actions.size()==2);
        CHECK(actions[0]==Args{"ipset","add",tcp_name,p.member,"timeout","3","-exist"});
        CHECK(actions[1]==Args{"ipset","add",tcp_cpu_name,p.member,"timeout","12","-exist"});
        counts.quic=RuleCounts{5,5,7000,7000};
        tick(13000);
        CHECK(tick(14000)=="K 7 0\nA 7 1\n");
        p.rx+=550000;
        tick(15000); tick(16000);
        CHECK(tick(17000)=="K 7 5\n");
        CHECK(actions.size()==3);
    }
    SUBCASE("data and request together") {
        p.tx+=4; p.up+=2642; p.rx+=74631;
        CHECK(tick(12000)=="A 7 1\n");
        REQUIRE(actions.size()==2);
        CHECK(actions[0][2]==tcp_name);
        CHECK(actions[1][2]==tcp_cpu_name);
    }
}

TEST_CASE("QUIC marked packets require an intact unambiguous counter") {
    using video_priority::marked_packets;
    const std::string line="    1  139 DSCP  udp  --  match-set KpbrVideoQ4 dst,dst,src /* keen-pbr-video-q4 */ DSCP set 0x22\n";
    const std::string seen="    3  560       udp  --  match-set KpbrVideoQ4 dst,dst,src /* keen-pbr-video-rx4 */\n";
    VideoFirewall::Result report{line+seen};
    REQUIRE(marked_packets(report));
    CHECK(marked_packets(report)->marked==1);
    CHECK(marked_packets(report)->seen==3);
    CHECK(marked_packets(report)->marked_bytes==139);
    CHECK(marked_packets(report)->seen_bytes==560);
    report.stdout_output.replace(report.stdout_output.find("udp",line.size()),3,"17");
    REQUIRE(marked_packets(report));
    CHECK(marked_packets(report)->seen==3);
    report.stdout_output=line;
    CHECK_FALSE(marked_packets(report));
    report.stdout_output+=seen;
    report.truncated=true;
    CHECK_FALSE(marked_packets(report));
    report.truncated=false;
    report.stdout_output+=line;
    CHECK_FALSE(marked_packets(report));
    report.stdout_output="not-a-number"+line;
    CHECK_FALSE(marked_packets(report));
    for (const char* bad : {"-1","1K","18446744073709551616"}) {
        report.stdout_output=line+seen;
        report.stdout_output.replace(report.stdout_output.find("560"),3,bad);
        CHECK_FALSE(marked_packets(report));
    }
    report.stdout_output="Chain POSTROUTING (policy ACCEPT)\n";
    CHECK_FALSE(marked_packets(report));
    using namespace video_priority;
    const Modes udp{Mode::ready,Mode::off};
    CHECK(missing_downlink(report,udp));
    CHECK_FALSE(missing_downlink(report,{}));
    report.truncated=true;
    CHECK_FALSE(missing_downlink(report,udp));
    report.truncated=false;
    report.stdout_output+=line;
    CHECK(missing_downlink(report,udp));
    report.stdout_output+=seen;
    CHECK_FALSE(missing_downlink(report,udp));
    CHECK(missing_downlink(report,Modes{Mode::ready,Mode::with_ppe}));
    report.exit_code=4;
    CHECK_FALSE(missing_downlink(report,Modes{Mode::ready,Mode::with_ppe}));
}

TEST_CASE("Video priority coalesces overlapping netfilter events and retries without a four-second gap") {
    video_priority::Recovery work;
    auto periodic=work.begin(false);
    REQUIRE(periodic);
    CHECK_FALSE(work.begin(false));
    CHECK_FALSE(work.begin(true));
    CHECK_FALSE(work.begin(true));
    CHECK(work.finish(periodic,true)==1);
    REQUIRE(work.take_retry(periodic));
    CHECK_FALSE(work.take_retry(periodic));
    auto check=work.begin(true,periodic->retry);
    for (unsigned delay : {100U,250U,500U}) {
        REQUIRE(check);
        CHECK(work.finish(check,false)==delay);
        CHECK_FALSE(work.begin(false));
        REQUIRE(work.take_retry(check));
        check=work.begin(true,check->retry);
    }
    CHECK(work.finish(check,false)==0);
    auto fresh=work.begin(true);
    REQUIRE(fresh);
    REQUIRE(work.finish(fresh,false)==100);
    auto newer=work.begin(true);
    REQUIRE(newer);
    CHECK_FALSE(work.take_retry(fresh));
    CHECK(work.finish(newer,true)==0);
    auto cancelled=work.begin(true);
    REQUIRE(cancelled);
    cancelled.reset();
    auto idle=work.begin(false);
    REQUIRE(idle);
    CHECK(work.finish(idle,false)==0);
}

TEST_CASE("QUIC priority restores the missing hook over the owned set only once") {
    VideoFirewall fw;
    bool owned = false;
    REQUIRE(video_priority::install(fw, owned));
    REQUIRE(owned);
    fw.attached = false;
    bool repaired = false;
    CHECK(video_priority::install(fw, owned, &repaired));
    CHECK(repaired);
    CHECK(video_priority::install(fw, owned, &repaired));
    CHECK_FALSE(repaired);
    CHECK(fw.attached);
    CHECK(fw.adds == 3);
    CHECK(fw.destroys == 0);
    CHECK(video_priority::remove(fw, owned));
    CHECK_FALSE(owned);
    CHECK_FALSE(fw.set);
    CHECK(fw.deletes == 2);
}

TEST_CASE("Ultra: two successive mangle rebuilds preserve all four owned sets and leases") {
    using namespace video_priority;
    for (auto pair : {Pair::priority,Pair::cpu,Pair::tcp_priority,Pair::tcp_cpu}) {
        VideoFirewall fw;
        fw.pair=pair;
        bool owned=false, restored=false;
        REQUIRE(install(fw,owned,nullptr,pair));
        fw.attached=fw.second=false;
        fw.reject_second=true;
        CHECK_FALSE(install(fw,owned,&restored,pair));
        CHECK_FALSE(restored);
        CHECK(owned);
        CHECK(fw.set);
        CHECK(fw.destroys==0);
        fw.attached=fw.second=false;
        fw.reject_second=false;
        REQUIRE(install(fw,owned,&restored,pair));
        CHECK(restored);
        CHECK(fw.attached);
        CHECK(fw.second);
        CHECK(fw.destroys==0);
        const auto adds=fw.adds;
        CHECK(install(fw,owned,&restored,pair));
        CHECK_FALSE(restored);
        CHECK(fw.adds==adds);
        CHECK(fw.creates==1);
        CHECK(remove(fw,owned,pair));
        CHECK(fw.destroys==1);
    }
}

TEST_CASE("video priority retries a transient check once without ever repeating a write") {
    using namespace video_priority;
    const Args add{"ipset","add",name,"192.168.50.10,udp:51102,198.51.100.8","timeout",seconds,"-exist"};
    int calls=0,writes=0,expected=0;
    std::vector<int> status;
    SUBCASE("first check busy") { status={4,0,0,0}; expected=1; }
    SUBCASE("second check busy") { status={0,4,0,0}; expected=1; }
    SUBCASE("busy twice") { status={4,0,4}; }
    SUBCASE("missing") { status={1}; }
    SUBCASE("timeout") { status={0,-1}; }
    SUBCASE("write fails") { status={0,0,4}; }
    bool recheck=false;
    const bool success=grant_with_status([&](const Args& cmd) {
        if (cmd==add) ++writes;
        else CHECK(cmd.at(3)=="-C");
        return status.at(calls++);
    },add,&recheck);
    CHECK(recheck==(!writes && (status.back()==1 || status.back()==4)));
    CHECK(success==(expected==1));
    CHECK(calls==static_cast<int>(status.size()));
    CHECK(writes==(success || status==std::vector<int>{0,0,4} ? 1 : 0));
}

TEST_CASE("QUIC priority never acknowledges a request between loss and repair") {
    using namespace video_priority;
    const Args member{"ipset","add",name,"192.168.50.10,udp:52740,198.51.100.4","timeout","3","-exist"};
    VideoFirewall fw;
    bool owned = false;
    int writes = 0;
    auto write = [&](const Args& cmd) {
        if (cmd == member) { ++writes; return true; }
        return fw(cmd).exit_code == 0;
    };
    REQUIRE(install(fw, owned));
    fw.attached = false;
    CHECK_FALSE(grant(write,member));
    CHECK(writes == 0);
    REQUIRE(install(fw, owned));
    CHECK(grant(write,member));
    CHECK(writes == 1);
}

TEST_CASE("QUIC priority recovers from a lost set or cleans up an orphan on stop") {
    VideoFirewall fw;
    bool owned = false;
    REQUIRE(video_priority::install(fw, owned));
    fw.attached = fw.second = false;
    SUBCASE("set disappeared too") {
        fw.set = false;
        CHECK(video_priority::install(fw, owned));
        CHECK(fw.attached);
    }
    SUBCASE("set is still present") {
        CHECK(video_priority::remove(fw, owned));
        CHECK_FALSE(fw.set);
        CHECK(fw.deletes == 0);
        CHECK(fw.destroys == 1);
    }
}

TEST_CASE("QUIC visibility upgrades the exact single hook and rolls back a partial pair") {
    using namespace video_priority;
    for (auto pair : {Pair::priority,Pair::cpu}) {
        VideoFirewall fw;
        fw.pair=pair;
        fw.set=fw.attached=true;
        bool owned=false;
        REQUIRE(install(fw,owned,nullptr,pair));
        CHECK(fw.adds==1);
        CHECK(fw.second);
        CHECK(remove(fw,owned,pair));
        CHECK_FALSE(fw.set);
        fw.reject_second=true;
        CHECK_FALSE(install(fw,owned,nullptr,pair));
        CHECK_FALSE(fw.attached);
        CHECK_FALSE(fw.set);
        CHECK_FALSE(owned);
    }
}

TEST_CASE("QUIC priority does not claim a foreign set or duplicate an unverified rule") {
    VideoFirewall fw;
    bool owned = false;
    SUBCASE("unclaimed compatible orphan") { fw.set = true; }
    SUBCASE("transient lock") { fw.busy = true; }
    SUBCASE("truncated read after a lost rule") { owned = fw.set = fw.truncated = true; }
    SUBCASE("another rule references this set") { owned = fw.set = fw.shared = true; }
    SUBCASE("wrong timeout") { owned = fw.set = fw.incompatible = true; }
    SUBCASE("failed check with a live rule") { owned = fw.set = fw.attached = fw.stale = true; }
    CHECK_FALSE(video_priority::install(fw, owned));
    CHECK_FALSE(video_priority::remove(fw, owned));
    CHECK(fw.adds == 0);
    CHECK(fw.deletes == 0);
    CHECK(fw.destroys == 0);
}

TEST_CASE("QUIC priority installs and removes only a checked non-routing downlink rule") {
    using namespace video_priority;
    const auto args=rule("-A");
    const Args expected={"iptables","-t","mangle","-A","POSTROUTING","-p","udp","--sport","443",
        "-m","conntrack","--ctdir","REPLY","--ctstate","ESTABLISHED","-m","set","--match-set",
        "KpbrVideoQ4","dst,dst,src","-m","dscp","--dscp","0","-m","comment","--comment",
        "keen-pbr-video-q4","-j","DSCP","--set-dscp","34"};
    CHECK(args==expected);
    VideoFirewall fw;
    bool owned = false;
    fw.reject = true;
    CHECK_FALSE(install(fw, owned));
    CHECK_FALSE(fw.set);
    CHECK(fw.destroys == 1);
    fw.reject = false;
    CHECK(install(fw, owned));
    owned = false; // new daemon, exact live rule proves ownership
    CHECK(video_priority::remove(fw, owned));
    CHECK_FALSE(fw.set);
    CHECK(fw.destroys == 2);
}

TEST_CASE("Only substantial invisible live QUIC data can request narrow PPE handling") {
    using namespace video_priority;
    static MarkCount counts;
    for (int scenario=0;scenario<10;++scenario) {
        CAPTURE(scenario);
        Live live;
        counts=RuleCounts{1,5};
        auto member_id=member("192.168.50.10","53014","198.51.100.8");
        Points flows{{"4",{member_id,77,46000,167912,false}},
                     {"3",{member("192.168.50.10","53015","198.51.100.8"),8,12000,1234500,false}}};
        auto& p=flows.at("4");
        std::vector<Args> actions;
        const auto tick=[&](int ms) {
            return live.sample("42-123",flows,ms,false,[&](const Args& cmd) {
                actions.push_back(cmd);
                return scenario!=6 || cmd[2]!=cpu_name;
            },[]{return counts;},scenario!=7);
        };
        tick(10000); tick(11000);
        // Ultra 13:15:41 and 13:15:42, after a quiet second.
        p.tx+=26; p.up+=11424; p.rx+=47604;
        CHECK(tick(12000)=="A 4 1\n");
        p.tx+=9; p.up+=118;
        if(scenario!=5) p.rx+=scenario==8 ? 32767 : 83343;
        if(scenario==1) counts=RuleCounts{1,6};
        if(scenario==2) counts=RuleCounts{2,6};
        if(scenario==3) counts.reset();
        if(scenario==4) counts=RuleCounts{0,0};
        if(scenario==9) p.member=flows.at("3").member;
        CHECK(tick(13000).empty());
        tick(14000);
        const auto report=tick(15000);
        const bool cpu=scenario==0 || scenario==6;
        if (cpu) {
            REQUIRE(actions.size()==2);
            const Args expected={"ipset","add",cpu_name,member_id,"timeout","12","-exist"};
            CHECK(actions.at(1)==expected);
        } else {
            for(const auto& cmd:actions) CHECK(cmd.at(2)==name);
        }
        const int codes[]={5,4,2,3,3,-1,6,1,1,-1};
        if(codes[scenario]>=0) CHECK(report=="K 4 "+std::to_string(codes[scenario])+"\n");
    }
}

TEST_CASE("QUIC a stray marked reply is not bulk visibility or permission to relabel DSCP") {
    using namespace video_priority;
    const RuleCounts before{1,2,61,121};
    CHECK(missed_bulk(before,RuleCounts{2,3,1332,1392},758263));
    CHECK_FALSE(missed_bulk(before,RuleCounts{2,3,1332,1392},131071));
    CHECK_FALSE(missed_bulk(before,RuleCounts{2,4,1332,1540},758263));
    CHECK_FALSE(missed_bulk(before,RuleCounts{1,3,61,1392},758263));
    CHECK_FALSE(missed_bulk(before,RuleCounts{2,3,15120,15180},758263));
    CHECK_FALSE(missed_bulk(before,RuleCounts{2,3,55,115},758263));
    CHECK_FALSE(missed_bulk(before,RuleCounts{1,2,61,80},758263));
    CHECK_FALSE(missed_bulk(before,{},758263));
}

TEST_CASE("QUIC Ultra: an isolated 1271-byte mark does not cancel PPE or make a lease permanent") {
    using namespace video_priority;
    static MarkCount counts;
    counts=RuleCounts{};
    Live live;
    Points rows{{"23",{member("192.168.50.10","53014","198.51.100.8"),530,81551,5221043,false}}};
    auto& p=rows.at("23");
    std::vector<Args> actions;
    bool fail_cpu=false;
    auto tick=[&](int t) {
        return live.sample("42-123",rows,t,false,[&](const Args& cmd) {
            actions.push_back(cmd);
            return !fail_cpu || cmd.at(2)!=cpu_name;
        },[]{return counts;},true);
    };
    tick(10000); tick(11000);
    p.tx+=29; p.up+=12184; p.rx+=250504;
    CHECK(tick(12000)=="A 23 1\n");
    REQUIRE(actions.size()==1);
    p.tx+=47; p.up+=815; p.rx+=758263;
    counts=RuleCounts{1,1,1271,1271};
    bool renew=false, classified=false, paused=false, missing=false;
    int at=15006;
    SUBCASE("continued hidden data with jitter") { renew=true; }
    SUBCASE("the one marked reply came after the first check") {
        counts=RuleCounts{};
        renew=true;
    }
    SUBCASE("jitter just before expiry") { renew=true; at=14997; }
    SUBCASE("already classified replies appear") { classified=true; }
    SUBCASE("activity ends") { paused=true; }
    SUBCASE("PPE command failed") { fail_cpu=true; }
    SUBCASE("interrupted snapshot") { missing=true; }
    tick(13000);
    REQUIRE(actions.size()==2);
    CHECK(actions.back()==Args{"ipset","add",cpu_name,p.member,"timeout","12","-exist"});
    p.rx+=643954;
    tick(14000);
    if (!paused) p.rx+=618823;
    if (renew) counts=RuleCounts{1,1,1271,1271};
    if (classified) counts=RuleCounts{1,2,1271,2542};
    if (missing) counts.reset();
    const auto receipt=tick(at);
    if (renew) {
        // Ultra 15:32:06 -> 15:32:09: a 2995 ms renewal used to
        // overwrite the original window and lose its final report.
        CHECK(receipt=="K 23 7\nA 23 1\n");
    }
    for (int t=16000;t<=26000;t+=1000) {
        p.rx+=320040;
        tick(t);
    }
    REQUIRE(actions.size()==(renew ? 3 : 2));
    if (renew) CHECK(actions.back()==actions.front());
}

TEST_CASE("QUIC startup processing shares the write cap and yields to existing requests") {
    using namespace video_priority;
    Live live;
    Points rows{{"45",{member("192.168.50.10","53014","198.51.100.8"),33,32659,9976,false,true}},
                {"46",{member("192.168.50.10","53015","198.51.100.8"),33,32659,9976,false,true}},
                {"47",{member("192.168.50.10","53016","198.51.100.8"),39,33500,11779,false,true}},
                {"98",{member("192.168.50.10","53017","198.51.100.8"),77,46000,167912,false,false}}};
    std::vector<Args> actions;
    const auto tick=[&](int t) {
        return live.sample("42-123",rows,t,false,[&](const Args& cmd) {
            actions.push_back(cmd);
            return true;
        },[]()->MarkCount{return RuleCounts{};},true);
    };
    tick(10000); tick(11000);
    REQUIRE(actions.empty());
    for (auto id:{"45","46"}) {
        auto& p=rows.at(id);
        p.tx+=5; p.up+=1159; p.rx+=451;
    }
    auto& other=rows.at("98");
    other.tx+=26; other.up+=11424; other.rx+=47604;
    CHECK(tick(12000)=="A 98 1\n");
    REQUIRE(actions.size()==2);
    CHECK(actions[0][2]==name);
    CHECK(actions[1][2]==cpu_name);
    CHECK(actions[1][3]==rows.at("45").member);
    tick(12500); tick(13000);
    CHECK(actions.size()==2);
}

TEST_CASE("QUIC FASTNAT hint needs a real delayed video burst and an intact counter") {
    using namespace video_priority;
    static MarkCount counts;
    counts=RuleCounts{};
    Live live;
    Points rows{{"7",{member("192.168.50.10","53014","198.51.100.8"),125,61600,5221043,false,true}}};
    auto& p=rows.at("7");
    std::vector<Args> actions;
    bool cpu=true;
    auto tick=[&](int t) {
        return live.sample("42-123",rows,t,false,[&](const Args& cmd) {
            actions.push_back(cmd);
            return true;
        },[]{return counts;},cpu);
    };
    tick(10000); tick(11000);
    CHECK(actions.empty());
    p.tx+=39; p.up+=11608; p.rx+=140402;
    size_t n=1;
    SUBCASE("14:32:53 immediate on the same socket") { n=2; }
    SUBCASE("no hint") { p.fastnat=false; }
    SUBCASE("no PPE") { cpu=false; }
    SUBCASE("unreadable baseline") { counts.reset(); }
    SUBCASE("small ACKs") { p.up=62000; n=0; }
    SUBCASE("prompt response") { p.rx+=1048576; n=0; }
    tick(12000);
    REQUIRE(actions.size()==n);
    if (n==2) {
        CHECK(actions[0][2]==name);
        CHECK(actions[1][2]==cpu_name);
        CHECK(actions[1][3]==p.member);
        CHECK(live.sample("42-123",{},12500,false,[](const Args&){return false;})=="K 7 3\n");
        p.tx+=39; p.up+=11608; p.rx+=140402;
        CHECK(tick(13000).empty());
        p.tx+=5; p.up+=3050;
        CHECK(tick(14000).empty());
        CHECK(actions.size()==2);
    }
}

TEST_CASE("QUIC reuses measured invisibility only for a continuous socket, before the next reply") {
    using namespace video_priority;
    static MarkCount counts;
    counts=RuleCounts{0,0};
    Live live;
    Points flows{{"12",{member("192.168.50.10","53014","198.51.100.8"),100,50000,500000,false}}};
    auto& p=flows.at("12");
    std::vector<Args> actions;
    auto tick=[&](int t,const std::string& gen="42-123") {
        return live.sample(gen,flows,t*1000,false,[&](const Args& cmd) {
            actions.push_back(cmd);
            return true;
        },[]{return counts;},true);
    };
    auto request=[&] { p.tx+=25; p.up+=11000; p.rx+=12022; };
    tick(10); tick(11); request();
    CHECK(tick(12)=="A 12 1\n");
    REQUIRE(actions.size()==1);
    p.rx+=329436;
    tick(13);
    REQUIRE(actions.size()==2);
    CHECK(actions[1]==Args{"ipset","add",cpu_name,p.member,"timeout","12","-exist"});
    for (int t=14;t<=20;++t) tick(t);
    REQUIRE(actions.size()==2); // No automatic renewals while idle.
    bool warm=false;
    std::string gen="42-123";
    SUBCASE("same flow, 11 seconds between requests") { warm=true; }
    SUBCASE("different port") { p.member=member("192.168.50.10","53015","198.51.100.8"); }
    SUBCASE("new observer generation") { gen="43-123"; }
    SUBCASE("lost counter history") { p.tx=1; }
    SUBCASE("replies now reach the rule") { counts=RuleCounts{0,1}; }
    SUBCASE("unreadable counters") { counts.reset(); }
    tick(21,gen); tick(22,gen);
    request();
    CHECK(tick(23,gen)=="A 12 1\n");
    REQUIRE(actions.size()==(warm ? 4 : 3));
    CHECK(actions[2][2]==name);
    CHECK(actions[2][5]=="3");
    if (warm) CHECK(actions[3]==actions[1]);
}

TEST_CASE("QUIC Ultra: refresh only a still growing, recently missed two-way transfer") {
    using namespace video_priority;
    static MarkCount counts;
    counts=RuleCounts{};
    Live live;
    Points rows{{"48",{member("192.168.50.10","53014","198.51.100.8"),140,61600,5221043,false}}};
    auto& p=rows.at("48");
    std::vector<Args> actions;
    const auto tick=[&](int t) {
        return live.sample("42-123",rows,t*1000,false,[&](const Args& cmd) {
            actions.push_back(cmd);
            return true;
        },[]{return counts;},true);
    };
    tick(10); tick(11);
    p.tx+=30; p.up+=11505; p.rx+=115796;
    REQUIRE(tick(12)=="A 48 1\n");
    p.tx+=15; p.up+=244; p.rx+=107878;
    tick(13); tick(14);
    REQUIRE(tick(15)=="K 48 5\n");
    for (int t=16;t<=22;++t) tick(t);
    REQUIRE(actions.size()==2);
    bool refresh=false;
    p.tx+=11; p.up+=202; p.rx+=127467;
    SUBCASE("continued hidden reply") { refresh=true; }
    SUBCASE("no reply") { p.rx-=127467; }
    SUBCASE("no outgoing data") { p.up-=202; }
    SUBCASE("other socket") { p.member=member("192.168.50.10","53015","198.51.100.8"); }
    SUBCASE("missing counter") { counts.reset(); }
    SUBCASE("new hit") { counts=RuleCounts{1,1,1271,1271}; }
    SUBCASE("repeated timestamp") { tick(22); }
    CHECK(tick(23).empty());
    REQUIRE(actions.size()==(refresh ? 3 : 2));
    if (refresh) CHECK(actions.back()==Args{"ipset","add",cpu_name,p.member,"timeout","12","-exist"});
    tick(24);
    for (int t=25;t<=40;++t) { ++p.tx; p.up+=80; p.rx+=100000; tick(t); }
    CHECK(actions.size()==(refresh ? 3 : 2));
}

TEST_CASE("Ultra 20:30:43: cover a late CPU handoff only on the same missed QUIC download") {
    using namespace video_priority;
    Live live;
    Points rows{{"3",{member("192.168.50.10","53014","198.51.100.8"),780,61507,4136389,false,true}}};
    auto& p=rows.at("3");
    MarkCount counts=RuleCounts{};
    std::vector<int> grants;
    bool reject_renewal=false, skip=false, cover=false;
    const auto tick=[&](int t) {
        return live.sample("42-123",rows,t,false,[&](const Args& cmd) {
            if (cmd[2]==name) {
                if (reject_renewal && t==39000) return false;
                grants.push_back(t);
            }
            return true;
        },[&]{return counts;},true);
    };
    SUBCASE("bidirectional delivery resumes after the two-grant cap") { cover=true; }
    SUBCASE("interrupted extension does not hide the later handoff") { reject_renewal=cover=true; }
    SUBCASE("missing 20:30:39 tick, new transition and fresh transfer") { skip=cover=true; }
    bool changed=false,fast=false,idle=false,gap=false,port=false;
    SUBCASE("shared rule saw traffic before handoff") { changed=true; }
    SUBCASE("FASTNAT flag never changed") { fast=true; }
    SUBCASE("idle") { idle=true; }
    SUBCASE("gap") { gap=true; }
    SUBCASE("new port") { port=true; }
    SUBCASE("missing tick then no transition") { skip=fast=true; }
    SUBCASE("missing tick then a changed counter") { skip=changed=true; }
    SUBCASE("missing tick then new port") { skip=port=true; }
    tick(34000); tick(35000);
    p.tx=791; p.up=72419; p.rx=4148909;
    CHECK(tick(36000)=="A 3 1\n");
    for (int t=37;t<=42;t++) {
        p.tx+=80; p.up+=1700; p.rx+=400000;
        if (!skip || t!=39) tick(t*1000);
    }
    const unsigned before=reject_renewal || skip ? 1 : 2;
    REQUIRE(grants.size()==before);
    p.fastnat=fast;
    p.tx+=113; p.up+=1582; p.rx+=485015;
    tick(43000);
    if (!gap) tick(44000);
    if (port) p.member=member("192.168.50.10","53015","198.51.100.8");
    if (changed) counts=RuleCounts{1,1,1271,1271};
    if (!idle) { p.tx+=129; p.up+=12658; p.rx+=740808; }
    CHECK(tick(45000)==(cover?"A 3 1\n":""));
    for (int t=46;t<=57;t++) {
        if (!idle) { p.tx+=200; p.up+=3000; p.rx+=875000; }
        tick(t*1000);
    }
    CHECK(grants.size()==before+(cover?2:0));
    if (cover) CHECK(grants.back()==48000);
}

TEST_CASE("Ultra 21:30: a stalled warm QUIC transfer gets its next reply covered before the poll") {
    using namespace video_priority;
    Live live;
    Points rows{{"4",{member("192.168.50.10","53014","198.51.100.8"),4827,349547,30131090}}};
    auto& p=rows.at("4");
    const MarkCount counts=RuleCounts{1317,1317,1635128,1635128};
    std::vector<int> grants;
    int cpu_until=0, until=0, t=0;
    auto step=[&](int ms,int sent=0,int up=0,int rx=0) {
        p.tx+=sent; p.up+=up; p.rx+=rx;
        if (rx>=32768) {
            CHECK(ms<until);
            CHECK(ms<cpu_until);
        }
        t=ms;
        int writes=0;
        live.sample("42-123",rows,ms,false,[&](const Args& cmd) {
            CHECK(++writes<=2);
            CHECK(cmd[3]==p.member);
            if (cmd[2]==cpu_name) cpu_until=ms+12000;
            else {
                CHECK(cmd[2]==name);
                if (grants.size()>=2) CHECK(ms-grants[grants.size()-2]>=8000);
                grants.push_back(ms);
                until=ms+3000;
            }
            return true;
        },[&]{return counts;},true);
    };
    auto quiet=[&](int to) { while (t<to) step(t+1000); };
    step(38000); quiet(42000);
    step(43000,2,137,59); quiet(52000);
    CHECK(grants.empty());
    step(53000,4,1722,169);
    step(54000,21,4317,35936);
    step(55000,9,6017,121956);
    quiet(62000);
    step(63000,2,137,59);
    step(64000,4,3193,212); quiet(71000);
    step(72000,2,137,59);
    step(73000);
    step(74000,7,3268,69060);
    quiet(81000);
    step(82000,2,137,62);
    step(83000,33,11016,67190);
    step(84000,4,2960,44); quiet(90000);
    step(91000,2,137,59);
    step(92000,4,3160,212); quiet(96000);
    step(99000); // lost snapshots invalidate the prediction
    step(100000,1,74,0);
    step(101000,2,140,108);
    step(102000,3,214,181);
    step(103000,4,3189,211); quiet(110000);
    step(110999,3,214,108);
    step(112000,27,4579,153717);
    CHECK(grants.size()<=9);
    CHECK(std::find(grants.begin(),grants.end(),110999)!=grants.end());
}

TEST_CASE("QUIC refill: an isolated control cannot prepare software handling forever") {
    using namespace video_priority;
    Live live;
    Points rows{{"4",{member("192.168.50.10","53014","198.51.100.8"),201,52533,7032581}}};
    auto& p=rows.at("4");
    MarkCount counts=RuleCounts{};
    bool gap=false, prefix=true, answered=false;
    unsigned packets=4, bytes=1722;
    int age=10;
    SUBCASE("expired") { age=13; }
    SUBCASE("too early") { age=4; }
    SUBCASE("no previous exchange") { prefix=false; }
    SUBCASE("unanswered keeps") { bytes=300; }
    SUBCASE("an ACK train") { packets=18; }
    SUBCASE("gap in counters") { gap=true; }
    SUBCASE("recent data") { answered=true; }
    SUBCASE("unreadable rule") { counts.reset(); }
    auto tick=[&](int t) {
        live.sample("42-123",rows,t*1000,false,[](const Args&) {
            FAIL_CHECK("unexpected grant");
            return false;
        },[&]{return counts;},true);
    };
    tick(10); tick(11);
    if (prefix) { p.tx+=2; p.up+=137; p.rx+=59; }
    tick(12);
    for (int i=1;i<age;++i) {
        if (answered && i==4) p.rx+=262144;
        if (!gap || i!=3) tick(12+i);
    }
    p.tx+=packets; p.up+=bytes; p.rx+=169;
    tick(12+age);
}

TEST_CASE("QUIC refill requires a real upload between two short exchanges on one eligible socket") {
    using namespace video_priority;
    Live live;
    Points rows{{"4",{member("192.168.50.10","53014","198.51.100.8"),201,52533,7032581}}};
    auto& p=rows.at("4");
    MarkCount counts=RuleCounts{4,4,300,300};
    std::string gen="42-123";
    bool cpu=true, prefix=true, data=true, missing=false, arm=false, small=false;
    bool ack=false, answered=false, change=false, restarted=false, busy=false, late=false;
    SUBCASE("compact demand in the same frame as partial data") { arm=true; }
    SUBCASE("short exchanges alone") { data=false; }
    SUBCASE("ACK train") { ack=true; }
    SUBCASE("full data before the next exchange") { answered=true; }
    SUBCASE("incomplete counters") { counts.reset(); }
    SUBCASE("no software hook") { cpu=false; }
    SUBCASE("only a cold port") { p.rx=120000; }
    SUBCASE("a real upload without the first exchange") { prefix=false; }
    SUBCASE("a lost poll clears the prediction") { missing=true; }
    SUBCASE("new port") { change=true; }
    SUBCASE("new generation") { restarted=true; }
    SUBCASE("real request takes precedence") { busy=true; }
    SUBCASE("expired pairing") { late=true; }
    SUBCASE("control without a reply") { small=true; }
    SUBCASE("TCP") { p.tcp=true; p.member=member("192.168.50.10","53014","198.51.100.8",true); }
    std::vector<std::string> writes;
    auto tick=[&](int seconds) {
        writes.clear();
        live.sample(gen,rows,seconds*1000,false,[&](const Args& cmd) {
            if (cmd[3]==p.member) writes.push_back(cmd[2]);
            return true;
        },[&]{return RuleSnapshot{counts,counts};},cpu,{},true);
    };
    if (busy) rows["8"]={member("192.168.50.10","53028","198.51.100.8"),100,20000,3200000};
    tick(10); tick(11);
    if (prefix) { p.tx+=2; p.up+=137; p.rx+=59; }
    tick(12);
    CHECK(writes.empty());
    if (data) { p.tx+=ack?50:7; p.up+=3268; p.rx+=69060; }
    tick(13);
    if (answered) p.rx+=96000;
    for (int i=14;i<(late?26:21);++i) if (!missing || i!=18) tick(i);
    if (change) p.member=member("192.168.50.10","53015","198.51.100.8");
    if (restarted) gen="42-124";
    if (busy) { rows["8"].tx+=4; rows["8"].up+=3333; }
    p.tx+=2; p.up+=137; if (!small) p.rx+=59;
    tick(late?26:21);
    if (arm) {
        REQUIRE(writes.size()==2);
        CHECK(writes[0]==name);
        CHECK(writes[1]==cpu_name);
    } else CHECK(writes.empty());
    for (int i=late?27:22;i<50;++i) {
        if (i%8==0) { p.tx+=2; p.up+=137; p.rx+=59; }
        tick(i);
        CHECK(writes.empty());
    }
}

TEST_CASE("Ultra 20:59:14: compact upload precedes the full reply on the prebuffered QUIC port") {
    using namespace video_priority;
    Live live;
    MarkCount counts=RuleCounts{4,4,1450,1450};
    Points rows{{"14",{member("192.168.50.10","53014","198.51.100.8"),238,40513,2360014,false,true}}};
    auto& p=rows.at("14");
    int cpu_at=0;
    auto tick=[&](int t) {
        return live.sample("42-123",rows,t,false,[&](const Args& cmd) {
            if (cmd[2]==cpu_name) { CHECK_FALSE(cpu_at); cpu_at=t; }
            return true;
        },[&]{return counts;},true);
    };
    bool arm=false;
    SUBCASE("S11 before the 177751-byte reply") { arm=true; }
    SUBCASE("missing rule baseline") { counts.reset(); }
    SUBCASE("small prebuffer, not an upload-heavy opening") { p.rx=120000; }
    tick(10000); tick(11000);
    p.tx+=5; p.up+=3758; p.rx+=249;
    SUBCASE("ACKs only") { p.tx+=45; }
    SUBCASE("no active fastnat hint") { p.fastnat=false; }
    SUBCASE("ordinary first chunk") { p.rx+=1024; }
    SUBCASE("different port") { p.member=member("192.168.50.10","53015","198.51.100.8"); }
    tick(12000);
    CHECK(cpu_at==(arm?12000:0));
    if (arm) {
        p.tx+=8; p.up+=503; p.rx+=177751;
        tick(13000);
        CHECK(cpu_at==12000);
    }
}

TEST_CASE("Ultra 20:58:05: a partial hit and FASTNAT transition can straddle two samples") {
    using namespace video_priority;
    Live live;
    MarkCount counts=RuleCounts{};
    Points rows{{"7",{member("192.168.50.10","53014","198.51.100.8"),493,77541,3292777,false,true}}};
    auto& p=rows.at("7");
    std::vector<std::int64_t> grants;
    const auto tick=[&](int t,int tx,int up,int rx) {
        p.tx=tx; p.up=up; p.rx=rx;
        return live.sample("42-123",rows,t,false,[&](const Args& cmd) {
            if (cmd[2]==name) grants.push_back(t);
            return true;
        },[&]{return counts;},true);
    };
    bool simultaneous=false,cover=false,unseen=false,other=false,unreadable=false;
    SUBCASE("same poll as the one visible packet") { simultaneous=cover=true; }
    SUBCASE("transition sampled before the only visible packet") { cover=true; }
    SUBCASE("no transition") { unseen=true; }
    SUBCASE("another packet outside the measured interval") { other=true; }
    SUBCASE("missing counter on close") { unreadable=true; }
    tick(39697,493,77541,3292777);
    tick(40697,493,77541,3292777);
    CHECK(tick(41697,549,90839,3376332)=="A 7 1\n");
    tick(42710,796,99928,5101369);
    tick(43699,943,102825,6242389);
    CHECK(tick(44701,989,103550,6832635)=="K 7 5\nA 7 1\n");
    tick(45697,1100,114823,7426356);
    p.fastnat=simultaneous || unseen;
    tick(46713,1212,116528,7980800);
    p.fastnat=unseen;
    counts=RuleCounts{1,1,1278,1278};
    if (unreadable) counts.reset();
    CHECK(tick(47709,1552,133985,9831802)==(unreadable?"K 7 3\n":"K 7 7\n"));
    counts=other ? RuleCounts{2,2,2556,2556} : RuleCounts{1,1,1278,1278};
    CHECK(tick(48694,1769,141862,11506326).empty());
    CHECK(tick(49700,1812,142499,11720537)==(cover?"A 7 1\n":""));
    CHECK(grants.size()==(cover?3:2));
}

TEST_CASE("QUIC PPE repairs a late hook after nfqws2 startup without taking ownership of its queue") {
    using namespace video_priority;
    VideoFirewall fw;
    bool owned=false;
    fw.pair=Pair::cpu;
    fw.set=fw.attached=fw.second=true;
    fw.queued="-A FORWARD -j nfqws_pre\n";
    fw.late_in=fw.late_out=true;
    auto apply=[&] { return install(fw,owned,nullptr,Pair::cpu); };
    SUBCASE("upgrade both, then only reply after firmware reorder") {
        REQUIRE(apply());
        CHECK(fw.deletes==2);
        CHECK(fw.adds==2);
        CHECK(apply());
        CHECK(fw.adds==2);
        fw.late_in=true;
        fw.queued="-A FORWARD -p udp -j NFQUEUE --queue-num 300\n";
        REQUIRE(apply());
        CHECK(fw.adds==3);
        CHECK(fw.deletes==3);
        CHECK(fw.destroys==0);
    }
    SUBCASE("incomplete listing") {
        fw.truncated=true;
        CHECK_FALSE(apply());
        CHECK(fw.deletes==0);
    }
    SUBCASE("interrupted insert preserves the sibling and set") {
        fw.reject_second=true;
        CHECK_FALSE(apply());
        REQUIRE(fw.attached);
        REQUIRE(fw.set);
        fw.reject_second=false;
        CHECK(apply());
        CHECK(fw.second);
        CHECK(fw.destroys==0);
    }
}

TEST_CASE("QUIC software exception requires both directions of the exact established socket") {
    using namespace video_priority;
    const Args send={"iptables","-t","mangle","-I","FORWARD","-p","udp","--dport","443",
        "-m","conntrack","--ctdir","ORIGINAL","--ctstate","ESTABLISHED","-m","set",
        "--match-set","KpbrVideoCpu4","src,src,dst","-m","comment","--comment",
        "keen-pbr-video-cpu-out4","-j","PPE"};
    const Args receive={"iptables","-t","mangle","-I","FORWARD","-p","udp","--sport","443",
        "-m","conntrack","--ctdir","REPLY","--ctstate","ESTABLISHED","-m","set",
        "--match-set","KpbrVideoCpu4","dst,dst,src","-m","comment","--comment",
        "keen-pbr-video-cpu-in4","-j","PPE"};
    CHECK(hook(Pair::cpu,false,"-I")==send);
    CHECK(hook(Pair::cpu,true,"-I")==receive);
    const Args cmd={"ipset","add",cpu_name,"192.168.50.10,udp:52740,198.51.100.4","timeout","12","-exist"};
    VideoFirewall fw;
    fw.pair=Pair::cpu;
    bool owned=false;
    REQUIRE(install(fw,owned,nullptr,Pair::cpu));
    int n=0;
    auto write=[&](const Args& c) {
        if(c==cmd) { ++n;return true; }
        return fw(c).exit_code==0;
    };
    CHECK(grant(write,cmd));
    fw.second=false;
    CHECK_FALSE(grant(write,cmd));
    CHECK(n==1);
    fw.shared=true;
    CHECK_FALSE(remove(fw,owned,Pair::cpu));
    CHECK(fw.attached);
    fw.shared=false;
    CHECK(remove(fw,owned,Pair::cpu));
    CHECK_FALSE(fw.set);
}

TEST_CASE("Shorts: midpoint deadline includes firewall work and only proven uploads justify a moderate scan") {
    CHECK(VideoSampler::followup_delay(10000,10000)==500);
    CHECK(VideoSampler::followup_delay(10000,10220)==280);
    CHECK(VideoSampler::followup_delay(10000,10510)==1);
    CHECK(VideoSampler::followup_delay(10000,10750)==-1);
    CHECK(VideoSampler::followup_delay(10000,9999)==-1);
    const auto sample=[](std::uint64_t tx, std::uint64_t rx, std::uint64_t upload) {
        return VideoSamples{"42-123", {{"6",{tx,rx,upload}}}};
    };
    std::string report;
    VideoSampler sampler;
    CHECK_FALSE(sampler.observe(sample(100,300000,50000),10000,17,report));
    REQUIRE(sampler.observe(sample(114,300157,61146),11000,17,report));
    CHECK(sampler.sampled_at()==11000);
    CHECK(sampler.supplement(sample(114,300157,61146),11760).empty());
    for (int i=1;i<=4;++i)
        CHECK(sampler.observe(sample(114+i*14,300157,61146+i*11000),11000+i*1000,17,report)==(i==4));
    const auto extra=[&](int cost, int rx, int gain, int up) {
        VideoSampler fresh;
        fresh.observe(sample(100,rx,50000),10000,cost,report);
        return fresh.observe(sample(114,rx+gain,up),11000,cost,report);
    };
    CHECK_FALSE(extra(25,300000,157,61146));
    CHECK_FALSE(extra(17,300000,157,0));
    CHECK_FALSE(extra(17,300000,157,51000));
    CHECK_FALSE(extra(17,300000,4096,61146));
    CHECK_FALSE(extra(17,65000,157,61146));
}

TEST_CASE("continued video sampling shares one midpoint and validates generation") {
    VideoSampler sampler;
    std::string report;
    const auto sample = [](std::uint64_t tx, std::uint64_t rx) {
        return VideoSamples{"42-123", {{"1",{tx,rx}}, {"2",{tx,rx}}}};
    };
    CHECK_FALSE(sampler.observe(sample(3,65000),10000,1,report));
    CHECK_FALSE(sampler.observe(sample(3,65000),11000,1,report));
    CHECK(sampler.observe(sample(5,65100),12000,1,report));
    CHECK(sampler.due(12355));
    CHECK_FALSE(sampler.due(12755));
    sampler.supplement(sample(6,153000),12355);
    CHECK_FALSE(sampler.due(12356));
    CHECK_FALSE(sampler.observe(sample(7,155000),13000,1,report));
    CHECK(report.find("P 1 12355 153000\nP 2 12355 153000\n")!=std::string::npos);
    CHECK_FALSE(sampler.observe(sample(8,155020),14000,1,report));
    CHECK_FALSE(sampler.observe(sample(8,155020),15000,1,report));
    CHECK_FALSE(sampler.observe(sample(9,155020),16000,13,report));
    CHECK_FALSE(sampler.observe(sample(9,155020),17000,1,report));
    CHECK(sampler.observe(sample(10,155030),18000,1,report));
    sampler.supplement(sample(11,196000),18350);
    report.clear();
    auto other=sample(12,197000);
    other.generation="17-8";
    CHECK_FALSE(sampler.observe(other,19000,1,report));
    CHECK(report=="M 19000\n");
    VideoSampler lite(true);
    CHECK_FALSE(lite.observe(sample(3,65000),10000,1,report));
    CHECK_FALSE(lite.observe(sample(5,65100),11000,1,report));
    CHECK_FALSE(lite.due(11350));
}

TEST_CASE("continued QUIC publishes a fresh half-second sample without manufacturing silence") {
    VideoSampler sampler;
    std::string report;
    const auto sample=[](std::uint64_t tx, std::uint64_t rx) {
        return VideoSamples{"42-123", {{"1",{tx,rx}}, {"2",{tx,rx}}, {"3",{tx,rx}}}};
    };
    CHECK_FALSE(sampler.observe(sample(3,65000),10000,1,report));
    report="42-123 1700\n1 7 65100\n2 7 65100\n3 7 65100\n";
    REQUIRE(sampler.observe(sample(7,65100),11000,1,report));
    auto detail=sample(7,65100);
    detail.continued["2"].rx+=64000;
    detail.continued.erase("3");
    const auto fast=sampler.supplement(detail,11500);
    CHECK(fast==report+"F 1 11500 65100\nF 2 11500 129100\n");
    CHECK(sampler.supplement(detail,11510).empty());
    report.clear();
    CHECK_FALSE(sampler.observe(sample(12,130000),12000,1,report));
    CHECK(report=="M 12000\nP 1 11500 65100\nP 2 11500 129100\n");
    CHECK(sampler.observe(sample(16,130005),13000,1,report));
    CHECK(sampler.supplement(sample(1,1),13500).empty());
    CHECK_FALSE(sampler.observe(sample(20,130010),14000,1,report));
    REQUIRE(sampler.observe(sample(24,130030),15000,1,report));
    REQUIRE_FALSE(sampler.supplement(sample(27,130050),15500).empty());
    report.clear();
    CHECK_FALSE(sampler.observe(sample(25,160000),16000,1,report));
    CHECK(report=="M 16000\n"); // TX went backwards relative to the midpoint.
}

TEST_CASE("passive Googlevideo history keeps independent attempts and cannot authorize a trial") {
    const std::string header = "42-123 1700\n";
    const std::string flow = "1 192.168.50.10 198.51.100.12 udp yt_quic 2 r1.googlevideo.com ";
    const std::string counts = "1640 1654 1654 450 9874 4 0 -1 small_replies\n";
    const auto text = header + flow + counts +
        "2 192.168.50.10 198.51.100.12 udp yt_quic 1 r1.googlevideo.com 1641 1648 1648 0 76000 10 0 3 growth\n"
        "3 fd00::4 2001:4860::12 tcp gv_tcp 1 rr1---sn-aj5go5-53.googlevideo.com 1699 1700 0 0 0 0 1 -1 waiting\n";
    const auto result = parse_video_history(text,"42-123",1700);
    REQUIRE(result.is_array());
    REQUIRE(result.size()==3);
    CHECK(result[0]["bytes"]==9874);
    CHECK(result[1]["first32"]==3);
    const auto resumed = header+flow+"1641 1658 1658 0 76000 10 0 3 growth R ";
    const auto continued = parse_video_history(resumed+"3 352 1\n","42-123",1700);
    REQUIRE(continued.is_array());
    CHECK(continued[0]["resume_ms"]==352);
    CHECK(continued[0]["resumes"]==3);
    CHECK(continued[0]["resume_stalls"]==1);
    const auto quality=header+flow+"1641 1658 1658 0 760000 10 0 2 growth ";
    for (const auto* prefix : {"","R 2 1500 1 "}) {
        const auto valid=parse_video_history(quality+prefix+"Q 500 1000 3000 2 1\n","42-123",1700);
        REQUIRE(valid.is_array());
        CHECK(valid[0]["fill512_ms"]==3000);
        CHECK(valid[0]["paced_runs"]==1);
    }
    for (const auto* fields : {"Q -1 1 1 0 0","Q 1 -1 2 0 0","Q 2 1 3 0 0","Q 1 2 3 99 0",
                               "Q 1 2 3 0 -1","Q 1 2 3 0 0 tail","R 1 0 0 Q 1 2"})
        CHECK(parse_video_history(quality+fields+"\n","42-123",1700).is_null());
    // The start can predate the history window; the last sample cannot.
    const auto playback=header+flow+"500 1699 1699 1000 32500000 13044 0 2 growth R ";
    const auto live=parse_video_history(playback+"320 1000 3\n"+
        "2 192.168.50.10 198.51.100.12 tcp gv_tcp 1 r1.googlevideo.com 1699 1700 0 0 0 0 0 -1 waiting\n",
        "42-123",1700);
    REQUIRE(live.is_array());
    REQUIRE(live.size()==2);
    CHECK(live[0]["started"]==500);
    CHECK(live[0]["resumes"]==320);
    CHECK(live[1]["reason"]=="waiting");
    const std::string long_tcp="1 192.168.50.10 198.51.100.12 tcp ";
    const std::string tail=" 1 r1.googlevideo.com 500 1699 1699 0 99999 22 0 2 growth T\n";
    CHECK(parse_video_history(header+long_tcp+"gv_tcp"+tail,"42-123",1700).is_array());
    CHECK(parse_video_history(header+long_tcp+"tcp_general"+tail,"42-123",1700).is_null());
    CHECK(parse_video_history(playback+"1200 1000 3\n","42-123",1700).is_null());
    for (const auto* invalid : {
            "500 1699 1699 0 99999 22 0 2 sampling\n",
            "500 1699 1699 0 40000 22 0 2 growth\n",
            "500 1699 1699 0 99999 22 0 -1 growth\n",
            "500 1699 1699 0 99999 22 0 112 growth\n",
            "500 1699 600 0 99999 22 0 2 growth\n",
            "500 800 800 0 99999 22 0 2 growth\n"}) {
        CHECK(parse_video_history(header+flow+invalid,"42-123",1700).is_null());
    }
    CHECK(parse_video_history(header+
        "1 192.168.50.10 198.51.100.12 tcp gv_tcp 1 r1.googlevideo.com 500 1699 1699 0 99999 22 0 2 growth\n",
        "42-123",1700).is_null());
    CHECK(parse_video_history(resumed+"1 400 2\n","42-123",1700).is_null());
    CHECK(parse_video_history(resumed+"2 351 0 extra\n","42-123",1700).is_null());
    CHECK(result[2]["retries"]==1);
    CHECK(parse_video_history(header,"42-123",1700).empty());
    CHECK(parse_video_history(text,"42-321",1700).is_null());
    CHECK(parse_video_history(text,"42-123",1701).is_null());
    CHECK(parse_video_history(text + flow + counts,"42-123",1700).is_null());
    CHECK(parse_video_history(text.substr(0,text.size()-1),"42-123",1700).is_null());
    CHECK(parse_video_history(header+flow+"700 712 712 1 4 4 0 -1 small_replies\n","42-123",1700).is_null());
    CHECK(parse_video_history(header+flow+"1695 1699 1699 81000 1 4 0 3 growth\n","42-123",1700).is_null());
    for (const auto* name : {"notgooglevideo.com","a.googlevideo.com.evil","a..googlevideo.com","a/b.googlevideo.com"}) {
        CHECK(parse_video_history(header+"1 192.168.50.10 198.51.100.12 udp yt_quic 2 "+name+" "+counts,
                                  "42-123",1700).is_null());
    }
    auto report = parse_cdn_report("42-123 1700 0\n","42-123",1700);
    report["observations"]=result;
    auto request=result[0];
    request.update(nlohmann::json{{"generation","42-123"},{"ack",0},{"op","start"},{"mode","auto"}});
    CHECK(cdn_command(report,request,1000).empty());
}

TEST_CASE("CDN mailbox accepts only observed tuples, one generation and one round") {
    const std::string report = "42-123 100 0\nE 192.168.50.10 198.51.100.12 tcp gv_tcp 2 5 9874 12 small_replies 2 900 100\n";
    CHECK(parse_cdn_report(report, "42-124", 100).is_null());
    CHECK(parse_cdn_report(report, "42-123", 109).is_null());
    CHECK(parse_cdn_report(report+"E * * tcp gv_tcp 1 1 0 0 waiting 0 0 100\n","42-123",100).is_null());
    const auto snapshot = parse_cdn_report(report,"42-123",100);
    REQUIRE(snapshot.is_object());
    auto request = snapshot["endpoints"].at(0);
    request.update(nlohmann::json{{"op","start"},{"mode","window"},{"ack",0},{"generation","42-123"}});
    const auto command = cdn_command(snapshot,request,1000);
    CHECK(command == "42-123 1000 start 192.168.50.10 198.51.100.12 tcp gv_tcp window\n");
    request["client"]="192.168.1.152";
    CHECK(cdn_command(snapshot,request,1000).empty());
    TemporaryDirectory tmp;
    const auto path=(tmp.path/"control").string();
    REQUIRE(publish_cdn_command(command,0,path));
    CHECK_FALSE(publish_cdn_command("42-123 1001 play 1000 1\n",0,path));
    const auto active=parse_cdn_report("42-123 100 1000\nT 192.168.50.10 198.51.100.12 tcp gv_tcp 1000 2 auto 2 ready 280 -1 0 0 -1 waiting 0\nR 2 1 0 0 700\n","42-123",100);
    REQUIRE(active.is_object());
    request.update(nlohmann::json{{"op","play"},{"ack",1000},{"session",1000},{"round",1}});
    CHECK(cdn_command(active,request,2000).empty());
    request["round"]=2;
    CHECK(cdn_command(active,request,2000)=="42-123 2000 play 1000 2\n");
    request["op"]="stop";
    CHECK(publish_cdn_command(cdn_command(active,request,2100),1000,path));
}

} // namespace keen_pbr3
