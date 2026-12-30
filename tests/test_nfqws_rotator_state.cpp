#include "../src/util/nfqws_rotator_state.hpp"
#include "../src/api/nfqws_status_view.hpp"
#include "../src/util/nfqws_cdn.hpp"

#include <doctest/doctest.h>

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
    std::istringstream watch("100 42-123\n1 192.168.1.44 1234 84.47.178.12\n"
                             "2 192.168.1.44 1234 84.47.178.12 tcp\n");
    const std::string tuple = " src=192.168.1.44 dst=84.47.178.12 sport=1234 dport=443 packets=11 "
                              "bytes=1000 src=84.47.178.12 dst=192.168.1.44 sport=443 dport=1234 packets=5 bytes=";
    std::istringstream table("ipv4 2 udp 17 60" + tuple + "9874\nipv4 2 tcp 6 60 ESTABLISHED" + tuple + "1700000\n");
    CHECK(sample_video_counters(watch, table, 100) == "42-123 100\n2 11 1700000\n1 11 9874\n");
}

TEST_CASE("passive Googlevideo history keeps independent attempts and cannot authorize a trial") {
    const std::string header = "42-123 1700\n";
    const std::string flow = "1 192.168.1.44 84.47.178.12 udp yt_quic 2 r1.googlevideo.com ";
    const std::string counts = "1640 1654 1654 450 9874 4 0 -1 small_replies\n";
    const auto text = header + flow + counts +
        "2 192.168.1.44 84.47.178.12 udp yt_quic 1 r1.googlevideo.com 1641 1648 1648 0 76000 10 0 3 growth\n"
        "3 fd00::4 2001:4860::12 tcp gv_tcp 1 rr1---sn-aj5go5-53.googlevideo.com 1699 1700 0 0 0 0 1 -1 waiting\n";
    const auto result = parse_video_history(text,"42-123",1700);
    REQUIRE(result.is_array());
    REQUIRE(result.size()==3);
    CHECK(result[0]["bytes"]==9874);
    CHECK(result[1]["first32"]==3);
    CHECK(result[2]["retries"]==1);
    CHECK(parse_video_history(header,"42-123",1700).empty());
    CHECK(parse_video_history(text,"42-321",1700).is_null());
    CHECK(parse_video_history(text,"42-123",1701).is_null());
    CHECK(parse_video_history(text + flow + counts,"42-123",1700).is_null());
    CHECK(parse_video_history(text.substr(0,text.size()-1),"42-123",1700).is_null());
    CHECK(parse_video_history(header+flow+"700 712 712 1 4 4 0 -1 small_replies\n","42-123",1700).is_null());
    CHECK(parse_video_history(header+flow+"1695 1699 1699 81000 1 4 0 3 growth\n","42-123",1700).is_null());
    for (const auto* name : {"notgooglevideo.com","a.googlevideo.com.evil","a..googlevideo.com","a/b.googlevideo.com"}) {
        CHECK(parse_video_history(header+"1 192.168.1.44 84.47.178.12 udp yt_quic 2 "+name+" "+counts,
                                  "42-123",1700).is_null());
    }
    auto report = parse_cdn_report("42-123 1700 0\n","42-123",1700);
    report["observations"]=result;
    auto request=result[0];
    request.update(nlohmann::json{{"generation","42-123"},{"ack",0},{"op","start"},{"mode","auto"}});
    CHECK(cdn_command(report,request,1000).empty());
}

TEST_CASE("CDN mailbox accepts only observed tuples, one generation and one round") {
    const std::string report = "42-123 100 0\nE 192.168.1.44 84.47.178.12 tcp gv_tcp 2 5 9874 12 small_replies 2 900 100\n";
    CHECK(parse_cdn_report(report, "42-124", 100).is_null());
    CHECK(parse_cdn_report(report, "42-123", 109).is_null());
    CHECK(parse_cdn_report(report+"E * * tcp gv_tcp 1 1 0 0 waiting 0 0 100\n","42-123",100).is_null());
    const auto snapshot = parse_cdn_report(report,"42-123",100);
    REQUIRE(snapshot.is_object());
    auto request = snapshot["endpoints"].at(0);
    request.update(nlohmann::json{{"op","start"},{"mode","window"},{"ack",0},{"generation","42-123"}});
    const auto command = cdn_command(snapshot,request,1000);
    CHECK(command == "42-123 1000 start 192.168.1.44 84.47.178.12 tcp gv_tcp window\n");
    request["client"]="192.168.1.152";
    CHECK(cdn_command(snapshot,request,1000).empty());
    TemporaryDirectory tmp;
    const auto path=(tmp.path/"control").string();
    REQUIRE(publish_cdn_command(command,0,path));
    CHECK_FALSE(publish_cdn_command("42-123 1001 play 1000 1\n",0,path));
    const auto active=parse_cdn_report("42-123 100 1000\nT 192.168.1.44 84.47.178.12 tcp gv_tcp 1000 2 auto 2 ready 280 -1 0 0 -1 waiting 0\nR 2 1 0 0 700\n","42-123",100);
    REQUIRE(active.is_object());
    request.update(nlohmann::json{{"op","play"},{"ack",1000},{"session",1000},{"round",1}});
    CHECK(cdn_command(active,request,2000).empty());
    request["round"]=2;
    CHECK(cdn_command(active,request,2000)=="42-123 2000 play 1000 2\n");
    request["op"]="stop";
    CHECK(publish_cdn_command(cdn_command(active,request,2100),1000,path));
}

} // namespace keen_pbr3
