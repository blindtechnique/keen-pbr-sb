#include <doctest/doctest.h>
#include "../src/update/package_process.hpp"

namespace {
using namespace std::chrono_literals;
using Process = keen_pbr3::PackageProcess;
using Start = Process::Start;

bool wait_for_reap(const Process& process) {
    for (int i = 0; i < 250 && process.active(); ++i)
        std::this_thread::sleep_for(10ms);
    return !process.active();
}

TEST_CASE("a busy maintenance lease is not an update progress indicator") {
    using keen_pbr3::matches_update_observation;
    using View = keen_pbr3::UpdateObservation;
    for (const auto* token : {"config-save.42.1.2", "backup-read.42.3.4",
                              "nfqws-upgrade.42.3.4", "legacy-update-other.42", ""}) {
        CHECK(matches_update_observation(View::maintenance_busy, token, false));
        CHECK_FALSE(matches_update_observation(View::package_progress, token, false));
    }
    CHECK(matches_update_observation(View::package_progress, "legacy-update.42.3.4", false));
    CHECK(matches_update_observation(View::package_progress, "", true));
}

TEST_CASE("package helper survives the end of the initiating HTTP request") {
    Process process;
    {
        Process request = process;
        REQUIRE(request.launch({"/bin/sleep", "0.35"}, {}, [](pid_t) { return true; })
                == Start::ready);
    }
    CHECK(process.active());
    CHECK(process.launch({"/bin/true"}, {}, [](pid_t) { return true; }) == Start::busy);
    CHECK(wait_for_reap(process));
    CHECK_FALSE(process.failed_without_report());
}

TEST_CASE("package helper failure is not acknowledged by another owner's lock") {
    Process process;
    auto foreign = [](pid_t pid) { return pid == ::getpid(); };
    CHECK(process.launch({"relative.sh"}, {}, foreign) == Start::failed);
    CHECK(process.launch({"/missing/keen-pbr"}, {}, foreign) == Start::failed);
    CHECK(process.launch({"/bin/false"}, {}, foreign) == Start::failed);
    CHECK_FALSE(process.active());
}

TEST_CASE("package helper accepts literal argv and a private outbound, not daemon descriptors") {
    Process process;
    int ends[2];
    REQUIRE(::pipe(ends) == 0);
    const auto fd = std::to_string(ends[1]);
    const auto start = process.launch(
        {"/bin/sh", "-c",
         "test ! -e /proc/self/fd/$1 && test \"$2\" = 'tag $HOME ; *' && "
         "test \"$KEEN_PBR_UPDATE_OUTBOUND\" = 'my route' && sleep 0.4",
         "mock", fd, "tag $HOME ; *"}, "my route",
        [](pid_t child) {
            // Wait past exec and argument checks, not just fork.
            std::this_thread::sleep_for(100ms);
            return ::getsid(child) == child;
        });
    ::close(ends[0]);
    ::close(ends[1]);
    CHECK(start == Start::ready);
    CHECK(wait_for_reap(process));
}

TEST_CASE("failed helper invalidates only its previous report, not a later CLI report") {
    char old_report[] = "/tmp/kpbr-old-report-XXXXXX";
    char replacement[] = "/tmp/kpbr-next-report-XXXXXX";
    const int first = ::mkstemp(old_report);
    REQUIRE(first >= 0);
    ::close(first);
    const int other = ::mkstemp(replacement);
    REQUIRE(other >= 0);
    ::close(other);
    Process process(old_report);
    const auto ready = [](pid_t) { return true; };
    SUBCASE("nonzero exit after readiness") {
        REQUIRE(process.launch({"/bin/sh", "-c", "sleep 0.2; exit 28"}, {}, ready)
                == Start::ready);
    }
    SUBCASE("termination by signal after readiness") {
        REQUIRE(process.launch({"/bin/sh", "-c", "sleep 0.2; kill -KILL $$"}, {}, ready)
                == Start::ready);
    }
    REQUIRE(wait_for_reap(process));
    CHECK(process.failed_without_report());
    REQUIRE(::rename(replacement, old_report) == 0);
    CHECK_FALSE(process.failed_without_report());
    CHECK(::unlink(old_report) == 0);
}

TEST_CASE("slow package owner is not killed or duplicated on readiness timeout") {
    Process process;
    auto unseen = [](pid_t) { return false; };
    CHECK(process.launch({"/bin/sleep", "0.4"}, {}, unseen, 50ms) == Start::unconfirmed);
    CHECK(process.launch({"/bin/true"}, {}, unseen) == Start::busy);
    CHECK(wait_for_reap(process));
    CHECK(process.launch({"/bin/false"}, {}, unseen) == Start::failed);
}
} // namespace
