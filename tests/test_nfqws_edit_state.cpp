#include <doctest/doctest.h>
#include "util/nfqws_edit_state.hpp"
#include <unistd.h>

namespace keen_pbr3 {
TEST_CASE("saved revision is tied to both content and name; IDs fit old clients") {
    const std::string source(80, 'a');
    const auto id = nfqws_edits::revision_id(source, "original", 1797000000);
    CHECK(id.size() <= 80);
    CHECK(nfqws_edits::revision(id, "original"));
    CHECK(nfqws_edits::snapshot(id, "original"));
    const auto backup = nfqws_edits::rollback_name("old");
    CHECK(nfqws_edits::snapshot(backup, "old"));
    CHECK_FALSE(nfqws_edits::snapshot(backup, "edited"));
    CHECK_FALSE(nfqws_edits::snapshot("before-edit-mine", "old"));
    CHECK_FALSE(nfqws_edits::revision(id, "modified"));
    CHECK_FALSE(nfqws_edits::revision("rev-1733000000-My-0000000000000000", "original"));
    CHECK(id != nfqws_edits::revision_id(source + "b", "original", 1797000000));
}

TEST_CASE("pending config survives panel restart, never a new service process") {
    char path[] = "/tmp/kpbr-pending-XXXXXX";
    const auto fd = ::mkstemp(path);
    REQUIRE(fd >= 0);
    ::close(fd);
    nfqws_edits::Pending first(path);
    CHECK_FALSE(first.matches({::getpid()}));
    first.mark({::getpid()});
    nfqws_edits::Pending reopened(path);
    CHECK(reopened.matches({::getpid()}));
    CHECK_FALSE(reopened.matches({::getppid()}));
    reopened.clear();
    CHECK_FALSE(nfqws_edits::Pending(path).matches({::getpid()}));
}

} // namespace keen_pbr3
