#include <doctest/doctest.h>
#include "api/auth_runtime.hpp"

using namespace keen_pbr3;

TEST_CASE("observer sessions restrict API requests and preserve the original login method") {
    AuthSessionRegistry sessions;
    const auto now = AuthSessionRegistry::Clock::now();
    const auto ttl = std::chrono::seconds{10};
    REQUIRE(sessions.insert("test-observer", ttl, now, LoginMethod::internal, SessionAccess::observe));
    REQUIRE(sessions.insert("test-admin", ttl, now));
    CHECK(sessions.login_method("test-observer", now) == LoginMethod::internal);
    CHECK(sessions.access("test-admin", now) == SessionAccess::manage);
    const auto observer = sessions.access("test-observer", now);
    REQUIRE(observer == SessionAccess::observe);
    CHECK(allows_panel_request(*observer, "GET", "/api/observer"));
    for (const auto* path : {"/api/config", "/api/config/save", "/api/logs", "/api/backup",
                             "/api/auth/step-up", "/api/auth/settings", "/api/observer/extra"}) {
        CHECK_FALSE(allows_panel_request(*observer, "GET", path));
        CHECK_FALSE(allows_panel_request(*observer, "POST", path));
        CHECK(allows_panel_request(SessionAccess::manage, "POST", path));
    }
    for (const auto* method : {"PUT", "DELETE", "PATCH", "POST"})
        CHECK_FALSE(allows_panel_request(*observer, method, "/api/observer"));
    sessions.erase("test-admin");
    CHECK_FALSE(sessions.access("test-admin", now).has_value());
    CHECK_FALSE(sessions.access("test-observer", now + ttl).has_value());
}
