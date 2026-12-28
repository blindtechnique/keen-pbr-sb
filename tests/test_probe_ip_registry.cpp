#include "../src/health/probe_ip_registry.hpp"

#include <doctest/doctest.h>
#include <openssl/evp.h>

#include <filesystem>
#include <fstream>
#include <sstream>
#include <unistd.h>

namespace keen_pbr3 {
namespace {
constexpr std::uint64_t sample = 1798359902;
constexpr std::uint64_t hour_ms = 3600000;

void append_uint(std::string& data, std::uint64_t value, unsigned width = 4) {
    for (auto i = width; i; --i) data.push_back(static_cast<char>(value >> (8 * (i - 1))));
}

struct SignedFeed final : HttpTransport {
    std::uint64_t now = (sample + 10) * 1000;
    std::string body;
    std::string pub;
    std::filesystem::path dir;
    long status = 200;
    int calls{};
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key{nullptr, EVP_PKEY_free};

    SignedFeed() {
        char path[] = "/tmp/kpbr-ip-registry-XXXXXX";
        REQUIRE(::mkdtemp(path) != nullptr);
        dir = path;
        unsigned char raw[32]{};
        key.reset(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, raw, sizeof(raw)));
        REQUIRE(key);
        std::size_t n = sizeof(raw);
        REQUIRE(EVP_PKEY_get_raw_public_key(key.get(), raw, &n) == 1);
        for (auto b : raw) {
            pub += "0123456789abcdef"[b >> 4];
            pub += "0123456789abcdef"[b & 15];
        }
        prepare(sample);
    }
    ~SignedFeed() override {
        std::filesystem::remove(dir / "probe-ip-v1.bin");
        std::filesystem::remove(dir);
    }

    void prepare(std::uint64_t stamp, std::uint32_t start = 0x08080800,
                 std::uint32_t reference = 32540, bool duplicate = false) {
        body = "KPBRIP01";
        append_uint(body, stamp, 8);
        append_uint(body, 1000);
        append_uint(body, 1);
        append_uint(body, 32544);
        append_uint(body, reference);
        for (std::uint32_t i = 0; i < 1000; ++i)
            append_uint(body, start + ((duplicate && i == 1) ? 0 : i));
        append_uint(body, 0x2607f8b000000000ULL, 8);
        append_uint(body, 0x1234, 8);

        std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
        REQUIRE(ctx);
        REQUIRE(EVP_DigestSignInit(ctx.get(), nullptr, nullptr, nullptr, key.get()) == 1);
        unsigned char sig[64]{};
        std::size_t size = sizeof(sig);
        REQUIRE(EVP_DigestSign(ctx.get(), sig, &size,
            reinterpret_cast<const unsigned char*>(body.data()), body.size()) == 1);
        body.append(reinterpret_cast<const char*>(sig), size);
    }

    HttpTransportResponse perform(const HttpTransportRequest& req) override {
        ++calls;
        CHECK(req.url == "https://raw.githubusercontent.com/blindtechnique/keen-pbr-sb/probe-ip-data/exact-v1.bin");
        CHECK(req.headers.empty());
        CHECK(req.https_only);
        CHECK_FALSE(req.follow_redirects);
        CHECK(req.max_response_size == 65536);
        HttpTransportResponse result;
        result.status_code = status;
        result.body = body;
        return result;
    }

    std::string disk() const {
        std::ifstream in(dir / "probe-ip-v1.bin", std::ios::binary);
        std::ostringstream bytes;
        bytes << in.rdbuf();
        return bytes.str();
    }
};
} // namespace

TEST_CASE("signed IP index is exact, private to the probe and persistent across restarts") {
    SignedFeed feed;
    auto clock = [&] { return feed.now; };
    ProbeIpRegistry disabled(feed.dir, clock, "");
    CHECK(disabled.maintain(feed));
    CHECK(feed.calls == 0);
    ProbeIpRegistry registry(feed.dir, clock, feed.pub);
    CHECK_FALSE(registry.confirms("8.8.8.8", feed.now));
    REQUIRE(registry.maintain(feed));
    CHECK(feed.disk() == feed.body);
    CHECK(registry.confirms("8.8.8.8", feed.now));
    CHECK(registry.confirms("8.8.11.231", feed.now));
    CHECK_FALSE(registry.confirms("8.8.11.232", feed.now));
    CHECK_FALSE(registry.confirms("8.8.8.8/32", feed.now));
    CHECK(registry.confirms("2607:f8b0::1234", feed.now));
    CHECK_FALSE(registry.confirms("2607:f8b0::1235", feed.now));
    ProbeIpRegistry restarted(feed.dir, clock, feed.pub);
    CHECK(restarted.maintain(feed));
    CHECK(feed.calls == 1);
    CHECK(restarted.confirms("8.8.8.8", feed.now));
    feed.now += 23 * hour_ms;
    feed.prepare(sample + 23 * 3600, 0x09090900);
    CHECK(restarted.maintain(feed));
    CHECK_FALSE(restarted.confirms("8.8.8.8", feed.now));
    CHECK(restarted.confirms("9.9.9.9", feed.now));
    CHECK(feed.disk() == feed.body);
}

TEST_CASE("invalid, inconsistent or replayed IP updates never replace or extend the good cache") {
    SignedFeed feed;
    ProbeIpRegistry registry(feed.dir, [&] { return feed.now; }, feed.pub);
    REQUIRE(registry.maintain(feed));
    const auto original = feed.body;
    feed.now += 23 * hour_ms;
    feed.prepare(sample + 7200, 0x09090900);
    SUBCASE("modified payload") { feed.body[48] ^= 1; }
    SUBCASE("truncated signature") { feed.body.pop_back(); }
    SUBCASE("same time different data") { feed.prepare(sample, 0x09090900); }
    SUBCASE("older") { feed.prepare(sample - 60); }
    SUBCASE("future") { feed.prepare(sample + 86400); }
    SUBCASE("duplicate") { feed.prepare(sample + 7200, 0x09090900, 32540, true); }
    SUBCASE("counter mismatch") { feed.prepare(sample + 7200, 0x09090900, 33540); }
    SUBCASE("HTTP error") { feed.status = 503; }
    CHECK_FALSE(registry.maintain(feed));
    CHECK(registry.maintain(feed)); // retry throttle
    CHECK(feed.calls == 2);
    CHECK(feed.disk() == original);
    CHECK(registry.confirms("8.8.8.8", feed.now));
    CHECK_FALSE(registry.confirms("9.9.9.9", feed.now));
    feed.now += hour_ms;
    CHECK_FALSE(registry.confirms("8.8.8.8", feed.now));
}

} // namespace keen_pbr3
