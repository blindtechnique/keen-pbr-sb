#include "ndw4.hpp"
#include "../util/base64.hpp"

#include <nlohmann/json.hpp>
#include <openssl/hmac.h>
#include <sodium.h>

#include <array>
#include <mutex>
#include <stdexcept>

namespace keen_pbr3 {
namespace {
using Json = nlohmann::json;
using Block = std::array<unsigned char, 64>;
struct Secrets {
    Block key{}, client{}, stored{}, server{}, mac{};
    ~Secrets() { sodium_memzero(this, sizeof(*this)); }
};

bool mac(const Block& key, const std::string& data, Block& output) {
    unsigned length = 0;
    return HMAC(EVP_sha3_512(), key.data(), static_cast<int>(key.size()),
                reinterpret_cast<const unsigned char*>(data.data()), data.size(),
                output.data(), &length) && length == output.size();
}

std::string encode(const unsigned char* bytes, std::size_t n) {
    return base64_encode({reinterpret_cast<const char*>(bytes), n});
}

std::string decode(const std::string& value) {
    if (value.empty() || value.size() > 4096) throw std::invalid_argument("NDW4 size");
    auto raw = base64_decode(value);
    if (base64_encode(raw) != value) throw std::invalid_argument("NDW4 encoding");
    return raw;
}

// Each intermediate 401 has a different meaning. Never fall back to NDW2,
// follow a URL supplied in a challenge or accept a premature 200.
bool exchange(httplib::Client& router, const httplib::Headers& headers,
              KeeneticAuthResult& result, const Json& request, Json* reply,
              bool first = false) {
    auto response = router.Post("/auth", headers, request.dump(), "application/json");
    result.router_status = response ? response->status : 0;
    if (!response) {
        result.reachable = false;
        return false;
    }
    result.retry_after_seconds = retry_after_seconds(*response);
    if (!reply) return response->status == 200;
    if (response->status != 401) {
        if (response->status == 200) result.protocol_error = true;
        return false;
    }
    const auto data = response->get_header_value("X-NDM-Data");
    if (first && data.empty()) return false;
    *reply = Json::parse(decode(data));
    if (!reply->is_object()) throw std::invalid_argument("NDW4 response");
    return true;
}
} // namespace

KeeneticAuthResult verify_ndw4(httplib::Client& router, const httplib::Response& challenge,
                                const std::string& login, const std::string& password) {
    KeeneticAuthResult result;
    result.ndw4_offered = result.endpoint_verified = true;
    result.error = "NDW4 authentication not confirmed";
    if (sodium_init() < 0) {
        result.method_unavailable = true;
        return result;
    }
    httplib::Headers headers;
    std::string cookies;
    for (size_t i = 0; i < challenge.get_header_value_count("Set-Cookie"); ++i) {
        const auto cookie = challenge.get_header_value("Set-Cookie", "", i);
        if (!cookies.empty()) cookies += "; ";
        cookies += cookie.substr(0, cookie.find(';'));
    }
    if (!cookies.empty()) headers.emplace("Cookie", cookies);

    try {
        std::array<unsigned char, 16> random{};
        randombytes_buf(random.data(), random.size());
        const auto nonce = encode(random.data(), random.size());
        Json params;
        if (!exchange(router, headers, result, {{"login", login}, {"nonce", nonce}},
                      &params, true)) return result;
        const auto salt64 = params.at("salt").get<std::string>();
        const auto salt = decode(salt64);
        const auto peer = params.at("nonce").get<std::string>();
        const auto& it = params.at("iter");
        const auto& mem = params.at("memcost");
        // Bound memory and work on small MIPS devices, before integer conversion.
        if (salt.size() != crypto_pwhash_SALTBYTES || peer.empty() || peer.size() > 512 ||
            !it.is_number_unsigned() || !mem.is_number_unsigned() ||
            it < 1 || it > 10 || mem < 8 || mem > 65536) {
            result.protocol_error = true;
            return result;
        }
        Secrets secrets;
        {
            static std::mutex budget;
            std::unique_lock lock(budget, std::try_to_lock);
            if (!lock.owns_lock() ||
                crypto_pwhash(secrets.key.data(), secrets.key.size(), password.data(),
                              password.size(), reinterpret_cast<const unsigned char*>(salt.data()),
                              it.get<unsigned>(), mem.get<std::size_t>() * 1024U,
                              crypto_pwhash_ALG_ARGON2ID13) != 0) {
                result.method_unavailable = true;
                return result;
            }
        }
        const auto transcript = "login1=" + login + ",nonce1=" + nonce +
            ";iter2=" + it.dump() + ",memcost2=" + mem.dump() + ",nonce2=" + peer +
            ",salt2=" + salt64 + ";login3=" + login + ",nonce3=" + peer;
        if (!mac(secrets.key, "NDW4 Interactive Client Key", secrets.client) ||
            !mac(secrets.key, "NDW4 Interactive Server Key", secrets.server) ||
            !EVP_Digest(secrets.client.data(), secrets.client.size(), secrets.stored.data(),
                        nullptr, EVP_sha3_512(), nullptr)) {
            result.method_unavailable = true;
            return result;
        }
        auto proof = [&](const std::string& message) {
            if (!mac(secrets.stored, message, secrets.mac))
                throw std::invalid_argument("NDW4 MAC");
            for (std::size_t i = 0; i < secrets.mac.size(); ++i)
                secrets.mac[i] ^= secrets.client[i];
            return encode(secrets.mac.data(), secrets.mac.size());
        };
        Json confirmation;
        if (!exchange(router, headers, result,
                      {{"login", login}, {"nonce", peer}, {"proof", proof(transcript)}},
                      &confirmation)) return result;
        const auto signature = confirmation.at("signature").get<std::string>();
        const auto raw = decode(signature);
        if (raw.size() != secrets.mac.size() || !mac(secrets.server, transcript, secrets.mac)) {
            result.protocol_error = true;
            return result;
        }
        if (sodium_memcmp(raw.data(), secrets.mac.data(), raw.size()) != 0) return result;
        result.authenticated = exchange(router, headers, result,
            {{"login", login}, {"nonce", peer},
             {"signature-proof", proof(transcript + ";signature4=" + signature)}}, nullptr);
        if (result.authenticated) result.error.clear();
    } catch (const Json::exception&) {
        result.protocol_error = true;
    } catch (const std::invalid_argument&) {
        result.protocol_error = true;
    }
    return result;
}
} // namespace keen_pbr3
