#include "dnsmasq_gen.hpp"
#include "device_dns_policy.hpp"
#include "dnsmasq_access_policy.hpp"
#include "../crypto/md5.hpp"
#include "../log/logger.hpp"

#include <algorithm>
#include <chrono>
#include <functional>
#include <set>
#include <stdexcept>

namespace keen_pbr3 {

namespace {

static constexpr const char* kDnsProbeZone = "check.keen.pbr";
static constexpr size_t kBatchSize = 50;
static constexpr size_t kMaxDnsmasqRowLength = 1024;
static constexpr size_t kMaxDomainNameLength = 255;
static constexpr size_t kIpsetPrefixLen = sizeof("ipset=") - 1;
static constexpr size_t kNftsetPrefixLen = sizeof("nftset=") - 1;
static constexpr size_t kRebindPrefixLen = sizeof("rebind-domain-ok=") - 1;
static constexpr size_t kServerPrefixLen = sizeof("server=") - 1;
static constexpr const char* kNftSetPrefix = "/4#inet#KeenPbrTable#";
static constexpr const char* kNftSetMiddle = ",6#inet#KeenPbrTable#";
static constexpr size_t kNftSetPrefixLen = sizeof("/4#inet#KeenPbrTable#") - 1;
static constexpr size_t kNftSetMiddleLen = sizeof(",6#inet#KeenPbrTable#") - 1;

std::string keenetic_static_domain_pattern(const std::string& domain) {
    if (domain.size() > 2 && domain[0] == '*' && domain[1] == '.') {
        return "/" + domain.substr(2);
    }
    return "/" + domain;
}

std::string dnsmasq_server_address(const std::string& address) {
    const auto parsed = parse_dns_address_str(address);
    std::string result = parsed.ip;
    if (parsed.port != 53) {
        result += "#" + std::to_string(parsed.port);
    }
    return result;
}

std::string canonical_dns_domain(std::string domain) {
    if (domain.size() >= 2 && domain[0] == '*' && domain[1] == '.') {
        domain.erase(0, 2);
    }
    while (!domain.empty() && domain.back() == '.') {
        domain.pop_back();
    }
    for (char& ch : domain) {
        if (ch >= 'A' && ch <= 'Z') {
            ch = static_cast<char>(ch - 'A' + 'a');
        }
    }
    return domain;
}

bool is_same_or_subdomain(const std::string& domain,
                          const std::string& suffix) {
    if (domain == suffix) {
        return true;
    }
    return domain.size() > suffix.size() &&
           domain.compare(domain.size() - suffix.size(),
                          suffix.size(), suffix) == 0 &&
           domain[domain.size() - suffix.size() - 1] == '.';
}

} // anonymous namespace

DnsmasqGenerator::DnsmasqGenerator(const DnsServerRegistry& dns_registry,
                                   ListStreamer& list_streamer,
                                   const RouteConfig& route_config,
                                   const DnsConfig& dns_config,
                                   const std::map<std::string, ListConfig>& lists,
                                   ResolverType resolver_type,
                                   std::string hash_version,
                                   ResolverIpv6Policy ipv6_policy,
                                   std::vector<std::string> trusted_interfaces)
    : dns_registry_(dns_registry),
      list_streamer_(list_streamer),
      route_config_(route_config),
      dns_config_(dns_config),
      lists_(lists),
      keenetic_static_entries_(dns_registry.keenetic_snapshot()
                                   ? dns_registry.keenetic_snapshot()->static_entries
                                   : std::vector<KeeneticStaticDnsEntry>{}),
      keenetic_dns_upstreams_(dns_registry.keenetic_snapshot()
                                  ? dns_registry.keenetic_snapshot()->upstreams
                                  : std::vector<KeeneticDnsUpstreamEntry>{}),
      keenetic_scoped_dns_upstreams_(
          dns_registry.keenetic_fallback_enabled() &&
                  dns_registry.keenetic_snapshot()
              ? dns_registry.keenetic_snapshot()->scoped_upstreams
              : std::vector<KeeneticDnsScopedUpstreamEntry>{}),
      resolver_type_(resolver_type),
      hash_version_(std::move(hash_version)),
      ipv6_policy_(ipv6_policy),
      trusted_interfaces_(std::move(trusted_interfaces)) {
    if (!std::all_of(
            trusted_interfaces_.begin(),
            trusted_interfaces_.end(),
            is_safe_dnsmasq_interface_selector)) {
        throw std::invalid_argument(
            "Invalid dnsmasq trusted interface selector");
    }
    std::sort(
        trusted_interfaces_.begin(), trusted_interfaces_.end());
    trusted_interfaces_.erase(
        std::unique(
            trusted_interfaces_.begin(), trusted_interfaces_.end()),
        trusted_interfaces_.end());
}

std::string DnsmasqGenerator::compute_config_hash(std::shared_ptr<const DeviceDnsPolicy>* devices) {
    std::optional<DeviceDnsPolicyBuilder> builder;
    if (devices) {
        builder.emplace();
        builder->policy.suppress_aaaa = ipv6_policy_.suppress_aaaa;
        if (dns_config_.system_resolver) {
            const auto local = parse_dns_address_str(dns_config_.system_resolver->address);
            // Explicit rules must be resolved by our local dnsmasq, never by
            // an external resolver configured for the router's own lookups.
            if (local.ip == "127.0.0.1" || local.ip == "::1") {
                builder->policy.router_ip = local.ip;
                builder->policy.router_port = local.port;
            }
        }
    }
    crypto::detail::MD5State md5;
    generate_directives(
        nullptr,
        [&md5](const std::string& line) {
            md5.update(reinterpret_cast<const uint8_t*>(line.data()), line.size());
            static constexpr char newline = '\n';
            md5.update(reinterpret_cast<const uint8_t*>(&newline), 1);
        }, builder ? &*builder : nullptr);
    if (devices) *devices = builder ? std::move(*builder).finish() : nullptr;
    return crypto::digest_to_hex(md5.digest());
}

std::string DnsmasqGenerator::compute_config_hash(
    const DnsServerRegistry& dns_registry,
    ListStreamer& list_streamer,
    const RouteConfig& route_config,
    const DnsConfig& dns_config,
    const std::map<std::string, ListConfig>& lists,
    std::string hash_version,
    ResolverIpv6Policy ipv6_policy,
    std::vector<std::string> trusted_interfaces)
{
    return DnsmasqGenerator(dns_registry, list_streamer, route_config,
                            dns_config, lists, ResolverType::DNSMASQ_IPSET,
                            std::move(hash_version), ipv6_policy,
                            std::move(trusted_interfaces))
           .compute_config_hash();
}

void DnsmasqGenerator::generate_directives(
    std::ostream* out,
    const std::function<void(const std::string&)>& hash_record_callback,
    DeviceDnsPolicyBuilder* devices) {
    const bool firefox_doh_canary = dns_config_.firefox_doh_canary.value_or(true);
    const auto& groups = dns_registry_.proxy_groups();
    const bool device_routes = std::any_of(groups.begin(), groups.end(),
        [](const auto& group) { return !group.lan_address.empty(); });
    if (devices && firefox_doh_canary) devices->pin("use-application-dns.net");
    if (hash_record_callback) {
        hash_record_callback("version|" + hash_version_);
        if (device_routes && dns_config_.system_resolver)
            hash_record_callback("device-router|" + dns_config_.system_resolver->address);
        // A local target may keep its port while its real upstreams change.
        // Hash the complete ordered forwarding plan, not just server=127... .
        for (const auto& group : dns_registry_.proxy_groups()) {
            if (!group.lan_address.empty())
                hash_record_callback("device-dns-v2|" + nlohmann::json{
                    {"port", group.port}, {"bind", group.lan_address}, {"clients", group.clients}}.dump());
            for (size_t index = 0; index < group.upstreams.size(); ++index) {
                const auto& upstream = group.upstreams[index];
                hash_record_callback("dns-proxy|" + std::to_string(group.port) + "|" +
                    std::to_string(index) + "|" + nlohmann::json{
                        {"kind", static_cast<int>(upstream.kind)}, {"ip", upstream.ip},
                        {"port", upstream.port}, {"url", upstream.url},
                        {"detour", upstream.detour}, {"ips", upstream.ips}}.dump());
            }
        }
        for (const auto& server : dns_config_.servers.value_or(std::vector<DnsServer>{})) {
            if (server.type.value_or(api::DnsServerType::STATIC) == api::DnsServerType::DOH)
                hash_record_callback("doh|" + nlohmann::json(server).dump());
        }
        for (const auto& tag : dns_config_.bootstrap.value_or(std::vector<std::string>{})) {
            hash_record_callback("doh-bootstrap|" + tag);
            for (const auto& server : dns_config_.servers.value_or(std::vector<DnsServer>{})) {
                if (server.tag == tag)
                    hash_record_callback("doh-bootstrap-server|" + nlohmann::json(server).dump());
            }
        }
        hash_record_callback(
            std::string("firefox-doh-canary|") + (firefox_doh_canary ? "1" : "0"));
        hash_record_callback(
            std::string("ipv6-enabled|")
            + (ipv6_policy_.targets_enabled ? "1" : "0"));
        hash_record_callback(
            std::string("filter-aaaa|")
            + (ipv6_policy_.suppress_aaaa ? "1" : "0"));
        if (ipv6_policy_.suppress_aaaa) {
            // RR 64/65 filtering changes the effective resolver output and
            // must therefore participate in the managed-config hash.
            hash_record_callback("filter-rr|64,65");
        }
        for (const auto& interface : trusted_interfaces_) {
            hash_record_callback(
                "trusted-interface|" + interface);
        }
    }

    if (out != nullptr) {
        const char* resolver_name = (resolver_type_ == ResolverType::DNSMASQ_IPSET)
            ? "dnsmasq-ipset" : "dnsmasq-nftset";
        *out << "# Generated by keen-pbr (" << resolver_name << ") - do not edit manually\n\n";
        for (const auto& interface : trusted_interfaces_) {
            *out << "interface=" << interface << "\n";
        }
        if (!trusted_interfaces_.empty()) {
            *out << "\n";
        }
        if (firefox_doh_canary) {
            *out << "address=/use-application-dns.net/\n\n";
        }
        if (ipv6_policy_.suppress_aaaa) {
            // When IPv6 routing is disabled, returning AAAA records gives
            // clients an unusable first candidate. Browsers then wait for
            // Happy Eyeballs fallback before trying the correctly routed A
            // record. HTTPS/SVCB records can carry ipv6hint values which
            // bypass an AAAA-only filter, so dnsmasq 2.92 must suppress RR
            // types 64 and 65 as well. This deliberately disables service
            // binding discovery such as HTTP/3 and ECH for this IPv4-only
            // mode; ordinary A-record resolution remains available.
            *out << "filter-AAAA\n";
            *out << "filter-rr=64,65\n\n";
        }
    }

    if (dns_config_.dns_test_server.has_value()) {
        if (devices) devices->pin(kDnsProbeZone);
        const auto parsed = parse_dns_address_str(dns_config_.dns_test_server->listen);
        if (hash_record_callback) {
            hash_record_callback(
                "probe-server|" + parsed.ip + "|" + std::to_string(parsed.port));
        }
        if (out != nullptr) {
            *out << "rebind-domain-ok=keen.pbr\n";
            *out << "server=/" << kDnsProbeZone << "/" << parsed.ip << "#" << parsed.port << "\n\n";
        }
    }

    if (!keenetic_static_entries_.empty()) {
        std::set<std::string> emitted_static_entries;
        bool wrote_header = false;
        for (const auto& entry : keenetic_static_entries_) {
            const std::string domain_pattern = keenetic_static_domain_pattern(entry.domain);
            if (devices) devices->pin(entry.domain);
            const std::string dedupe_key = domain_pattern + "|" + entry.address;
            if (!emitted_static_entries.insert(dedupe_key).second) {
                continue;
            }
            if (hash_record_callback) {
                hash_record_callback("keenetic-static|" + domain_pattern + "|" + entry.address);
            }
            if (out != nullptr) {
                if (!wrote_header) {
                    *out << "# Keenetic static DNS entries\n";
                    wrote_header = true;
                }
                *out << "address=" << domain_pattern << "/" << entry.address << "\n";
            }
        }
        if (out != nullptr && wrote_header) {
            *out << "\n";
        }
    }

    if (out != nullptr && !keenetic_dns_upstreams_.empty()) {
        *out << "# Keenetic DNS is used:\n";
        for (const auto& upstream : keenetic_dns_upstreams_) {
            *out << "# " << upstream.address << " -> " << upstream.kind;
            if (!upstream.target.empty()) {
                *out << " | " << upstream.target;
            }
            *out << "\n";
        }
        *out << "\n";
    }

    // The Keenetic hook persists only these upstream records after a complete
    // resolver activation. Never copy ipset/nftset rules or DNS that depends
    // on a detour into the stopped-runtime fallback.
    if (out != nullptr) {
        *out << "# keen-pbr direct-fallback v1\n";
    }
    size_t fallback_index = 0;
    for (const DnsServerConfig* server : dns_registry_.fallback_servers()) {
        const bool resolver_itself = server->port == 53 &&
            (server->resolved_ip.rfind("127.", 0) == 0 ||
             server->resolved_ip == "::1");
        const bool direct_fallback = !server->is_doh() && !server->runtime_proxy && !server->detour.has_value() &&
            !resolver_itself &&
            !(ipv6_policy_.suppress_aaaa &&
              server->resolved_ip.find(':') != std::string::npos);
        if (hash_record_callback) {
            hash_record_callback(
                "fallback-server|" + std::to_string(fallback_index) +
                "|" + server->resolved_ip +
                "|" + std::to_string(server->port));
            hash_record_callback(
                "direct-fallback|" + std::to_string(fallback_index) +
                "|" + (direct_fallback ? "yes" : "no"));
        }
        ++fallback_index;
        if (out != nullptr) {
            if (direct_fallback) {
                *out << "# keen-pbr direct-fallback server="
                     << server->resolved_ip;
                if (server->port != 53) *out << "#" << server->port;
                *out << "\n";
            }
        }
    }
    for (const auto& server : dns_registry_.fallback_targets()) {
        if (hash_record_callback)
            hash_record_callback("fallback-target|" + server.resolved_ip + "|" + std::to_string(server.port));
        if (out != nullptr) {
            *out << "server=" << server.resolved_ip;
            if (server.port != 53) *out << "#" << server.port;
            *out << "\n";
        }
    }
    if (out != nullptr && dns_config_.fallback.has_value() && !dns_config_.fallback->empty()) {
        *out << "\n";
    }

    // Keep memory bounded while giving explicit keen-pbr DNS rules priority
    // over inherited Keenetic policy. During the existing single list pass we
    // only mark the small set of inherited rows that an active managed suffix
    // covers; the inherited directives are emitted after that pass.
    std::vector<bool> keenetic_scoped_dns_suppressed(
        keenetic_scoped_dns_upstreams_.size(), false);

    // Direct pins use the same registry, detours and resolver hash as lists.
    // Keep only this small set in memory, never materialize downloaded lists.
    std::set<std::string> direct_domains;
    std::set<std::string> direct_server_records;
    const std::vector<DnsServer> empty_servers;
    const auto& configured_servers =
        dns_config_.servers ? *dns_config_.servers : empty_servers;
    for (const auto& server_config : configured_servers) {
        if (!server_config.domains.has_value()) {
            continue;
        }
        const auto& servers = dns_registry_.direct_targets(server_config.tag);
        for (const auto& domain : *server_config.domains) {
            const std::string bare = canonical_dns_domain(domain);
            direct_domains.insert(bare);
            if (devices) devices->pin(bare);
            for (const auto& server : servers) {
                std::string address = server.resolved_ip;
                if (server.port != 53) {
                    address += "#" + std::to_string(server.port);
                }
                direct_server_records.insert("server=/" + bare + "/" + address);
            }
        }
    }
    // Check suffixes by DNS label: work is bounded by name length, not by the
    // number of pins times the (potentially large) number of list entries.
    const auto has_direct_binding = [&](std::string domain) {
        domain = canonical_dns_domain(std::move(domain));
        for (;;) {
            if (direct_domains.count(domain) > 0) {
                return true;
            }
            const auto dot = domain.find('.');
            if (dot == std::string::npos) {
                return false;
            }
            domain.erase(0, dot + 1);
        }
    };
    for (size_t index = 0; index < keenetic_scoped_dns_upstreams_.size(); ++index) {
        keenetic_scoped_dns_suppressed[index] =
            has_direct_binding(keenetic_scoped_dns_upstreams_[index].domain);
    }
    if (out != nullptr && !direct_server_records.empty()) {
        *out << "# Direct domain DNS bindings\n";
    }
    for (const auto& record : direct_server_records) {
        if (hash_record_callback) {
            hash_record_callback("direct-domain-server|" + record);
        }
        if (out != nullptr) {
            *out << record << "\n";
        }
    }
    if (out != nullptr && !direct_server_records.empty()) {
        *out << "\n";
    }

    std::set<std::string> ipset_lists;
    for (const auto& rule : route_config_.rules.value_or(std::vector<RouteRule>{})) {
        if (!route_rule_enabled(rule)) {
            continue;
        }
        for (const auto& list_name : route_rule_lists(rule)) {
            ipset_lists.insert(list_name);
        }
    }

    std::map<std::string, std::vector<std::string>> dns_list_servers;
    std::map<std::string, bool> dns_list_allow_rebind;
    for (const auto& rule : dns_config_.rules.value_or(std::vector<DnsRule>{})) {
        if (!dns_rule_enabled(rule)) {
            continue;
        }
        for (const auto& list_name : rule.list) {
            if (dns_list_servers.find(list_name) == dns_list_servers.end()) {
                dns_list_servers[list_name] = dns_rule_server_tags(rule);
                dns_list_allow_rebind[list_name] =
                    rule.allow_domain_rebinding.value_or(false);
            }
        }
    }

    std::set<std::string> all_lists;
    all_lists.insert(ipset_lists.begin(), ipset_lists.end());
    for (const auto& [list_name, _] : dns_list_servers) {
        all_lists.insert(list_name);
    }

    for (const auto& list_name : all_lists) {
        auto list_cfg_it = lists_.find(list_name);
        if (list_cfg_it == lists_.end()) {
            continue;
        }

        const bool needs_ipset = ipset_lists.count(list_name) > 0;
        if (device_routes && hash_record_callback && needs_ipset)
            hash_record_callback("device-ttl|" + list_name + "|" +
                                 std::to_string(list_cfg_it->second.ttl_ms.value_or(0)));
        DeviceDnsPolicy::Id route_id{};
        if (devices && needs_ipset) {
            const auto ttl_ms = list_cfg_it->second.ttl_ms.value_or(0);
            route_id = devices->route(list_name, {ipset_name_v4(list_name),
                ipv6_policy_.targets_enabled ? ipset_name_v6(list_name) : "",
                ttl_ms >= 1000 ? static_cast<uint32_t>(ttl_ms / 1000) : 0u});
        }

        std::vector<const DnsServerConfig*> dns_servers;
        for (const auto& server : dns_registry_.list_targets(list_name))
            dns_servers.push_back(&server);

        const bool allow_domain_rebinding =
            dns_list_allow_rebind.find(list_name) != dns_list_allow_rebind.end()
            && dns_list_allow_rebind[list_name];

        bool wrote_list_header = false;
        auto ensure_list_header = [&]() {
            if (out != nullptr && !wrote_list_header) {
                *out << "# List: " << list_name << "\n";
                wrote_list_header = true;
            }
        };

        struct BatchState {
            bool enabled{false};
            std::string directive_name;
            size_t prefix_len{0};
            size_t suffix_len{0};
            size_t count{0};
            std::string domain_path;
            std::function<void(std::ostream&, const std::string&)> emit_line;
        };

        auto flush_batch = [&](BatchState& batch) {
            if (out == nullptr || !batch.enabled || batch.count == 0) {
                return;
            }
            batch.emit_line(*out, batch.domain_path);
            batch.domain_path.clear();
            batch.count = 0;
        };

        auto push_batch = [&](BatchState& batch, std::string_view domain) {
            if (out == nullptr || !batch.enabled) {
                return;
            }

            std::string next_chunk = batch.domain_path;
            next_chunk += "/";
            next_chunk += domain;
            if (batch.count >= kBatchSize ||
                batch.prefix_len + next_chunk.size() + batch.suffix_len > kMaxDnsmasqRowLength) {
                flush_batch(batch);
                next_chunk.assign("/");
                next_chunk += domain;
                if (batch.prefix_len + next_chunk.size() + batch.suffix_len >
                    kMaxDnsmasqRowLength) {
                    Logger::instance().warn(
                        "Skipping domain '{}' from list '{}': {} directive would exceed {} chars",
                        domain, list_name, batch.directive_name, kMaxDnsmasqRowLength);
                    return;
                }
            }

            batch.domain_path = std::move(next_chunk);
            ++batch.count;
        };

        BatchState ipset_batch;
        if (out != nullptr && needs_ipset) {
            const std::string set4 = ipset_name_v4(list_name);
            const std::string set6 = ipset_name_v6(list_name);
            if (resolver_type_ == ResolverType::DNSMASQ_IPSET) {
                ipset_batch.enabled = true;
                ipset_batch.directive_name = "ipset";
                ipset_batch.prefix_len = kIpsetPrefixLen;
                ipset_batch.suffix_len = ipv6_policy_.targets_enabled
                    ? 1 + set4.size() + 1 + set6.size()
                    : 1 + set4.size();
                ipset_batch.emit_line =
                    [set4, set6, ipv6_enabled = ipv6_policy_.targets_enabled](std::ostream& stream, const std::string& domain_path) {
                        stream << "ipset=" << domain_path << "/" << set4;
                        if (ipv6_enabled) {
                            stream << "," << set6;
                        }
                        stream << "\n";
                    };
            } else {
                ipset_batch.enabled = true;
                ipset_batch.directive_name = "nftset";
                ipset_batch.prefix_len = kNftsetPrefixLen;
                ipset_batch.suffix_len = ipv6_policy_.targets_enabled
                    ? kNftSetPrefixLen + set4.size() + kNftSetMiddleLen + set6.size()
                    : kNftSetPrefixLen + set4.size();
                ipset_batch.emit_line =
                    [set4, set6, ipv6_enabled = ipv6_policy_.targets_enabled](std::ostream& stream, const std::string& domain_path) {
                        stream << "nftset=" << domain_path
                               << kNftSetPrefix << set4;
                        if (ipv6_enabled) {
                            stream << kNftSetMiddle << set6;
                        }
                        stream << "\n";
                    };
            }
        }

        BatchState rebind_batch;
        if (out != nullptr && allow_domain_rebinding) {
            rebind_batch.enabled = true;
            rebind_batch.directive_name = "rebind-domain-ok";
            rebind_batch.prefix_len = kRebindPrefixLen;
            rebind_batch.suffix_len = 1;
            rebind_batch.emit_line = [](std::ostream& stream, const std::string& domain_path) {
                stream << "rebind-domain-ok=" << domain_path << "/\n";
            };
        }

        std::vector<BatchState> server_batches;
        server_batches.reserve(dns_servers.size());
        for (const DnsServerConfig* server : dns_servers) {
            std::string server_addr = server->resolved_ip;
            if (server->port != 53) {
                server_addr += "#" + std::to_string(server->port);
            }
            BatchState server_batch;
            if (out != nullptr) {
                server_batch.enabled = true;
                server_batch.directive_name = "server";
                server_batch.prefix_len = kServerPrefixLen;
                server_batch.suffix_len = 1 + server_addr.size();
                server_batch.emit_line =
                    [server_addr](std::ostream& stream, const std::string& domain_path) {
                        stream << "server=" << domain_path << "/" << server_addr << "\n";
                    };
            }
            server_batches.push_back(std::move(server_batch));
        }

        FunctionalVisitor collector([&](EntryType type, std::string_view entry) {
            if (type != EntryType::Domain) {
                return;
            }

            std::string bare = strip_wildcard(std::string(entry));
            if (bare.empty()) {
                return;
            }
            if (bare.size() > kMaxDomainNameLength) {
                Logger::instance().warn(
                    "Skipping invalid domain '{}' from list '{}': length {} exceeds {}",
                    bare, list_name, bare.size(), kMaxDomainNameLength);
                return;
            }

            if (!dns_servers.empty() &&
                !keenetic_scoped_dns_upstreams_.empty()) {
                const std::string managed_domain =
                    canonical_dns_domain(bare);
                for (size_t scoped_index = 0;
                     scoped_index < keenetic_scoped_dns_upstreams_.size();
                     ++scoped_index) {
                    if (is_same_or_subdomain(
                            keenetic_scoped_dns_upstreams_[scoped_index].domain,
                            managed_domain)) {
                        keenetic_scoped_dns_suppressed[scoped_index] = true;
                    }
                }
            }

            if (needs_ipset) {
                if (hash_record_callback) {
                    hash_record_callback("domain-route|" + list_name + "|" + bare);
                }
            }
            if (allow_domain_rebinding) {
                if (hash_record_callback) {
                    hash_record_callback("domain-rebind|" + list_name + "|" + bare);
                }
            }
            const bool directly_bound =
                !dns_servers.empty() && !direct_domains.empty() &&
                has_direct_binding(bare);
            if (devices) {
                if (needs_ipset) devices->index.add_domain(route_id, bare);
                if (!dns_servers.empty() && !directly_bound) devices->pin(bare);
            }
            for (size_t server_index = 0;
                 !directly_bound && server_index < dns_servers.size(); ++server_index) {
                const DnsServerConfig* server = dns_servers[server_index];
                if (hash_record_callback) {
                    hash_record_callback(
                        "domain-server|" + list_name + "|" + bare + "|" +
                        std::to_string(server_index) + "|" + server->resolved_ip + "|" +
                        std::to_string(server->port));
                }
            }
            if (!needs_ipset && !allow_domain_rebinding && dns_servers.empty()) {
                return;
            }

            ensure_list_header();
            push_batch(ipset_batch, bare);
            push_batch(rebind_batch, bare);
            if (!directly_bound) {
                for (auto& server_batch : server_batches) {
                    push_batch(server_batch, bare);
                }
            }
        });
        list_streamer_.stream_list(list_name, list_cfg_it->second, collector);

        flush_batch(ipset_batch);
        flush_batch(rebind_batch);
        for (auto& server_batch : server_batches) {
            flush_batch(server_batch);
        }
        if (out != nullptr && wrote_list_header) {
            *out << "\n";
        }
    }

    bool wrote_keenetic_scoped_header = false;
    for (size_t scoped_index = 0;
         scoped_index < keenetic_scoped_dns_upstreams_.size();
         ++scoped_index) {
        if (keenetic_scoped_dns_suppressed[scoped_index]) {
            continue;
        }
        const auto& upstream =
            keenetic_scoped_dns_upstreams_[scoped_index];
        if (devices) devices->pin(upstream.domain);
        const std::string server_address =
            dnsmasq_server_address(upstream.address);
        if (hash_record_callback) {
            hash_record_callback(
                "keenetic-scoped-server|" +
                std::to_string(scoped_index) + "|" +
                upstream.domain + "|" + server_address);
        }
        if (out != nullptr) {
            if (!wrote_keenetic_scoped_header) {
                *out << "# Keenetic domain-specific DNS policy\n";
                wrote_keenetic_scoped_header = true;
            }
            *out << "server=/" << upstream.domain << "/"
                 << server_address << "\n";
        }
    }
    if (out != nullptr && wrote_keenetic_scoped_header) {
        *out << "\n";
    }
}

void DnsmasqGenerator::generate(std::ostream& out) {
    crypto::detail::MD5State md5;
    generate_directives(
        &out,
        [&md5](const std::string& line) {
            md5.update(reinterpret_cast<const uint8_t*>(line.data()), line.size());
            static constexpr char newline = '\n';
            md5.update(reinterpret_cast<const uint8_t*>(&newline), 1);
        });
    const std::string hash = crypto::digest_to_hex(md5.digest());
    const auto now_ts = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    out << "txt-record=config-hash.keen.pbr," << now_ts << "|" << hash << "\n";
}

ResolverType DnsmasqGenerator::parse_resolver_type(const std::string& s) {
    if (s == "dnsmasq-ipset")  return ResolverType::DNSMASQ_IPSET;
    if (s == "dnsmasq-nftset") return ResolverType::DNSMASQ_NFTSET;
    throw std::invalid_argument("Unknown resolver type: " + s);
}

std::string DnsmasqGenerator::strip_wildcard(const std::string& domain) {
    if (domain.size() > 2 && domain[0] == '*' && domain[1] == '.') {
        return domain.substr(2);
    }
    return domain;
}

} // namespace keen_pbr3
