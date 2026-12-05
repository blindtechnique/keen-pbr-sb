#include "update_version.hpp"
#include "../config/config_writer.hpp"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <limits>
#include <map>
#include <set>
#include <sstream>
#include <optional>
#include <vector>
#include <array>
#include <string_view>
#include <utility>
#include <nlohmann/json.hpp>
#include <fstream>
#include <stdexcept>

namespace keen_pbr3 {
namespace {

struct ForkVersion {
    std::vector<unsigned int> upstream;
    std::uint64_t release{0};
};

std::optional<std::pair<std::uint64_t, std::uint64_t>> alpha_release_order(
    const std::string& tag) {
    if (tag.compare(0, 6, "alpha-") != 0) return std::nullopt;
    const auto separator = tag.find('-', 6);
    if (separator == std::string::npos) return std::nullopt;
    const auto run = tag.substr(6, separator - 6);
    const auto attempt = tag.substr(separator + 1);
    for (const auto* number : {&run, &attempt}) {
        if (number->empty() || !std::all_of(number->begin(), number->end(),
                [](unsigned char ch) { return ch >= '0' && ch <= '9'; }))
            return std::nullopt;
    }
    try {
        return std::make_pair(std::stoull(run), std::stoull(attempt));
    } catch (const std::exception&) {
        return std::nullopt;
    }
}

std::optional<ForkVersion> parse_fork_version(std::string value) {
    if (!value.empty() && value.front() == 'v') value.erase(value.begin());
    auto marker = value.find("-sb");
    std::size_t release_begin = std::string::npos;
    if (marker != std::string::npos) {
        release_begin = marker + 3;
        if (release_begin < value.size() && value[release_begin] == '.') {
            ++release_begin;
        }
    } else {
        marker = value.rfind('-');
        if (marker != std::string::npos) release_begin = marker + 1;
    }
    if (marker == std::string::npos) return std::nullopt;
    const auto release = value.substr(release_begin);
    if (release.empty() ||
        !std::all_of(release.begin(), release.end(), [](unsigned char ch) { return std::isdigit(ch); }))
        return std::nullopt;

    ForkVersion result;
    const auto upstream = value.substr(0, marker);
    std::size_t begin = 0;
    while (begin <= upstream.size()) {
        const auto end = upstream.find('.', begin);
        const auto token = upstream.substr(begin, end == std::string::npos
                                                      ? std::string::npos : end - begin);
        if (token.empty() ||
            !std::all_of(token.begin(), token.end(), [](unsigned char ch) { return std::isdigit(ch); }))
            return std::nullopt;
        try {
            const auto number = std::stoul(token);
            if (number > std::numeric_limits<unsigned int>::max()) return std::nullopt;
            result.upstream.push_back(static_cast<unsigned int>(number));
        } catch (const std::exception&) {
            return std::nullopt;
        }
        if (end == std::string::npos) break;
        begin = end + 1;
    }
    try {
        const auto number = std::stoull(release);
        result.release = static_cast<std::uint64_t>(number);
    } catch (const std::exception&) {
        return std::nullopt;
    }
    return result;
}

} // namespace

std::string format_fork_version(const std::string& version,
                                const std::string& release) {
    return "v" + version + "-" + release;
}

bool is_newer_fork_version(const std::string& candidate, const std::string& current) {
    const auto lhs = parse_fork_version(candidate);
    const auto rhs = parse_fork_version(current);
    if (!lhs || !rhs) return false;
    const auto count = std::max(lhs->upstream.size(), rhs->upstream.size());
    for (std::size_t index = 0; index < count; ++index) {
        const auto left = index < lhs->upstream.size() ? lhs->upstream[index] : 0U;
        const auto right = index < rhs->upstream.size() ? rhs->upstream[index] : 0U;
        if (left != right) return left > right;
    }
    return lhs->release > rhs->release;
}

std::string published_fork_version(const nlohmann::json& release) {
    if (!release.is_object()) return {};
    const auto tag_field = release.find("tag_name");
    const auto tag = tag_field != release.end() && tag_field->is_string()
                         ? tag_field->get<std::string>() : std::string{};
    const auto assets = release.find("assets");
    std::string package_version;
    if (assets != release.end() && assets->is_array()) {
        constexpr std::string_view prefix = "keen-pbr_";
        constexpr std::array<std::string_view, 3> suffixes = {
            "_keenetic_aarch64-3.10.ipk", "_keenetic_mips-3.4.ipk",
            "_keenetic_mipsel-3.4.ipk"};
        for (const auto& asset : *assets) {
            if (!asset.is_object()) continue;
            const auto name_field = asset.find("name");
            if (name_field == asset.end() || !name_field->is_string()) continue;
            const auto name = name_field->get<std::string>();
            if (name.compare(0, prefix.size(), prefix) != 0) continue;
            for (const auto suffix : suffixes) {
                if (name.size() <= prefix.size() + suffix.size() ||
                    name.compare(name.size() - suffix.size(), suffix.size(), suffix) != 0)
                    continue;
                const auto version = "v" + name.substr(
                    prefix.size(), name.size() - prefix.size() - suffix.size());
                if (!parse_fork_version(version)) continue;
                // A partially replaced multi-architecture release must not
                // advertise whichever package happens to be listed first.
                if (!package_version.empty() && package_version != version) return {};
                package_version = version;
                break;
            }
        }
    }
    if (!package_version.empty()) return package_version;
    return parse_fork_version(tag) ? tag : std::string{};
}

bool safe_github_tag(const std::string& value) {
    return !value.empty() &&
           std::all_of(value.begin(), value.end(), [](unsigned char ch) {
               return std::isalnum(ch) || ch == '.' || ch == '_' || ch == '-';
           });
}

bool valid_update_channel(const std::string& channel) {
    return channel == "stable" || channel == "alpha";
}

std::optional<std::string> read_update_channel(const std::filesystem::path& path) {
    std::error_code ec;
    const auto status = std::filesystem::symlink_status(path, ec);
    if (ec == std::errc::no_such_file_or_directory ||
        (!ec && status.type() == std::filesystem::file_type::not_found))
        return std::nullopt;
    if (ec || !std::filesystem::is_regular_file(status))
        throw std::runtime_error("Update channel setting is unreadable");
    const auto size = std::filesystem::file_size(path, ec);
    if (ec || size > 7) throw std::runtime_error("Update channel setting is invalid");
    std::ifstream input(path, std::ios::binary);
    std::string content{std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
    if (!input || input.bad()) throw std::runtime_error("Update channel setting is unreadable");
    if (!content.empty() && content.back() == '\n') content.pop_back();
    if (!valid_update_channel(content))
        throw std::runtime_error("Update channel setting is invalid");
    return content;
}

void save_update_channel(const std::filesystem::path& path, const std::string& channel) {
    if (!valid_update_channel(channel)) throw std::invalid_argument("Invalid update channel");
    (void)read_update_channel(path);
    AtomicFileWriteOptions options;
    options.create_parent_directories = true;
    options.created_directory_mode = 0700;
    options.default_file_mode = 0600;
    options.file_mode = static_cast<mode_t>(0600);
    write_file_atomically(path, channel + "\n", options);
}

bool channel_release_installable(const std::string& current,
                                 const std::string& latest,
                                 const std::string& installed_channel,
                                 const std::string& selected_channel) {
    if (!valid_update_channel(installed_channel) || !valid_update_channel(selected_channel) ||
        !parse_fork_version(current) || !parse_fork_version(latest) ||
        is_newer_fork_version(current, latest)) return false;
    return is_newer_fork_version(latest, current) || installed_channel != selected_channel;
}

bool release_matches_channel(const nlohmann::json& release,
                             const std::string& channel) {
    if (!release.is_object()) return false;
    const auto draft = release.find("draft");
    const auto tag = release.find("tag_name");
    if (draft == release.end() || !draft->is_boolean() || draft->get<bool>() ||
        tag == release.end() || !tag->is_string()) return false;
    if (channel == "alpha")
        return alpha_release_order(tag->get<std::string>()).has_value();
    const auto prerelease = release.find("prerelease");
    return channel == "stable" && prerelease != release.end() &&
        prerelease->is_boolean() && !prerelease->get<bool>() &&
        parse_fork_version(tag->get<std::string>()).has_value();
}

nlohmann::json select_channel_release(const nlohmann::json& metadata,
                                      const std::string& channel) {
    if (channel == "stable")
        return release_matches_channel(metadata, channel)
            ? metadata : nlohmann::json::object();
    nlohmann::json selected = nlohmann::json::object();
    if (channel != "alpha" || !metadata.is_array()) return selected;
    std::optional<std::pair<std::uint64_t, std::uint64_t>> latest;
    for (const auto& release : metadata) {
        if (!release_matches_channel(release, channel)) continue;
        const auto order = alpha_release_order(release["tag_name"].get<std::string>());
        if (!latest || *order > *latest) {
            latest = order;
            selected = release;
        }
    }
    return selected;
}

bool release_cache_matches_channel(const nlohmann::json& cache,
                                   const std::string& channel) {
    if (!cache.is_object()) return false;
    const auto cached_channel = cache.find("channel");
    const auto release = cache.find("release");
    return cached_channel != cache.end() && cached_channel->is_string() &&
        cached_channel->get<std::string>() == channel &&
        release != cache.end() && release_matches_channel(*release, channel) &&
        !published_fork_version(*release).empty();
}

std::string channel_changelog_url(const std::string& channel, bool raw) {
    if (!valid_update_channel(channel)) return {};
    const std::string root = raw
        ? "https://raw.githubusercontent.com/blindtechnique/keen-pbr-sb/"
        : "https://github.com/blindtechnique/keen-pbr-sb/blob/";
    return root + (channel == "alpha" ? "alpha" : "main") + "/CHANGELOG.md";
}

namespace {

std::string note_text(const nlohmann::json& release, const char* key) {
    const auto it = release.find(key);
    return it != release.end() && it->is_string() ? it->get<std::string>() : std::string{};
}

bool limit_notes(UpdateNotes& notes) {
    constexpr std::size_t limit = 64U * 1024U;
    if (notes.markdown.size() <= limit) return false;
    constexpr std::string_view suffix = "\n\n…";
    auto end = limit - suffix.size();
    // Do not cut through UTF-8 or publish invalid JSON when a long entry is clipped.
    while (end && (static_cast<unsigned char>(notes.markdown[end]) & 0xc0U) == 0x80U) --end;
    const auto paragraph = notes.markdown.rfind("\n\n", end);
    if (paragraph != std::string::npos && paragraph > end / 2) end = paragraph;
    notes.markdown.resize(end);
    notes.markdown += suffix;
    notes.incomplete = true;
    return true;
}

bool skip_fenced(const std::string& line, std::string& fence) {
    const bool inside = !fence.empty();
    const auto start = line.find_first_not_of(' ');
    if (start <= 3 && (line[start] == '`' || line[start] == '~')) {
        const auto end = line.find_first_not_of(line[start], start);
        const auto count = (end == std::string::npos ? line.size() : end) - start;
        if (fence.empty() && count >= 3) fence = line.substr(start, count);
        else if (!fence.empty() && line[start] == fence.front() && count >= fence.size() &&
                 line.find_first_not_of(" \t", start + count) == std::string::npos)
            fence.clear();
    }
    return inside || !fence.empty();
}

// The historical journals also use linked headings and a " · Alpha" suffix.
// Only a numbered level-two heading starts a release; the next H2 always ends it.
template<class Add>
void journal_sections(const std::string& text, Add add) {
    std::istringstream lines(text);
    std::string line, version, body, fence;
    auto finish = [&] {
        if (!version.empty()) add(version, body);
        version.clear();
        body.clear();
    };
    while (std::getline(lines, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (skip_fenced(line, fence)) continue;
        if (line.compare(0, 3, "## ") == 0) {
            finish();
            if (line.compare(0, 4, "## [") != 0) continue;
            const auto close = line.find(']', 4);
            if (close == std::string::npos) continue;
            version = line.substr(4, close - 4);
            const auto label = version.find(" · ");
            if (label != std::string::npos) version.resize(label);
            if (!parse_fork_version(version)) version.clear();
            continue;
        }
        if (!version.empty()) body += line + "\n";
    }
    finish();
}

// A public release description can recap months of work. Only the explicitly
// delimited per-build section emitted by release_notes.py is a journal fallback.
std::string published_changes(const nlohmann::json& release) {
    auto body = note_text(release, "body");
    body.erase(std::remove(body.begin(), body.end(), '\r'), body.end());
    constexpr std::string_view heading = "### Изменения этой версии\n\n";
    if (body.compare(0, heading.size(), heading) != 0) return {};
    const auto end = body.find("\n\n---\n\n", heading.size());
    if (end == std::string::npos) return {};
    return body.substr(heading.size(), end - heading.size());
}

// Compare whole items, not substrings: two fixes for the same component may
// be different. Keep the original Markdown for display.
std::string change_key(const std::string& item) {
    std::string key;
    bool space = false;
    bool code = false;
    for (std::size_t i = 0; i < item.size(); ++i) {
        const auto ch = static_cast<unsigned char>(item[i]);
        if (ch == '`') {
            code = !code;
            continue;
        }
        // Ignore bold markers, but keep literal wildcards (especially in
        // commands and domain names) so distinct changes cannot disappear.
        if (!code && ch == '*' && i + 1 < item.size() && item[i + 1] == '*') {
            ++i;
            continue;
        }
        if (std::isspace(ch)) {
            space = !key.empty();
            continue;
        }
        if (space) key += ' ';
        space = false;
        key += static_cast<char>(ch);
    }
    return key;
}

// Only top-level list items describe individual changes. Prose, headings,
// download links and historical recaps belong to the full journal.
std::string new_items(const std::string& body, std::set<std::string>& seen, bool& has_items) {
    std::istringstream lines(body);
    std::string result, item, line, fence;
    auto finish = [&] {
        const auto key = change_key(item);
        if (!key.empty()) {
            has_items = true;
            if (seen.insert(key).second) {
                if (!result.empty()) result += '\n';
                result += "- " + item;
            }
        }
        item.clear();
    };
    while (std::getline(lines, line)) {
        if (skip_fenced(line, fence)) {
            finish();
            continue;
        }
        if (line.size() > 2 && (line[0] == '-' || line[0] == '*' || line[0] == '+') &&
            line[1] == ' ') {
            finish();
            item = line.substr(2);
        } else if (!item.empty() && !line.empty() &&
                   (line.compare(0, 2, "  ") == 0 || line[0] == '\t')) {
            item += '\n' + line;
        } else if (!line.empty()) {
            finish();
        }
    }
    finish();
    return result;
}

} // namespace

UpdateNotes update_notes(const std::string& current, const std::string& channel,
                         const nlohmann::json& target, const nlohmann::json& published,
                         const std::string& changelog, const std::string& installed_channel,
                         const std::string& installed_changelog) {
    const auto latest = published_fork_version(target);
    if (!valid_update_channel(channel) || !is_newer_fork_version(latest, current))
        return {{}, !parse_fork_version(current) || !parse_fork_version(latest)};

    UpdateNotes result;
    const bool switching = !installed_channel.empty() && installed_channel != channel;
    // Equivalent spellings (v prefix, legacy -sb.N) share one entry.
    using Entries = std::map<std::string, std::string, decltype(&is_newer_fork_version)>;
    Entries entries(&is_newer_fork_version), installed(&is_newer_fork_version);
    bool feed_reached_current = false;
    auto collect = [&](const std::string& version, const std::string& body, bool from_installed) {
        if (!parse_fork_version(version) || is_newer_fork_version(version, latest)) return;
        const bool old = !is_newer_fork_version(version, current);
        if (switching && old != from_installed) return;
        auto& text = (old ? installed : entries)[version];
        if (!body.empty()) text = body;
    };
    if (published.is_array()) {
        for (auto it = published.rbegin(); it != published.rend(); ++it) {
            try {
                const bool from_installed = switching && release_matches_channel(*it, installed_channel);
                if (!from_installed && !release_matches_channel(*it, channel)) continue;
                const auto version = published_fork_version(*it);
                if (parse_fork_version(version) && !is_newer_fork_version(version, current))
                    feed_reached_current = true;
                collect(version, published_changes(*it), from_installed);
            } catch (const nlohmann::json::exception&) {
                result.incomplete = true;
            }
        }
    }
    collect(latest, published_changes(target), false);
    // Dated corrections in the journal outrank the generated release block,
    // including for the offered version. Never read the moving Unreleased.
    journal_sections(changelog, [&](const auto& version, const auto& body) {
        collect(version, body, false);
    });
    if (switching) {
        journal_sections(installed_changelog, [&](const auto& version, const auto& body) {
            collect(version, body, true);
        });
    }

    std::set<std::string> seen;
    bool have_baseline = false;
    for (const auto& entry : installed) {
        bool found = false;
        new_items(entry.second, seen, found);
        if (!is_newer_fork_version(current, entry.first)) have_baseline = found;
    }
    // Without the installed channel's history a combined stable release may
    // repeat every change from Alpha. Offer the links instead of guessing.
    if (switching && !have_baseline) return {{}, true};
    result.incomplete = result.incomplete || !published.is_array() || !have_baseline ||
                        (published.size() >= 100 && !feed_reached_current);

    // Attribute a change to its first occurrence, then display newest first.
    std::vector<std::pair<std::string, std::string>> groups;
    for (auto it = entries.rbegin(); it != entries.rend(); ++it) {
        bool found = false;
        auto items = new_items(it->second, seen, found);
        if (!found || it->second.find("… См. полный журнал.") != std::string::npos)
            result.incomplete = true;
        if (!items.empty()) groups.emplace_back(it->first, std::move(items));
    }
    for (auto it = groups.rbegin(); it != groups.rend(); ++it) {
        if (!result.markdown.empty()) result.markdown += "\n\n";
        if (groups.size() > 1) {
            const auto& version = it->first;
            result.markdown += "## " + (version.front() == 'v' ? version.substr(1) : version) + "\n\n";
        }
        result.markdown += it->second;
        if (limit_notes(result)) break;
    }
    return result;
}

} // namespace keen_pbr3
