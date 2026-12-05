#include "update_version.hpp"
#include "../config/config_writer.hpp"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <limits>
#include <map>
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

// The historical journals also use linked headings and a " · Alpha" suffix.
// Only a numbered level-two heading starts a release; the next H2 always ends it.
template<class Add>
void journal_sections(const std::string& text, Add add) {
    std::istringstream lines(text);
    std::string line, version, title, body, fence;
    auto finish = [&] {
        if (!version.empty()) add(version, body, title);
        version.clear();
        title.clear();
        body.clear();
    };
    while (std::getline(lines, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        const auto start = line.find_first_not_of(' ');
        if (start <= 3 && (line[start] == '`' || line[start] == '~')) {
            const auto end = line.find_first_not_of(line[start], start);
            const auto count = (end == std::string::npos ? line.size() : end) - start;
            if (fence.empty() && count >= 3) fence = line.substr(start, count);
            else if (!fence.empty() && line[start] == fence.front() && count >= fence.size() &&
                     line.find_first_not_of(" \t", start + count) == std::string::npos)
                fence.clear();
        }
        if (fence.empty() && line.compare(0, 3, "## ") == 0) {
            finish();
            if (line.compare(0, 4, "## [") != 0) continue;
            const auto close = line.find(']', 4);
            if (close == std::string::npos) continue;
            version = line.substr(4, close - 4);
            const auto label = version.find(" · ");
            if (label != std::string::npos) version.resize(label);
            if (!parse_fork_version(version)) version.clear();
            auto suffix = close + 1;
            if (line.compare(suffix, 1, "(") == 0) {
                const auto link_end = line.find(')', suffix);
                suffix = link_end == std::string::npos ? line.size() : link_end + 1;
            }
            if (suffix < line.size() && (line[suffix] == ' ' || line[suffix] == '\t'))
                title = line.substr(suffix);
            continue;
        }
        if (!version.empty()) body += line + "\n";
    }
    finish();
}

} // namespace

UpdateNotes update_notes(const std::string& current, const std::string& channel,
                         const nlohmann::json& target, const nlohmann::json& published,
                         const std::string& changelog) {
    const auto latest = published_fork_version(target);
    UpdateNotes result{note_text(target, "body"), false};
    if (!valid_update_channel(channel) || !is_newer_fork_version(latest, current)) {
        limit_notes(result);
        return result;
    }

    // Only validated versions enter this numeric comparator. Equivalent spellings
    // (v prefix, old -sb.N numbering) must not produce duplicate entries.
    struct Entry { std::string body, title; };
    std::map<std::string, Entry, decltype(&is_newer_fork_version)> entries(
        &is_newer_fork_version);
    bool reached_current = false;
    bool numbered_journal = false;
    auto add = [&](const std::string& version, const std::string& text,
                   const std::string& title = {}) {
        if (!parse_fork_version(version)) return;
        if (!is_newer_fork_version(version, current)) {
            reached_current = true;
            return;
        }
        if (is_newer_fork_version(version, latest)) return;
        const auto first = text.find_first_not_of(" \r\n\t");
        if (first == std::string::npos) {
            entries.try_emplace(version);
            return;
        }
        entries[version] = {text.substr(first, text.find_last_not_of(" \r\n\t") - first + 1), title};
    };

    // A new release can predate its journal entry. Published notes fill those
    // gaps, the edited journal wins for historical versions, and the exact
    // target's GitHub description remains authoritative for the offered IPK.
    if (published.is_array()) {
        for (auto it = published.rbegin(); it != published.rend(); ++it) {
            try {
                if (!release_matches_channel(*it, channel)) continue;
                add(published_fork_version(*it), note_text(*it, "body"));
            } catch (const nlohmann::json::exception&) {
                result.incomplete = true;
            }
        }
    }
    const bool feed_reached_current = reached_current;
    journal_sections(changelog, [&](const auto& version, const auto& body, const auto& title) {
        numbered_journal = true;
        add(version, body, title);
    });
    add(latest, result.markdown);
    result.incomplete = result.incomplete || !published.is_array() || !numbered_journal ||
                        !reached_current || (published.size() >= 100 && !feed_reached_current);
    result.markdown.clear();
    for (const auto& entry : entries) {
        const auto& body = entry.second.body;
        if (body.empty()) {
            result.incomplete = true;
            continue;
        }
        if (!result.markdown.empty()) result.markdown += "\n\n";
        const auto version = entry.first.front() == 'v' ? entry.first.substr(1) : entry.first;
        // Some published descriptions already open with a version heading.
        if (body.compare(0, 3, "## ") != 0 || body.find(version) >= body.find('\n'))
            result.markdown += "## " + version + entry.second.title + "\n\n";
        result.markdown += body;
        if (limit_notes(result)) break;
    }
    return result;
}

} // namespace keen_pbr3
