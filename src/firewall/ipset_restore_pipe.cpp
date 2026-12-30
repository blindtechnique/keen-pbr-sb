#include "ipset_restore_pipe.hpp"

#include <string>
#include <stdexcept>

namespace keen_pbr3 {

void append_ipset_elements(std::string& script,
                           std::map<std::string, std::string>& pending,
                           const std::set<std::string>& disabled) {
    auto total = script.size();
    auto first = pending.end();
    for (auto it = pending.begin(); it != pending.end(); ++it) {
        if (it->second.empty() || disabled.count(it->first)) continue;
        if (it->second.size() > script.max_size() - total)
            throw std::length_error("ipset restore script too large");
        total += it->second.size();
        if (first == pending.end()) first = it;
    }

    // For one large list the existing capacity often holds the header too.
    // Keep a single restore, including all creates and flushes before adds.
    if (first != pending.end() && first->second.capacity() >= total) {
        first->second.insert(0, script);
        script.swap(first->second);
        first->second.clear();
    }
    script.reserve(total);
    for (auto& [name, data] : pending) {
        if (!disabled.count(name)) script.append(data);
        std::string{}.swap(data);
    }
    pending.clear();
}

IpsetRestoreVisitor::IpsetRestoreVisitor(std::string& buffer, const std::string& set_name)
    : buffer_(buffer), set_name_(set_name) {}

void IpsetRestoreVisitor::on_entry(EntryType type, std::string_view entry) {
    if (type == EntryType::Domain) {
        return; // Ignore domain entries
    }

    const auto append = [&](std::string_view value) {
        buffer_.append("add ").append(set_name_).append(" ").append(value).append(" -exist\n");
        ++count_;
    };

    // hash:net rejects a zero-length prefix. Preserve the meaning of an
    // all-addresses CIDR by expressing it as the two covering /1 networks.
    if (type == EntryType::Cidr && entry.size() >= 2 &&
        entry.substr(entry.size() - 2) == "/0") {
        if (entry.find(':') != std::string_view::npos) {
            append("::/1");
            append("8000::/1");
        } else {
            append("0.0.0.0/1");
            append("128.0.0.0/1");
        }
        return;
    }

    append(entry);
}

void IpsetRestoreVisitor::finish() {
    // No-op: buffer is owned externally, applied later by Firewall::apply()
}

} // namespace keen_pbr3
