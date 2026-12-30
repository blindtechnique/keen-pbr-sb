#pragma once

#include "../lists/list_entry_visitor.hpp"
#include "firewall.hpp"

#include <cstddef>
#include <map>
#include <set>
#include <string>

namespace keen_pbr3 {

// Consume pending buffers in set order, after the generation fence.
void append_ipset_elements(std::string& script,
                           std::map<std::string, std::string>& pending,
                           const std::set<std::string>& disabled);

// Visitor that buffers ipset add commands into a string
// for later atomic application via 'ipset restore -exist'.
class IpsetRestoreVisitor : public ListEntryVisitor {
public:
    // buffer: reference to the string to append add lines to
    // set_name: target ipset name
    explicit IpsetRestoreVisitor(std::string& buffer, const std::string& set_name);

    // Appends 'add <setname> <entry> -exist\n' for Ip and Cidr types.
    // Domain entries are ignored.
    void on_entry(EntryType type, std::string_view entry) override;

    // No-op (buffer is owned externally, applied later by Firewall::apply())
    void finish() override;

    // Returns number of entries written to the buffer.
    size_t count() const { return count_; }

    // Non-copyable (holds a reference)
    IpsetRestoreVisitor(const IpsetRestoreVisitor&) = delete;
    IpsetRestoreVisitor& operator=(const IpsetRestoreVisitor&) = delete;

private:
    std::string& buffer_;
    std::string set_name_;
    size_t count_ = 0;
};

} // namespace keen_pbr3
