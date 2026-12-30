#pragma once

#include <sstream>
#include <string>
#include <vector>

namespace keen_pbr3::nat_reuse {

// Compare the complete owned subset of one successful, untruncated -t nat -S.
// A foreign reference, duplicate hook, reordered rule or unknown representation
// is a cache miss. Never infer live state from the last successful apply.
inline bool matches(const std::string& dump, const std::string& restore,
                    const std::string& dns, const std::string& snat) {
    if (dump.empty() || restore.empty()) return false;
    struct Chain {
        std::string name;
        std::string hook;
        bool requested{false};
        unsigned declarations{0};
        unsigned jumps{0};
        std::vector<std::string> rules;
        std::size_t next{0};
    };
    Chain chains[] = {{dns, "PREROUTING"}, {snat, "POSTROUTING"}};
    std::istringstream plan(restore);
    std::string line;
    if (!std::getline(plan, line) || line != "*nat") return false;
    while (std::getline(plan, line) && line != "COMMIT") {
        bool known = false;
        for (auto& c : chains) {
            if (!c.requested && line == ":" + c.name + " - [0:0]") {
                if (!std::getline(plan, line) || line != "-F " + c.name) return false;
                c.requested = true;
            } else if (c.requested && line.rfind("-A " + c.name + " ", 0) == 0) {
                c.rules.push_back(line);
            } else continue;
            known = true;
            break;
        }
        if (!known) return false;
    }
    if (line != "COMMIT" || plan.peek() != std::char_traits<char>::eof()) return false;
    std::istringstream live(dump);
    while (std::getline(live, line)) {
        for (auto& c : chains) {
            if (line.find(c.name) == std::string::npos) continue;
            if (!c.requested) return false;
            if (line == "-N " + c.name) {
                ++c.declarations;
            } else if (line == "-A " + c.hook + " -j " + c.name) {
                ++c.jumps;
            } else {
                if (c.next == c.rules.size()) return false;
                auto& expected = c.rules[c.next++];
                if (line == expected) continue;
                // -S prints the implicit protocol match before --dport.
                for (const std::string proto : {"udp", "tcp"}) {
                    const auto pos = expected.find(" -p " + proto + " --dport ");
                    if (pos != std::string::npos) expected.insert(pos + 7, " -m " + proto);
                }
                if (line != expected) return false;
            }
        }
    }
    for (const auto& c : chains) {
        if (c.requested && (c.declarations != 1 || c.jumps != 1 ||
                            c.next != c.rules.size())) return false;
    }
    return chains[0].requested || chains[1].requested;
}

} // namespace keen_pbr3::nat_reuse
