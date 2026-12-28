#include "config/rule_edit.hpp"

#include <algorithm>
#include <chrono>
#include <iostream>

using namespace keen_pbr3;

// In-memory eligibility check only. No router, disk, DNS or firewall actions.
int main() {
    for (const int count : {10, 100, 500}) {
        Config original{};
        original.outbounds.emplace(2);
        original.outbounds->at(0).tag = "wan";
        original.outbounds->at(1).tag = "vpn";
        auto& lists = original.lists.emplace();
        auto& rules = original.route.emplace().rules.emplace();
        for (int i = 0; i < count; ++i) {
            const auto key = "list-" + std::to_string(i);
            lists[key].domains = std::vector<std::string>{key + ".example"};
            RouteRule rule{};
            rule.id = key;
            rule.display_name = key;
            rule.enabled = true;
            rule.outbound = "wan";
            rule.list = std::vector<std::string>{key};
            rules.push_back(std::move(rule));
        }
        auto next = original;
        next.route->rules->back().outbound = "vpn";
        std::vector<double> samples;
        for (int run = 0; run < 11; ++run) {
            const auto start = std::chrono::steady_clock::now();
            for (int i = 0; i < 50; ++i) {
                if (!rule_edit::single_list_switch(original, next)) return 1;
            }
            const auto elapsed = std::chrono::steady_clock::now() - start;
            samples.push_back(std::chrono::duration<double, std::micro>(elapsed).count() / 50);
        }
        std::sort(samples.begin(), samples.end());
        std::cout << "rules=" << count << " median_us=" << samples[samples.size()/2] << '\n';
    }
}
