// Standalone Linux microbenchmark. Run each mode as a new process for VmHWM.
// Never invokes ipset, uses the network, or reads credentials or router files.
#include "api/local_password_hash.hpp"
#include "firewall/ipset_restore_pipe.hpp"

#include <algorithm>
#include <chrono>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <sys/resource.h>
#include <vector>

using namespace keen_pbr3;
using Clock = std::chrono::steady_clock;

namespace {
constexpr unsigned addresses = 100000;
const std::string header = "create kpbr4_test hash:net family inet -exist\nflush kpbr4_test\n";

std::string address(unsigned i) {
    return "198." + std::to_string(18 + i / 65536) + "." +
           std::to_string((i >> 8) & 255) + "." + std::to_string(i & 255);
}

// Old staging path held the ostringstream, str() temporary and script together.
std::string baseline() {
    std::ostringstream buffer;
    const std::string name = "kpbr4_test";
    for (unsigned i = 0; i < addresses; ++i)
        buffer << "add " << name << " " << address(i) << " -exist\n";
    auto script = header;
    auto elements = buffer.str();
    script += elements;
    return script;
}

std::string current() {
    std::map<std::string, std::string> pending;
    {
        IpsetRestoreVisitor visitor(pending["kpbr4_test"], "kpbr4_test");
        for (unsigned i = 0; i < addresses; ++i)
            visitor.on_entry(EntryType::Ip, address(i));
        if (visitor.count() != addresses) throw std::runtime_error("lost ipset entries");
    }
    auto script = header;
    append_ipset_elements(script, pending, {});
    return script;
}

double ms(timeval value) {
    return 1000. * value.tv_sec + value.tv_usec / 1000.;
}
} // namespace

int main(int argc, char** argv) {
    if (argc != 2) return 2;
    const std::string mode(argv[1]);
    if (mode == "check") return baseline() == current() ? 0 : 1;
    const bool auth = mode == "auth";
    if (!auth && mode != "before" && mode != "after") return 2;
    const std::string password = "local-test-only";
    const auto stored = auth ? encode_local_password_hash(
        password, std::string(2 * kLocalPasswordSaltBytes, 'a'), kLocalPasswordHashIterations)
        : std::string{};
    std::vector<double> samples;
    std::size_t bytes = 0;
    struct rusage start{}, end{};
    if (getrusage(RUSAGE_SELF, &start)) return 1;
    for (unsigned i = 0; i < 21; ++i) {
        const auto begin = Clock::now();
        if (auth) {
            if (verify_local_password(stored, password) != LocalPasswordVerdict::matched) return 1;
        } else {
            bytes = (mode == "before" ? baseline() : current()).size();
        }
        samples.push_back(std::chrono::duration<double, std::milli>(Clock::now()-begin).count());
    }
    if (getrusage(RUSAGE_SELF, &end)) return 1;
    std::sort(samples.begin(), samples.end());
    const auto cpu = ms(end.ru_utime) + ms(end.ru_stime) - ms(start.ru_utime) - ms(start.ru_stime);
    std::cout << mode << " n=21 median_ms=" << samples[10] << " p95_ms=" << samples[19]
              << " cpu_ms_per_op=" << cpu / samples.size()
              << " peak_kib=" << end.ru_maxrss << " script_bytes=" << bytes
              << " in_blocks=" << end.ru_inblock - start.ru_inblock
              << " out_blocks=" << end.ru_oublock - start.ru_oublock << '\n';
}
