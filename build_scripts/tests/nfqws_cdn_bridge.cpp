// Optional native fixture adapter. Use the same publication reader, command
// validation and atomic mailbox as the panel. Never installed by the package.
#include "src/util/nfqws_cdn.hpp"
#include "src/util/nfqws_rotator_state.hpp"

#include <cstdlib>
#include <ctime>
#include <iostream>

int main(int argc, char** argv) {
    using namespace keen_pbr3;
    const auto* disposable = std::getenv("KPBR_DISPOSABLE_NETNS");
    if (!disposable || std::string(disposable) != "1") return 2;
    if (argc == 2 && std::string(argv[1]) == "--sample") {
        publish_video_counters();
        return 0;
    }
    if (argc != 5) return 2;
    const auto gen = read_nfqws_process_generation(std::stoll(argv[1]), "/proc");
    if (!gen) return 3;
    const auto identity = std::to_string(gen->pid) + "-" + std::to_string(gen->start_ticks);
    const auto report = parse_cdn_report(read_cdn_publication(argv[2]), identity, std::time(nullptr));
    if (report.is_null()) return 4;
    auto request = nlohmann::json::parse(argv[3]);
    request["generation"] = report.at("generation");
    request["ack"] = report.at("ack");
    const auto seq = cdn_uptime_ms();
    const auto command = cdn_command(report, request, seq);
    if (command.empty()) return 5;
    if (!publish_cdn_command(command, report.at("ack").get<std::int64_t>(), argv[4])) return 6;
    std::cout << seq << '\n';
}
