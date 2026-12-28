#include "stage4_performance.hpp"

#include <csignal>
#include <sys/socket.h>

using namespace beta_test;

int main(int argc, char** argv) {
    return test_main([&] {
        require(argc == 4 && fs::is_regular_file(argv[1]), "Pass the built hub, OpenSSL and the Stage I baseline");
        std::signal(SIGPIPE, SIG_IGN);
        const bool hosted = environment("GITHUB_ACTIONS") == "true";
        const bool debian = environment("DC24H_DEBIAN_STAGE4") == "1";
        std::string image;
        std::string sha;
        if (hosted || debian) {
            image = disposable_fixture_image(true);
            sha = required_source_sha(environment("SOURCE_SHA"));
        }
        TestDirectory root("dc24h-ubuntu-vm");
        const auto certificate = root.path / "certificate.pem";
        const auto key = root.path / "private.pem";
        const auto log = root.path / "hub.log";
        const auto configuration = root.path / "hub.ini";
        create_loopback_certificate(argv[2], certificate, key, root.path / "openssl.log");
        {
            const auto listener = bind_ipv4_loopback();
            require(::listen(listener.get(), 4) == 0, "Cannot listen on the idle probe fixture");
            const auto port = ipv4_socket_port(listener);
            for (const auto* profile : {"adc", "adcs"}) {
                const auto report = run_stage4_probe({profile, port, 1, 1, 1, 0.2, certificate, {}, {}});
                require(report.at("error_kinds") == Json{{"timeout", 1}} && report.at("elapsed_seconds").get<double>() < 2,
                        "A stalled loopback connection must respect the probe deadline");
            }
        }
        write_private_file(configuration, "[network]\nlisten=127.0.0.1:0\nadcs_listen=127.0.0.1:0\n"
                                         "[tls]\ncertificate=certificate.pem\nprivate_key=private.pem\n");
        Child hub({fs::absolute(argv[1]).string(), "--config", configuration.string()}, log);
        const auto adc = wait_hub_listener(hub, log, "Network listening on 127.0.0.1:");
        const auto adcs = wait_hub_listener(hub, log, "ADCS listening on 127.0.0.1:");

        Json smoke = Json::object(), windows = Json::object(), endurance;
        for (const auto& [profile, port] : {std::pair{"adc", adc}, std::pair{"adcs", adcs}}) {
            ProbeOptions options{profile, port, 12, 4, 2, 3, certificate, {}, hub.pid()};
            const auto report = run_stage4_probe(options);
            require(report.at("profile") == profile && report.at("requests") == 12 && report.at("success") == 12 &&
                    report.at("failure") == 0 && report.at("capacity_claim") == false && !report.at("p95_ms").is_null(),
                    std::string(profile) + " loopback smoke failed: " + report.at("error_kinds").dump());
            smoke[profile] = report;
            std::cout << profile << ": 12/12 successful, p95=" << report.at("p95_ms") << " ms (isolated VM)\n";
        }
        if (hosted || debian) {
            for (const auto& [profile, port] : {std::pair{"adc", adc}, std::pair{"adcs", adcs}}) {
                ProbeOptions options{profile, port, endurance_requests, 8, 4, 3, certificate, {}, hub.pid()};
                windows[profile] = Json::array();
                for (int window = 0; window < endurance_windows; ++window) {
                    const auto report = run_stage4_probe(options);
                    require(report.at("failure") == 0, std::string(profile) + " endurance failed: " +
                            report.at("error_kinds").dump());
                    windows[profile].push_back(report);
                }
            }
            if (hosted) {
                endurance = compare_stage4_endurance(image, windows, Json::parse(read_file(argv[3])));
                require(endurance.at("ci_regression_gate_passed") == true, "Hosted Ubuntu endurance exceeded regression limits");
                endurance["source_sha"] = sha;
            }
        }
        const auto destination = environment("DC24H_VM_REPORT_DIR");
        if (!destination.empty()) {
            const fs::path directory(destination);
            require(fs::is_directory(directory), "Report directory must exist");
            save(directory / "loopback-probes.json",
                 {{"schema", 1}, {"evidence", debian ? "isolated-debian-kvm-only" : "isolated-ubuntu-vm-only"}, {"profiles", smoke}});
            if (debian) {
                save(directory / "debian-kvm-adc-adcs-windows.json",
                     {{"schema", 1}, {"source_sha", sha}, {"os_image", image}, {"windows", windows}});
            }
            if (hosted) {
                save(directory / "stage4-endurance.json", endurance);
                save(directory / "beta07-adc-adcs-windows.json",
                     {{"schema", 1}, {"source_sha", sha}, {"os_image", image}, {"windows", windows}});
            }
        }
        hub.stop("isolated loopback hub");
    });
}
