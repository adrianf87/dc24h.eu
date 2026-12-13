#include "beta_evidence.hpp"

using namespace beta_test;

int main(int argc, char** argv) {
    return test_main([&] {
        require(argc >= 2 && argc % 2 == 0, "Usage: beta_evidence GATE --option value ...");
        const std::string_view gate(argv[1]);
        std::map<std::string, std::string> options;
        for (int i = 2; i < argc; i += 2) {
            require(options.emplace(argv[i], argv[i + 1]).second, "Duplicate gate option");
        }
        if (gate == "sarif") {
            require(options.size() == 1, "Usage: beta_evidence sarif --input DIRECTORY");
            std::vector<fs::path> paths;
            for (const auto& entry : fs::recursive_directory_iterator(options.at("--input"))) {
                if (entry.is_regular_file() && entry.path().extension() == ".sarif") {
                    paths.push_back(entry.path());
                }
            }
            std::sort(paths.begin(), paths.end());
            std::cout << sarif_gate(paths).dump() << '\n';
            return;
        }
        const auto& sha = options.at("--sha");
        const auto& image = options.at("--os-image");
        const fs::path output = options.at("--output");
        if (gate == "ci-provenance") {
            require(options.size() == 5 && hosted_image() == image, "Unexpected CI suite or runner");
            const fs::path summary = options.at("--summary");
            require(fs::is_regular_file(summary) && fs::file_size(summary) <= 8192,
                    "Missing or oversized redacted CI summary");
            const auto report = ci_provenance(Json::parse(read_file(summary)), sha, options.at("--suite"), image,
                                              environment("RUNNER_ENVIRONMENT"), os_release_value("VERSION_ID"));
            if (output.has_parent_path()) {
                fs::create_directories(output.parent_path());
            }
            save(output, report);
            std::cout << "Verified hosted Ubuntu CI suite: " << options.at("--suite") << '\n';
        } else if (gate == "bounded-faults") {
            require(options.size() == 4, "Unexpected bounded fault options");
            save(output, bounded_faults(options.at("--junit"), sha, image));
        } else if (gate == "integrated-chaos") {
            require(options.size() == 5, "Unexpected integrated chaos options");
            save(output, integrated_chaos(options.at("--evidence-dir"), options.at("--junit"), sha, image));
        } else if (gate == "client") {
            require(options.size() == 5 && hosted_image() == image, "Unexpected client evidence runner");
            const auto checkout = trim(checked({"git", "-C", options.at("--source"), "rev-parse", "HEAD"}));
            require(hex_string(sha, 40) && checkout == sha, "Wrong-head or invalid source SHA");
            const auto& version = client_pins.at(image);
            require(trim(checked({"dpkg-query", "-W", "-f=${Version}", "ncdc"})) == version,
                    "ncdc version drift");
            require(trim(checked({"dpkg", "--verify", "ncdc"})).empty(), "Installed ncdc package was modified");
            const auto executable = fs::canonical("/usr/bin/ncdc");
            require(fs::is_regular_file(executable) && executable.string().starts_with("/usr/"),
                    "Unexpected installed client path");
            std::istringstream apt(checked({"apt-cache", "show", "--no-all-versions", "ncdc=" + version}));
            std::string digest;
            for (std::string line; std::getline(apt, line);) {
                if (line.starts_with("SHA256: ") && hex_string(std::string_view(line).substr(8), 64)) {
                    require(digest.empty(), "Ambiguous authenticated apt SHA-256");
                    digest = line.substr(8);
                }
            }
            require(!digest.empty(), "Missing authenticated apt SHA-256");
            const TestDirectory download("dc24h-ncdc-package");
            checked({"apt-get", "download", "ncdc=" + version}, 45s, download.path);
            fs::path package;
            for (const auto& entry : fs::directory_iterator(download.path)) {
                if (entry.is_regular_file() && entry.path().filename().string().starts_with("ncdc_") &&
                    entry.path().extension() == ".deb") {
                    require(package.empty(), "Ambiguous downloaded ncdc package");
                    package = entry.path();
                }
            }
            require(!package.empty() && file_sha256(package) == digest, "ncdc package digest does not match apt index");
            const Json client{{"package", "ncdc"}, {"version", version}, {"package_sha256", digest},
                              {"executable_sha256", file_sha256(executable)}};
            const auto report = client_evidence(client, client_tests(options.at("--junit")), image, sha, checkout);
            if (output.has_parent_path()) {
                fs::create_directories(output.parent_path());
            }
            save(output, report);
        } else {
            require(false, "Unknown evidence gate");
        }
    });
}
