#include "beta09_fuzz_envelope.hpp"

#include <map>

using namespace beta_test;

int main(int argc, char** argv) {
    return test_main([&] {
        require(argc == 13, "Usage: beta09_fuzz_envelope --root DIR --sha SHA --os-image IMAGE "
                "--parser-report FILE --fragments-report FILE --output FILE");
        std::map<std::string, std::string> options;
        for (int i = 1; i < argc; i += 2) {
            require(options.emplace(argv[i], argv[i + 1]).second, "Duplicate fuzz option");
        }
        const auto& sha = options.at("--sha");
        const auto& image = options.at("--os-image");
        require(hosted_image() == image, "Requires approved GitHub-hosted Ubuntu");
        require(trim(checked({"git", "-C", options.at("--root"), "rev-parse", "HEAD"}, 10s)) == sha, "Wrong checkout");
        Json records = Json::object();
        for (const auto& [profile, option] : {std::pair{"adc_parser", "--parser-report"},
                                              std::pair{"adc_fragments", "--fragments-report"}}) {
            const fs::path path = options.at(option);
            require(fs::is_regular_file(path) && fs::file_size(path) <= 8192, "Unbounded fuzz summary");
            records[profile] = Json::parse(read_file(path));
        }
        const fs::path output = options.at("--output");
        save(output, fuzz_envelope(sha, image, records));
    });
}
