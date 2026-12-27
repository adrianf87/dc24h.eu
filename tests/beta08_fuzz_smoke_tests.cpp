#include "beta_fuzz_smoke.hpp"

using namespace beta_test;

int main() {
    return test_main([] {
        const std::string sha(40, 'a');
        const Json env{{"GITHUB_ACTIONS", "true"}, {"RUNNER_ENVIRONMENT", "github-hosted"}, {"RUNNER_OS", "Linux"}};
        int calls = 0;
        const auto synthetic_report = [&](std::string_view image, std::string_view head, const Json& runner, const Json& host) {
            verify_smoke_runner(image, sha, head, runner, host);
            ++calls;
            return smoke_report(image, sha, "api_http", smoke_input_limit("api_http"), smoke_runs, 4.2);
        };
        for (const auto* release : {"22.04", "24.04", "26.04"}) {
            const auto image = std::string("ubuntu-") + release;
            const auto result = synthetic_report(image, sha, env, {{"ID", "ubuntu"}, {"VERSION_ID", release}});
            require(result.at("os_image") == image && result.at("observed_runs") == smoke_runs &&
                    result.at("production_security_certified") == false, "Synthetic Ubuntu profile mismatch");
        }
        const Json jammy{{"ID", "ubuntu"}, {"VERSION_ID", "22.04"}};
        auto self_hosted = env;
        self_hosted["RUNNER_ENVIRONMENT"] = "self-hosted";
        rejects([&] { (void)synthetic_report("ubuntu-22.04", sha, self_hosted, jammy); });
        rejects([&] { (void)synthetic_report("ubuntu-24.04", sha, env, jammy); });
        rejects([&] { (void)synthetic_report("ubuntu-22.04", sha, env, {{"ID", "debian"}, {"VERSION_ID", "13"}}); });
        rejects([&] { (void)synthetic_report("ubuntu-22.04", std::string(40, 'b'), env, jammy); });
        require(calls == 3, "Unapproved host or head invoked the emitter");

        require(completed_smoke_runs(0, "#1024 DONE cov: 100", 4.2) == smoke_runs, "Complete synthetic smoke log refused");
        struct BadRun { int status; const char* log; double duration; };
        for (const auto& [status, log, duration] : std::array{
                 BadRun{1, "#1024 DONE", 4}, BadRun{0, "#100 pulse", 4}, BadRun{0, "#1024 DONE", 181},
                 BadRun{0, "ERROR: AddressSanitizer\n#1024 DONE", 4}, BadRun{0, "#1024 DONE", 0},
                 BadRun{0, "#1024\nDONE", 4}, BadRun{0, "message #1024 DONE", 4}, BadRun{0, "#1025 DONE", 4}}) {
            rejects([&] { (void)completed_smoke_runs(status, log, duration); });
        }

        const TestDirectory directory("dc24h-smoke-corpus");
        const auto corpus = directory.path / "corpus";
        fs::create_directory(corpus);
        write_private_file(corpus / "seed", "Synthetic seed\n");
        const auto executable = directory.path / "synthetic-emitter";
        write_private_file(executable, R"sh(#!/bin/sh
set -eu
test "$#" -eq 7
test "$1 $2 $3 $4 $5" = '-runs=1024 -seed=424242 -max_len=4096 -timeout=5 -rss_limit_mb=512'
test "$6" = "-artifact_prefix=$PWD/"
test -s "$7/seed"
touch "$7/generated" "$PWD/synthetic-diagnostic"
printf '#1024 DONE\n' >&2
)sh");
        fs::permissions(executable, fs::perms::owner_all);
        require(bounded_smoke(executable, corpus, 4096).first == smoke_runs, "Bounded smoke emitter did not complete");
        require(std::distance(fs::directory_iterator(corpus), fs::directory_iterator{}) == 1 &&
                read_file(corpus / "seed") == "Synthetic seed\n" &&
                std::distance(fs::directory_iterator(directory.path), fs::directory_iterator{}) == 2,
                "Synthetic run modified the source corpus or kept private diagnostics");

        write_private_file(executable, "#!/bin/sh\nhead -c 1200000 /dev/zero >&2\nprintf '#1024 DONE\\n' >&2\n");
        fs::permissions(executable, fs::perms::owner_all);
        rejects([&] { (void)bounded_smoke(executable, corpus, 4096); }, "Unbounded");
        fs::create_symlink(corpus / "seed", corpus / "alias");
        rejects([&] { (void)bounded_smoke(executable, corpus, 4096); }, "seed corpus");
        fs::remove(corpus / "alias");
        const auto redirected = directory.path / "linked-corpus";
        fs::create_directory_symlink(corpus, redirected);
        rejects([&] { (void)bounded_smoke(executable, redirected, 4096); }, "seed corpus");
    });
}
