// Fully native test runner for the systemd property validator.  The invoked
// project validator is Python production code; no Python test/fixture file is
// used to orchestrate or assert the scenarios.
#include <array>
#include <cerrno>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/wait.h>
#include <unistd.h>

namespace {
namespace fs = std::filesystem;

// The Python snippet only supplies an input adapter for the production
// function under test; C++ owns the scenario matrix and pass/fail rules.
constexpr const char* invoke_production = R"PY(
import sys
from types import SimpleNamespace
sys.path.insert(0, sys.argv[1])
from beta09_systemd_cpp_service import require_sandbox_properties

fields = {
    'User': 'ci-runner', 'PrivateNetwork': 'yes',
    'NoNewPrivileges': 'yes', 'ProtectSystem': 'strict',
    'ProtectHome': 'yes', 'ProtectKernelTunables': 'yes',
    'ProtectControlGroups': 'yes', 'RestrictAddressFamilies': 'AF_UNIX',
}
if sys.argv[2] != 'baseline':
    fields[sys.argv[2]] = sys.argv[3]

def invoke(args):
    if args[:2] != ['systemctl', 'show']:
        raise RuntimeError('Unexpected systemctl command')
    if args[3:] != ['--value', 'disposable.service']:
        raise RuntimeError('Unexpected systemd unit or property syntax')
    key = args[2].split('=', 1)[1]
    return SimpleNamespace(stdout=fields[key].encode('ascii'))

try:
    require_sandbox_properties('disposable.service', 'ci-runner', invoke)
except AssertionError as error:
    print(str(error))
    sys.exit(3)
print('accepted')
)PY";

struct Result {
    int exit_code = -1;
    std::string output;
};

Result run(const fs::path& tests, std::string_view property,
           std::string_view substitute) {
    int fds[2] = {-1, -1};
    if (::pipe(fds) != 0) throw std::runtime_error("Could not open test subprocess pipe");
    const std::string tests_path = tests.string();
    const std::string property_name(property);
    const std::string alternate(substitute);
    pid_t pid = ::fork();
    if (pid < 0) {
        ::close(fds[0]); ::close(fds[1]);
        throw std::runtime_error("Could not fork production validator");
    }
    if (pid == 0) {
        ::close(fds[0]);
        ::dup2(fds[1], STDOUT_FILENO);
        ::dup2(fds[1], STDERR_FILENO);
        ::close(fds[1]);
        ::execlp("python3", "python3", "-c", invoke_production,
                 tests_path.c_str(), property_name.c_str(), alternate.c_str(),
                 static_cast<char*>(nullptr));
        _exit(127);
    }
    ::close(fds[1]);
    Result result;
    std::array<char, 1024> buffer{};
    ssize_t size = 0;
    while ((size = ::read(fds[0], buffer.data(), buffer.size())) > 0)
        result.output.append(buffer.data(), static_cast<std::size_t>(size));
    ::close(fds[0]);
    int status = 0;
    pid_t waited = -1;
    do { waited = ::waitpid(pid, &status, 0); }
    while (waited < 0 && errno == EINTR);
    if (waited == pid && WIFEXITED(status)) result.exit_code = WEXITSTATUS(status);
    return result;
}

void expect(const fs::path& tests, std::string_view property,
            std::string_view alternate, bool allowed) {
    const auto result = run(tests, property, alternate);
    if (allowed ? (result.exit_code != 0 || result.output != "accepted\n")
                : (result.exit_code != 3 || result.output.find("systemd") == std::string::npos))
        throw std::runtime_error("Unexpected validator result for " +
                                 std::string(property) + ": " + result.output);
    std::cout << "PASS systemd." << property << '\n';
}
}  // namespace

int main(int argc, char** argv) {
    if (argc != 2) {
        std::cerr << "Usage: native_beta09_systemd_tests SOURCE_ROOT\n";
        return 2;
    }
    try {
        const auto tests = fs::absolute(argv[1]) / "tests";
        expect(tests, "baseline", "", true);
        expect(tests, "User", "root", false);
        expect(tests, "PrivateNetwork", "no", false);
        expect(tests, "NoNewPrivileges", "no", false);
        expect(tests, "ProtectSystem", "full", false);
        expect(tests, "ProtectHome", "no", false);
        expect(tests, "ProtectKernelTunables", "no", false);
        expect(tests, "ProtectControlGroups", "no", false);
        expect(tests, "RestrictAddressFamilies", "AF_UNIX AF_INET", false);
        std::cout << "Native systemd property suite passed: 9/9 cases\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "FAIL systemd property assertions: " << error.what() << '\n';
        return 1;
    }
}
