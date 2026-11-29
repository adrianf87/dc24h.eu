#include "evidence.hpp"

#include <openssl/evp.h>
#include <algorithm>
#include <array>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <fstream>
#include <iomanip>
#include <regex>
#include <set>
#include <sstream>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

namespace stage3 {
namespace {
std::string trim(std::string s) {
    auto begin = s.find_first_not_of(" \n\r\t");
    if (begin == std::string::npos) return {};
    auto end = s.find_last_not_of(" \n\r\t");
    return s.substr(begin, end - begin + 1);
}
bool valid_sha(const std::string& sha) {
    return std::regex_match(sha, std::regex("[0-9a-f]{40}"));
}
std::string xml_status(const std::string& text, size_t start, size_t end) {
    const auto body = text.substr(start, end - start);
    if (body.find("<failure") != std::string::npos || body.find("<error") != std::string::npos) return "FAIL";
    if (body.find("<skipped") != std::string::npos) return "BLOCKED";
    return "PASS";
}
}

std::string environment(const std::string& name, const std::string& fallback) {
    const char* value = std::getenv(name.c_str());
    return value ? std::string(value) : fallback;
}

std::string now() {
    auto time = std::chrono::system_clock::now();
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(time.time_since_epoch());
    std::time_t seconds = std::chrono::system_clock::to_time_t(time);
    std::tm utc{};
    gmtime_r(&seconds, &utc);
    std::ostringstream output;
    output << std::put_time(&utc, "%Y-%m-%dT%H:%M:%S") << '.' << std::setfill('0')
           << std::setw(3) << (ms.count() % 1000) << "+00:00";
    return output.str();
}

std::string read_file(const fs::path& file) {
    std::ifstream input(file, std::ios::binary);
    if (!input) throw std::runtime_error("Cannot read file");
    return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
}

void write_file(const fs::path& file, const std::string& contents) {
    std::ofstream output(file, std::ios::binary | std::ios::trunc);
    if (!output) throw std::runtime_error("Cannot write file");
    output << contents;
    if (!output.good()) throw std::runtime_error("Cannot flush file");
}

std::string digest(const fs::path& file) {
    std::ifstream input(file, std::ios::binary);
    if (!input) throw std::runtime_error("SHA-256 input is unavailable");
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) throw std::runtime_error("SHA-256 context unavailable");
    std::array<unsigned char, EVP_MAX_MD_SIZE> out{};
    unsigned int size = 0;
    bool ok = EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) == 1;
    std::array<char, 65536> chunk{};
    while (ok && input) {
        input.read(chunk.data(), chunk.size());
        if (input.gcount()) ok = EVP_DigestUpdate(ctx, chunk.data(), size_t(input.gcount())) == 1;
    }
    ok = ok && input.eof() && EVP_DigestFinal_ex(ctx, out.data(), &size) == 1;
    EVP_MD_CTX_free(ctx);
    if (!ok) throw std::runtime_error("Cannot hash input");
    std::ostringstream hex;
    for (unsigned i = 0; i < size; ++i) hex << std::hex << std::setfill('0') << std::setw(2) << int(out[i]);
    return hex.str();
}

Process execute(const std::vector<std::string>& argv, int timeout_seconds,
                const fs::path& cwd, const std::string& input) {
    if (argv.empty()) throw std::runtime_error("Empty command");
    char tmp[] = "/tmp/dc24h-stage3-output-XXXXXX";
    int fd = mkstemp(tmp);
    if (fd < 0) throw std::runtime_error("Cannot create temporary command output");
    unlink(tmp);
    int in[2] = {-1, -1};
    if (!input.empty() && pipe(in) != 0) { close(fd); throw std::runtime_error("Cannot open command input"); }
    pid_t pid = fork();
    if (pid == -1) {
        close(fd);
        if (in[0] >= 0) { close(in[0]); close(in[1]); }
        throw std::runtime_error("Cannot start subprocess");
    }
    if (pid == 0) {
        setpgid(0, 0);
        if (!cwd.empty() && chdir(cwd.c_str()) != 0) _exit(127);
        int devnull = open("/dev/null", O_RDONLY);
        dup2(in[0] >= 0 ? in[0] : devnull, STDIN_FILENO);
        dup2(fd, STDOUT_FILENO);
        dup2(fd, STDERR_FILENO);
        close(fd);
        if (devnull >= 0) close(devnull);
        if (in[0] >= 0) { close(in[0]); close(in[1]); }
        std::vector<char*> args;
        for (const auto& item : argv) args.push_back(const_cast<char*>(item.c_str()));
        args.push_back(nullptr);
        execvp(args[0], args.data());
        _exit(127);
    }
    if (in[0] >= 0) {
        close(in[0]);
        // The bounded openssl commands consume only a small PEM/request input.
        size_t written = 0;
        while (written < input.size()) {
            ssize_t count = write(in[1], input.data() + written, input.size() - written);
            if (count <= 0) break;
            written += size_t(count);
        }
        close(in[1]);
    }
    int status = 0;
    bool done = false;
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(timeout_seconds);
    while (std::chrono::steady_clock::now() < deadline) {
        pid_t result = waitpid(pid, &status, WNOHANG);
        if (result == pid) { done = true; break; }
        if (result < 0) break;
        usleep(25000);
    }
    if (!done) {
        kill(-pid, SIGKILL);
        kill(pid, SIGKILL);
        waitpid(pid, &status, 0);
    }
    lseek(fd, 0, SEEK_SET);
    std::string output;
    std::array<char, 8192> block{};
    ssize_t size = 0;
    while ((size = ::read(fd, block.data(), block.size())) > 0) {
        if (output.size() + size > 8 * 1024 * 1024) { close(fd); throw std::runtime_error("Subprocess output exceeded limit"); }
        output.append(block.data(), size_t(size));
    }
    close(fd);
    return {done && WIFEXITED(status) ? WEXITSTATUS(status) : 124, std::move(output)};
}

std::string checkout_sha() {
    Process result = execute({"git", "rev-parse", "HEAD"}, 10);
    if (result.status) throw std::runtime_error("Cannot identify exact checkout");
    return trim(result.output);
}

std::string command_version(const std::vector<std::string>& cmd) {
    Process result = execute(cmd, 10);
    if (result.status || result.output.empty()) return "unavailable";
    std::string line = result.output.substr(0, result.output.find('\n'));
    return line.substr(0, 220);
}

void require(bool condition, const std::string& message) {
    if (!condition) throw Mismatch(message);
}

Json load_cases() {
    return Json::parse(read_file("scripts/stage3/cases.json"));
}

std::vector<std::string> groups(const std::string& kind) {
    if (kind == "runner") return {"offline", "two-client", "tls-fixtures", "sandbox", "stability"};
    if (kind == "public") return {"ncdc", "two-client-public", "tls-public", "exposure"};
    return {"ubuntu-22.04", "ubuntu-24.04", "ubuntu-26.04"};
}

std::string xml_escape(const std::string& input) {
    std::string output;
    for (char ch : input) {
        switch (ch) {
            case '&': output += "&amp;"; break;
            case '<': output += "&lt;"; break;
            case '>': output += "&gt;"; break;
            case '\'': output += "&apos;"; break;
            case '"': output += "&quot;"; break;
            default: output += ch;
        }
    }
    return output;
}

void write_manifest(const fs::path& folder, const std::vector<std::string>& names) {
    std::vector<std::string> sorted = names;
    std::sort(sorted.begin(), sorted.end());
    std::string output;
    for (const auto& name : sorted) output += digest(folder / name) + "  " + name + "\n";
    write_file(folder / "SHA256SUMS", output);
}

Suite::Suite(std::string group, fs::path output, std::string sha, std::string image, bool verify_checkout)
    : group_(std::move(group)), sha_(std::move(sha)), image_(std::move(image)),
      started_(now()), output_(std::move(output)) {
    if (!valid_sha(sha_)) throw std::invalid_argument("Expected exact 40-character source SHA");
    if (!load_cases()["cases"].contains(group_)) throw std::invalid_argument("Unknown Stage III group");
    tools_ = {{"python", "not used by native Stage III runner"}, {"openssl", command_version({"openssl", "version"})}};
    for (const auto& pair : std::vector<std::pair<std::string, std::vector<std::string>>>{
        {"ncdc", {"ncdc", "--version"}}, {"cmake", {"cmake", "--version"}},
        {"c++", {"c++", "--version"}}, {"systemd", {"systemd-analyze", "--version"}}}) {
        tools_[pair.first] = command_version(pair.second);
    }
    std::string os_release = "unknown";
    try {
        std::string release = read_file("/etc/os-release");
        std::smatch match;
        if (std::regex_search(release, match, std::regex("(?:^|\\n)PRETTY_NAME=\"?([^\"\\n]+)"))) os_release = match[1];
    } catch (const std::exception&) {}
    context_ = {{"source_sha", sha_}, {"runner_image", image_}, {"runner_os", "Linux"},
                {"os_release", os_release}, {"workflow", environment("GITHUB_WORKFLOW", "local")},
                {"run_id", environment("GITHUB_RUN_ID", "local")},
                {"run_attempt", environment("GITHUB_RUN_ATTEMPT", "local")}, {"tools", tools_}};
    if (verify_checkout) {
        if (checkout_sha() != sha_) throw std::invalid_argument("Expected source SHA does not match checked-out HEAD");
        if (execute({"git", "diff", "--quiet", "HEAD", "--"}, 10).status)
            throw std::invalid_argument("Tracked working-tree files differ from the exact source checkout");
    }
}

void Suite::record(const std::string& id, const std::string& status, const std::string& observed,
                   const std::string& expected, const std::string& start, const std::string& end) {
    for (const auto& row : rows_) if (row.at("id") == id) throw std::invalid_argument("Duplicate case " + id);
    Json cases = load_cases()["cases"];
    std::string expectation = expected.empty() && cases[group_].contains(id) ? cases[group_][id].get<std::string>() : expected;
    if (expectation.empty()) throw std::invalid_argument("Stage III case has no declared expectation");
    context_["tools"] = tools_;
    Json row = context_;
    row.update({{"id", id}, {"category", group_}, {"started_at", start.empty() ? now() : start},
                {"ended_at", end.empty() ? now() : end}, {"expected", expectation}, {"observed", observed},
                {"result", status}, {"reason", status == "PASS" ? Json(nullptr) : Json(observed)},
                {"artifact", "summary.log#" + id}});
    rows_.push_back(std::move(row));
}

void Suite::check(const std::string& id, const std::function<std::string()>& body) {
    const std::string start = now();
    try {
        std::string observed = body();
        record(id, "PASS", observed.empty() ? "All assertions for this case passed" : observed, {}, start);
    } catch (const Blocked& e) {
        record(id, "BLOCKED", e.what(), {}, start);
        throw;
    } catch (const Mismatch& e) {
        record(id, "FAIL", e.what(), {}, start);
        throw;
    } catch (const std::exception&) {
        record(id, "FAIL", "Exception", {}, start);
        throw CheckFailure("Stage III case failed; raw output suppressed");
    }
}

void Suite::finish() {
    context_["tools"] = tools_;
    Json cases = load_cases()["cases"][group_];
    for (auto it = cases.begin(); it != cases.end(); ++it) {
        bool seen = false;
        for (const auto& row : rows_) if (row.at("id") == it.key()) seen = true;
        if (!seen) record(it.key(), "BLOCKED", "An earlier prerequisite or the suite lifecycle failed");
    }
    fs::create_directories(output_);
    Json data = context_;
    data.update({{"schema", 1}, {"group", group_}, {"started_at", started_},
                 {"ended_at", now()}, {"results", rows_}});
    write_file(output_ / "results.json", data.dump(2) + "\n");
    std::string summary, junit;
    int failed = 0, skipped = 0;
    for (const auto& row : rows_) {
        summary += row["result"].get<std::string>() + " " + row["id"].get<std::string>() + " | " + row["observed"].get<std::string>() + "\n";
        if (row["result"] == "FAIL") ++failed;
        else if (row["result"] != "PASS") ++skipped;
    }
    write_file(output_ / "summary.log", summary);
    junit = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<testsuite name=\"" + xml_escape(group_) +
            "\" tests=\"" + std::to_string(rows_.size()) + "\" failures=\"" + std::to_string(failed) +
            "\" skipped=\"" + std::to_string(skipped) + "\">\n";
    for (const auto& row : rows_) {
        std::string name = xml_escape(row["id"].get<std::string>());
        junit += "  <testcase name=\"" + name + "\" classname=\"" + xml_escape(group_) + "\">";
        std::string status = row["result"];
        if (status == "FAIL") junit += "<failure message=\"" + xml_escape(row["observed"]) + "\"/>";
        else if (status != "PASS") junit += "<skipped message=\"" + xml_escape(status + " | " + row["observed"].get<std::string>()) + "\"/>";
        junit += "</testcase>\n";
    }
    junit += "</testsuite>\n";
    write_file(output_ / "junit.xml", junit);
    write_manifest(output_, {"results.json", "junit.xml", "summary.log"});
}

bool Suite::passed() const {
    if (rows_.empty()) return false;
    for (const auto& row : rows_) if (row.at("result") != "PASS") return false;
    return true;
}

Json verify_bundle(const fs::path& folder, const std::string& group, const std::string& image,
                   const std::string& sha, const std::string& run_id, const std::string& attempt) {
    const std::set<std::string> payloads = {"results.json", "junit.xml", "summary.log", "SHA256SUMS"};
    std::set<std::string> observed;
    for (const auto& file : fs::directory_iterator(folder)) observed.insert(file.path().filename().string());
    if (observed != payloads) throw std::invalid_argument("Missing or unexpected artifact files");
    std::string expected;
    for (const auto& name : std::vector<std::string>{"junit.xml", "results.json", "summary.log"})
        expected += digest(folder / name) + "  " + name + "\n";
    if (read_file(folder / "SHA256SUMS") != expected) throw std::invalid_argument("Artifact SHA-256 manifest mismatch");
    Json data = Json::parse(read_file(folder / "results.json"));
    Json identity = {{"source_sha", sha}, {"run_id", run_id}, {"runner_image", image}, {"runner_os", "Linux"}};
    if (!attempt.empty()) identity["run_attempt"] = attempt;
    if (data.value("schema", 0) != 1 || data.value("group", "") != group) throw std::invalid_argument("Artifact source, suite or runner identity mismatch");
    for (auto it = identity.begin(); it != identity.end(); ++it)
        if (!data.contains(it.key()) || data.at(it.key()) != it.value()) throw std::invalid_argument("Artifact source, suite or runner identity mismatch");
    const Json& rows = data.at("results");
    if (!rows.is_array()) throw std::invalid_argument("Invalid qualification results");
    Json cases = load_cases()["cases"][group];
    std::set<std::string> ids;
    std::string summary;
    for (const auto& row : rows) {
        std::string id = row.at("id"), result = row.at("result"), observed_text = row.at("observed");
        if (!cases.contains(id) && !(group == "offline" && id.rfind("ctest.", 0) == 0))
            throw std::invalid_argument("Unexpected qualification case");
        if (!ids.insert(id).second || row.at("category") != group) throw std::invalid_argument("Duplicate result or invalid category");
        for (auto it = identity.begin(); it != identity.end(); ++it)
            if (!row.contains(it.key()) || row.at(it.key()) != it.value()) throw std::invalid_argument("Result source identity mismatch");
        if (!std::set<std::string>{"PASS", "FAIL", "BLOCKED", "NOT TESTED", "NOT APPLICABLE"}.count(result) ||
            row.at("tools") != data.at("tools") || row.at("workflow") != data.at("workflow") ||
            row.at("artifact") != "summary.log#" + id || row.at("expected").get<std::string>().empty() ||
            row.at("os_release").get<std::string>().empty() || row.at("run_attempt").get<std::string>().empty() ||
            row.at("started_at").get<std::string>().empty() || row.at("ended_at").get<std::string>().empty() ||
            (row.at("reason").is_null() != (result == "PASS")))
            throw std::invalid_argument("Invalid evidence row");
        // ISO-8601 UTC timestamps from the native and previous Python runners share sortable chronology.
        if (row.at("started_at").get<std::string>() > row.at("ended_at").get<std::string>())
            throw std::invalid_argument("Invalid result timestamps");
        summary += result + " " + id + " | " + observed_text + "\n";
    }
    if (read_file(folder / "summary.log") != summary) throw std::invalid_argument("Log and JSON results disagree");
    for (auto it = cases.begin(); it != cases.end(); ++it) if (!ids.count(it.key())) throw std::invalid_argument("Missing qualification result");
    // Parse the standardized JUnit cases and fail closed on duplicated/missing status entries.
    std::string xml = read_file(folder / "junit.xml");
    std::regex item("<testcase\\b[^>]*\\bname=\"([^\"]+)\"[^>]*>([\\s\\S]*?)</testcase>");
    std::map<std::string, std::string> junit;
    for (auto i = std::sregex_iterator(xml.begin(), xml.end(), item); i != std::sregex_iterator(); ++i) {
        std::string id = (*i)[1];
        if (!junit.emplace(id, xml_status((*i)[2], 0, (*i)[2].length())).second)
            throw std::invalid_argument("Duplicate JUnit case");
    }
    if (junit.size() != rows.size()) throw std::invalid_argument("JUnit and JSON results disagree");
    for (const auto& row : rows) {
        const std::string id = row.at("id"), result = row.at("result");
        if (!junit.count(id) || junit[id] != (result == "FAIL" ? "FAIL" : result == "PASS" ? "PASS" : "BLOCKED"))
            throw std::invalid_argument("JUnit and JSON results disagree");
    }
    if (group == "offline") {
        bool passed = std::all_of(rows.begin(), rows.end(), [](const Json& r) { return r["result"] == "PASS"; });
        if (passed) {
            std::regex pattern("(\\d+) results for (\\d+) configured tests;");
            std::smatch match;
            std::string inventory;
            for (const auto& row : rows) if (row["id"] == "ctest.inventory") inventory = row["observed"];
            int ctests = 0;
            for (const auto& id : ids) if (id.rfind("ctest.", 0) == 0 && id != "ctest.inventory") ++ctests;
            if (!std::regex_search(inventory, match, pattern) || std::stoi(match[1]) != std::stoi(match[2]) ||
                ctests < 250 || std::stoi(match[1]) != ctests || !ids.count("ctest.adc.ncdc") ||
                !ids.count("ctest.adcs.ncdc") || !ids.count("ctest.systemd.sandbox"))
                throw std::invalid_argument("Offline evidence did not include required CTest inventory");
        }
    }
    return rows;
}
}
