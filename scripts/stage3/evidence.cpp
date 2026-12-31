#include "stage3.hpp"

#include <expat.h>

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <ctime>
#include <exception>
#include <fstream>
#include <iomanip>
#include <regex>
#include <set>
#include <sstream>

#include <sys/utsname.h>

extern char** environ;

namespace stage3 {
namespace {

constexpr std::array<std::string_view, 3> payloads{"junit.xml", "results.json", "summary.log"};
constexpr std::array statuses{"PASS", "FAIL", "BLOCKED", "NOT TESTED", "NOT APPLICABLE"};

std::string manifest(const fs::path& path, std::span<const std::string_view> files) {
    std::string result;
    for (const auto name : files) {
        result += file_sha256(path / name) + "  " + std::string(name) + '\n';
    }
    return result;
}

std::string summary(const Json& rows) {
    std::string result;
    for (const auto& row : rows) {
        result += row.at("result").get<std::string>() + " " + row.at("id").get<std::string>() +
                  " | " + row.at("observed").get<std::string>() + '\n';
    }
    return result;
}

std::string xml_attribute(std::string_view text) {
    std::string escaped;
    for (const char ch : text) {
        switch (ch) {
        case '&': escaped += "&amp;"; break;
        case '<': escaped += "&lt;"; break;
        case '>': escaped += "&gt;"; break;
        case '"': escaped += "&quot;"; break;
        case '\r': escaped += "&#13;"; break;
        case '\n': escaped += "&#10;"; break;
        case '\t': escaped += "&#9;"; break;
        default: escaped += ch; break;
        }
    }
    return escaped;
}

std::string junit(const std::string& group, const Json& rows) {
    std::string tests;
    unsigned failed = 0;
    unsigned skipped = 0;
    for (const auto& row : rows) {
        const auto id = xml_attribute(row.at("id").get_ref<const std::string&>());
        const auto& status = row.at("result").get_ref<const std::string&>();
        tests += "<testcase name=\"" + id + "\" classname=\"" + group + "\">";
        if (status != "PASS") {
            const auto observed = xml_attribute(row.at("observed").get_ref<const std::string&>());
            if (status == "FAIL") {
                tests += "<failure message=\"" + observed + "\"/>";
                ++failed;
            } else {
                tests += "<skipped message=\"" + status + " | " + observed + "\"/>";
                ++skipped;
            }
        }
        tests += "</testcase>\n";
    }
    return "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<testsuite name=\"" + group +
           "\" tests=\"" + std::to_string(rows.size()) + "\" failures=\"" + std::to_string(failed) +
           "\" skipped=\"" + std::to_string(skipped) + "\">\n" + tests + "</testsuite>\n";
}

struct JunitReader {
    XML_Parser parser;
    bool ctest_output;
    std::map<std::string, JunitCase> results;
    std::size_t depth = 0;
    std::size_t case_depth = 0;
    std::size_t output_depth = 0;
    JunitCase* active = nullptr;
    std::string output;
    std::exception_ptr failure;
};

void start_element(void* state, const char* raw_tag, const char** attributes) noexcept {
    auto& reader = *static_cast<JunitReader*>(state);
    try {
        const std::string_view tag(raw_tag);
        ++reader.depth;
        if (reader.depth == 1) {
            require(tag == "testsuite" || (reader.ctest_output && tag == "testsuites"), "Invalid JUnit root");
        } else if (tag == "testcase") {
            require(!reader.active && (reader.ctest_output || reader.depth == 2), "Unexpected JUnit test case");
            JunitCase item;
            for (; *attributes; attributes += 2) {
                const std::string_view key(*attributes);
                if (key == "name") {
                    item.name = attributes[1];
                } else if (key == "status") {
                    require(reader.ctest_output, "Unexpected qualification JUnit case status attribute");
                    item.status = attributes[1];
                } else if (key == "time") {
                    item.time = attributes[1];
                }
            }
            const auto key = item.name;
            require(!key.empty(), "Unnamed JUnit test case");
            const auto [it, inserted] = reader.results.emplace(key, std::move(item));
            require(inserted, "Duplicate JUnit test case");
            reader.case_depth = reader.depth;
            reader.active = &it->second;
        } else if (reader.active && reader.depth == reader.case_depth + 1) {
            require(reader.ctest_output || (!reader.active->failed && !reader.active->skipped),
                    "Duplicate qualification JUnit child");
            reader.active->failed |= tag == "failure" || tag == "error";
            reader.active->skipped |= tag == "skipped";
            if (reader.ctest_output && tag == "system-out") {
                reader.output_depth = reader.depth;
                reader.output.clear();
            }
            require(reader.ctest_output || tag == "failure" || tag == "skipped", "Unexpected qualification JUnit child");
        } else {
            require(reader.ctest_output, "Unexpected qualification JUnit element");
        }
    } catch (...) {
        reader.failure = std::current_exception();
        XML_StopParser(reader.parser, XML_FALSE);
    }
}

void end_element(void* state, const char*) noexcept {
    auto& reader = *static_cast<JunitReader*>(state);
    try {
        if (reader.depth == reader.output_depth) {
            static const std::regex skipped(R"(\bskipped=[1-9][0-9]*\b)");
            reader.active->skipped |= std::regex_search(reader.output, skipped);
            reader.output_depth = 0;
            reader.output.clear();
        }
        if (reader.depth == reader.case_depth) {
            reader.case_depth = 0;
            reader.active = nullptr;
        }
        --reader.depth;
    } catch (...) {
        reader.failure = std::current_exception();
        XML_StopParser(reader.parser, XML_FALSE);
    }
}

void character_data(void* state, const char* data, int length) noexcept {
    auto& reader = *static_cast<JunitReader*>(state);
    if (reader.output_depth) {
        try {
            reader.output.append(data, static_cast<std::size_t>(length));
        } catch (...) {
            reader.failure = std::current_exception();
            XML_StopParser(reader.parser, XML_FALSE);
        }
    }
}

void reject_doctype(void* state, const char*, const char*, const char*, int) noexcept {
    XML_StopParser(static_cast<JunitReader*>(state)->parser, XML_FALSE);
}

bool all_passed(const Json& rows) {
    return !rows.empty() && std::ranges::all_of(rows, [](const auto& row) { return row.at("result") == "PASS"; });
}

auto timestamp(const Json& row, const char* key) {
    const auto value = row.at(key).get<std::string>();
    static const std::regex syntax(R"(([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,6}))?(Z|([+-])([0-9]{2}):([0-9]{2})))");
    std::smatch parsed;
    require(std::regex_match(value, parsed, syntax), "Invalid timezone-qualified timestamp");
    const auto number = [&](std::size_t part) { return std::stoi(parsed[part].str()); };
    using namespace std::chrono;
    const year_month_day date{year(number(1)), month(static_cast<unsigned>(number(2))),
                              day(static_cast<unsigned>(number(3)))};
    require(date.ok() && number(4) < 24 && number(5) < 60 && number(6) < 60, "Invalid timestamp");
    auto result = sys_days(date) + hours(number(4)) + minutes(number(5)) + seconds(number(6)) + 0us;
    if (parsed[7].matched) {
        auto fraction = parsed[7].str();
        fraction.resize(6, '0');
        result += microseconds(std::stoi(fraction));
    }
    if (parsed[9].matched) {
        require(number(10) < 24 && number(11) < 60, "Invalid timestamp offset");
        const auto offset = hours(number(10)) + minutes(number(11));
        result += parsed[9] == "-" ? offset : -offset;
    }
    return result;
}

} // namespace

std::string now() {
    using namespace std::chrono;
    const auto instant = floor<milliseconds>(system_clock::now());
    const auto whole = floor<seconds>(instant);
    const auto value = system_clock::to_time_t(whole);
    std::tm utc{};
    gmtime_r(&value, &utc);
    std::ostringstream result;
    result << std::put_time(&utc, "%Y-%m-%dT%H:%M:%S") << '.' << std::setfill('0') << std::setw(3)
           << (instant - whole).count() << "+00:00";
    return result.str();
}

std::string checkout_sha() {
    return trim(checked({"git", "rev-parse", "HEAD"}, 10s));
}

std::string command_version(std::vector<std::string> args) {
    try {
        const auto result = checked(std::move(args), 10s);
        const auto version = result.substr(0, std::min(result.find('\n'), std::size_t{220}));
        if (!version.empty() && std::ranges::all_of(version, [](unsigned char ch) { return ch >= 32 && ch < 127; })) {
            return version;
        }
    } catch (const std::exception&) {
    }
    return "unavailable";
}

void invalidate_credentials() {
    std::vector<std::string> keys;
    for (auto entry = environ; *entry; ++entry) {
        std::string key(*entry, std::string_view(*entry).find('='));
        auto upper = key;
        std::ranges::transform(upper, upper.begin(), [](unsigned char ch) { return static_cast<char>(std::toupper(ch)); });
        if (upper.find("TOKEN") != upper.npos || upper.find("PASSWORD") != upper.npos ||
            upper.find("SECRET") != upper.npos || upper.find("SSH_AUTH_SOCK") != upper.npos) {
            keys.push_back(std::move(key));
        }
    }
    for (const auto& key : keys) {
        unsetenv(key.c_str());
    }
}

std::map<std::string, JunitCase> read_junit(const fs::path& path, bool ctest_output) {
    require(fs::is_regular_file(fs::symlink_status(path)), "Missing JUnit file");
    std::ifstream input(path, std::ios::binary);
    require(input.good(), "Cannot read JUnit");
    const std::unique_ptr<std::remove_pointer_t<XML_Parser>, decltype(&XML_ParserFree)>
        parser(XML_ParserCreate(nullptr), XML_ParserFree);
    require(parser != nullptr, "Cannot initialize JUnit parser");
    JunitReader reader{parser.get(), ctest_output, {}, 0, 0, 0, nullptr, {}, {}};
    XML_SetUserData(parser.get(), &reader);
    XML_SetElementHandler(parser.get(), start_element, end_element);
    XML_SetCharacterDataHandler(parser.get(), character_data);
    XML_SetStartDoctypeDeclHandler(parser.get(), reject_doctype);
    std::array<char, 8192> block{};
    std::size_t bytes = 0;
    do {
        input.read(block.data(), block.size());
        require(!input.bad(), "Cannot read JUnit");
        bytes += static_cast<std::size_t>(input.gcount());
        require(bytes <= (ctest_output ? 128U : 8U) * 1024 * 1024, "JUnit exceeds its size bound");
        const auto status = XML_Parse(parser.get(), block.data(), static_cast<int>(input.gcount()), input.eof());
        if (reader.failure) {
            std::rethrow_exception(reader.failure);
        }
        require(status == XML_STATUS_OK, "Invalid JUnit");
    } while (!input.eof());
    return std::move(reader.results);
}

Suite::Suite(std::string suite_group, fs::path directory, std::string source, std::string runner)
    : group(std::move(suite_group)), output(std::move(directory)), sha(std::move(source)), image(std::move(runner)) {
    require(hex_string(sha, 40) && checkout_sha() == sha, "Expected source SHA does not match checked-out HEAD");
    require(command({"git", "diff", "--quiet", "HEAD", "--"}, 10s).status == 0,
            "Tracked working-tree files differ from the exact source checkout");
    utsname host{};
    require(uname(&host) == 0, "Cannot determine runner OS");
    auto os = os_release_value("PRETTY_NAME");
    const auto setting = [](const char* key) {
        const auto value = environment(key);
        return value.empty() ? std::string("local") : value;
    };
    context = {{"source_sha", sha}, {"runner_image", image}, {"runner_os", host.sysname},
               {"os_release", os.empty() ? "unknown" : os}, {"workflow", setting("GITHUB_WORKFLOW")},
               {"run_id", setting("GITHUB_RUN_ID")}, {"run_attempt", setting("GITHUB_RUN_ATTEMPT")},
               {"tools", {{"openssl", OpenSSL_version(OPENSSL_VERSION)}, {"ncdc", command_version({"ncdc", "--version"})},
                          {"cmake", command_version({"cmake", "--version"})}, {"c++", command_version({"c++", "--version"})},
                          {"systemd", command_version({"systemd-analyze", "--version"})}}}};
}

void Suite::record(const std::string& id, std::string_view result, std::string_view observed,
                   std::string_view expected, std::string_view start, std::string_view end) {
    require(std::ranges::none_of(records_, [&](const auto& row) { return row.at("id") == id; }), "Duplicate suite case");
    auto row = context;
    row.update(Json{{"id", id}, {"category", group}, {"started_at", start.empty() ? now() : std::string(start)},
                    {"ended_at", end.empty() ? now() : std::string(end)},
                    {"expected", expected.empty() ? cases().at(group).at(id) : std::string(expected)},
                    {"observed", observed}, {"result", result}, {"reason", result == "PASS" ? Json() : Json(observed)},
                    {"artifact", "summary.log#" + id}});
    records_.push_back(std::move(row));
}

void Suite::check(const std::string& id, const std::function<void(std::string&)>& action) {
    const auto start = now();
    std::string observed = "All assertions for this case passed";
    try {
        action(observed);
    } catch (const Blocked& error) {
        record(id, "BLOCKED", error.what(), {}, start);
        throw;
    } catch (const Mismatch& error) {
        record(id, "FAIL", error.what(), {}, start);
        throw;
    } catch (const std::exception&) {
        record(id, "FAIL", "Required fixture operation failed", {}, start);
        throw;
    }
    record(id, "PASS", observed, {}, start);
}

void Suite::finish(bool lifecycle_failed) {
    if (lifecycle_failed && (records_.empty() || records_.back().at("result") == "PASS")) {
        record("suite.error", "FAIL", "Required suite operation failed", "Suite lifecycle completes");
    }
    for (const auto& [id, _] : cases().at(group)) {
        if (std::ranges::none_of(records_, [&](const auto& row) { return row.at("id") == id; })) {
            record(id, "BLOCKED", "An earlier prerequisite or the suite lifecycle failed");
        }
    }
    fs::create_directories(output);
    auto data = context;
    data.update(Json{{"schema", 1}, {"group", group}, {"started_at", started_}, {"ended_at", now()}, {"results", records_}});
    save(output / "results.json", data);
    write_private_file(output / "summary.log", summary(records_));
    write_private_file(output / "junit.xml", junit(group, records_));
    write_manifest(output, payloads);
}

bool Suite::passed() const { return all_passed(records_); }

bool Suite::has_failed_case() const {
    return std::ranges::any_of(records_, [](const auto& row) { return row.at("result") == "FAIL"; });
}

void write_manifest(const fs::path& path, std::span<const std::string_view> files) {
    write_private_file(path / "SHA256SUMS", manifest(path, files));
}

Json verify_bundle(const fs::path& path, std::string_view group, std::string_view image,
                   std::string_view sha, std::string_view run_id, std::string_view attempt) {
    std::set<std::string> files;
    require(fs::is_directory(fs::symlink_status(path)), "Missing qualification bundle");
    for (const auto& entry : fs::directory_iterator(path)) {
        require(fs::is_regular_file(entry.symlink_status()) && entry.file_size() <= 8 * 1024 * 1024,
                "Invalid qualification bundle file");
        files.insert(entry.path().filename().string());
    }
    require(files == std::set<std::string>{"SHA256SUMS", "junit.xml", "results.json", "summary.log"} &&
            read_file(path / "SHA256SUMS") == manifest(path, payloads), "Qualification bundle manifest mismatch");
    const auto data = Json::parse(read_file(path / "results.json"));
    const Json identity{{"source_sha", sha}, {"runner_image", image}, {"runner_os", "Linux"},
                        {"run_id", run_id}, {"run_attempt", attempt}};
    const auto matches = [&](const Json& row) {
        for (const auto& [key, value] : identity.items()) {
            if (row.at(key) != value) {
                return false;
            }
        }
        return true;
    };
    require(data.at("schema") == 1 && data.at("group") == group && matches(data), "Qualification bundle identity mismatch");
    const auto& rows = data.at("results");
    require(rows.is_array() && data.at("tools").is_object(), "Invalid qualification bundle rows");
    const auto tests = read_junit(path / "junit.xml", false);
    std::set<std::string> ids;
    for (const auto& row : rows) {
        const auto id = row.at("id").get<std::string>();
        const auto status = row.at("result").get<std::string>();
        require(ids.insert(id).second && row.at("category") == group && matches(row) &&
                std::ranges::find(statuses, status) != statuses.end(), "Invalid qualification case identity");
        for (const auto* key : {"workflow", "run_attempt", "os_release", "expected", "observed", "artifact"}) {
            require(!row.at(key).get_ref<const std::string&>().empty(), "Empty qualification field");
        }
        require(row.at("tools") == data.at("tools") && row.at("workflow") == data.at("workflow") &&
                row.at("artifact") == "summary.log#" + id && timestamp(row, "started_at") <= timestamp(row, "ended_at") &&
                row.at("reason").is_null() == (status == "PASS"), "Inconsistent qualification case metadata");
        const auto& test = tests.at(id);
        require(test.failed == (status == "FAIL") && test.skipped == (status != "PASS" && status != "FAIL"),
                "JUnit and JSON results disagree");
    }
    require(tests.size() == ids.size() && read_file(path / "summary.log") == summary(rows), "Qualification file disagreement");
    for (const auto& [id, _] : cases().at(std::string(group))) {
        require(ids.contains(id), "Missing qualification case");
    }
    if (group == "offline" && all_passed(rows)) {
        const auto row = std::ranges::find_if(rows, [](const auto& item) { return item.at("id") == "ctest.inventory"; });
        const auto& observed = row->at("observed").get_ref<const std::string&>();
        static const std::regex count_pattern(R"((\d+) results for (\d+) configured tests;)");
        std::smatch counts;
        const auto count = std::ranges::count_if(ids, [](const auto& id) { return id.starts_with("ctest."); }) - 1;
        require(std::regex_search(observed, counts, count_pattern, std::regex_constants::match_continuous) &&
                std::stoll(counts[1].str()) == count && std::stoll(counts[2].str()) == count && count >= 250 &&
                ids.contains("ctest.adc.ncdc") && ids.contains("ctest.adcs.ncdc") && ids.contains("ctest.systemd.sandbox"),
                "Incomplete offline CTest inventory");
    }
    return rows;
}

} // namespace stage3

namespace stage3 {

const std::map<std::string, Descriptions>& cases() {
    static const auto definitions = [] {
        std::map<std::string, Descriptions> result{
        {"offline", {
            {"cmake.configure", "C++ and all required integration dependencies configure"},
            {"cmake.build", "All build targets compile"},
            {"binary.identity", "Record exact-source hub binary version and SHA-256"},
            {"ctest.inventory", "All configured CTest entries are represented, including security and protocol tests"},
            {"policy.regressions", "Offline endpoint, PTY, workflow and evidence regressions pass"},
        }},
        {"two-client", {
            {"guests.visibility", "Two guests see each other with distinct, unprivileged identities"},
            {"chat.public", "Public chat is delivered in both directions from the correct sender"},
            {"chat.private", "Private chat is delivered in both directions from the correct sender"},
            {"search.broadcast", "Broadcast search routes to the other guest"},
            {"search.direct", "Directed search routes to the specified guest"},
            {"search.result", "Search result routes to the initiating session with the matching token"},
            {"transfer.ctm", "ADCS CTM signaling reaches the expected guest"},
            {"transfer.rcm", "ADC RCM signaling reaches the expected guest"},
            {"guests.disconnect", "The other guest observes only the expected session quit"},
            {"guests.reconnect", "The guest can return with its prior identity and a refreshed SID"},
            {"guests.permissions", "Search and chat are denied to guests when disabled by policy"},
        }},
        {"ncdc", {
            {"ncdc.login", "Packaged ncdc negotiates ADCS and appears as a guest with an assigned SID"},
            {"ncdc.inbound", "Selected ncdc hub tab renders a fresh message sent by its independent observer"},
            {"ncdc.outbound", "The hub delivers ncdc public chat to an independent guest under ncdc's SID"},
            {"ncdc.search", "The observer receives ncdc search with ncdc's SID and the synthetic marker"},
            {"ncdc.reconnect", "Packaged ncdc disconnects and returns with a fresh SID and working chat"},
            {"ncdc.cleanup", "ncdc exits cleanly; PTY descriptors and isolated profile are released"},
        }},
        {"tls-public", {
            {"dns.a", "DNS A records exclusively match the approved IPv4"},
            {"dns.ptr.forward-confirmed", "Independent PTR matches the approved hostname and resolves back to the approved IPv4"},
            {"tls.identity", "SNI, trusted chain, exact DNS SAN, validity and Let's Encrypt issuer verify"},
            {"tls.fingerprint", "Independent TLS reads and OpenSSL agree on the public leaf SHA-256"},
            {"tls.v12", "TLS 1.2 negotiates successfully"},
            {"tls.v13", "TLS 1.3 negotiates successfully"},
            {"tls.v10.denied", "The public listener rejects a TLS 1.0-only ClientHello"},
            {"tls.v11.denied", "The public listener rejects a TLS 1.1-only ClientHello"},
            {"tls.plaintext.denied", "Plain ADC on the ADCS listener is rejected"},
        }},
        {"tls-fixtures", {
            {"tls.control", "An isolated TLS server presents a trusted certificate with the right SAN"},
            {"tls.untrusted", "TLS verification rejects an untrusted issuer"},
            {"tls.san", "TLS verification rejects the wrong DNS SAN"},
            {"tls.expired", "TLS verification rejects an expired certificate"},
            {"tls.future", "TLS verification rejects a not-yet-valid certificate"},
            {"keyp.correct", "Packaged ncdc accepts the independently calculated pin"},
            {"keyp.incorrect", "Packaged ncdc rejects an incorrect pin"},
            {"keyp.stale", "After rotation packaged ncdc rejects the previously verified pin"},
            {"keyp.rotation", "The trusted TLS stack accepts a valid replacement; ncdc accepts the new pin"},
            {"tls.pair.rollback", "A mismatched pair is refused; known-good backup and replacement both validate"},
        }},
        {"exposure", {
            {"tcp.1512", "TCP 1512 accepts verified ADCS/TLS connections"},
        }},
        {"sandbox", {
            {"ubuntu.sudo", "The runner's fixed tools can exercise a disposable systemd fixture"},
            {"systemd.verify", "systemd-analyze verifies the submitted service example without starting it"},
        }},
        {"stability", {
            {"stability.config", "Loopback ADCS-only configuration validates and excludes database and internal API"},
            {"stability.cycles", "20 guest cycles verify join, disconnect, unique SID and bounded descriptors"},
            {"stability.refusal", "10 bounded, intentional local TCP refusals are followed by successful logins"},
            {"stability.interruption", "Abort a local TLS transport during a partial message and reconnect cleanly"},
            {"stability.idle", "Server idle disconnect is reported and the same guest can log in again"},
            {"stability.observation", "Concurrent guests stay healthy for the bounded observation window"},
            {"stability.ncdc", "Exercise the same real ncdc PTY synchronization and cleanup against loopback"},
        }},
        {"extended", {
            {"extended.cycles", "20 paced public guest cycles complete with same-identity reconnects and fresh SIDs"},
            {"extended.observation", "Two public guests remain connected and responsive for 30 minutes"},
        }},
        };
        result["two-client-public"] = result.at("two-client");
        result.at("two-client-public").erase("guests.permissions");
        for (const int port : forbidden_ports) {
            const auto number = std::to_string(port);
            result.at("exposure").emplace("tcp." + number, "TCP " + number + " is unreachable from the independent runner");
        }
        return result;
    }();
    return definitions;
}

const Descriptions& manual_cases() {
    static const Descriptions manual{
        {"owner.certificate", "Certificate renewal plan, staging validation and non-disruptive rollback evidence"},
        {"owner.acceptance", "OWNER reviews completed exact-head CI and issues separate Stage III acceptance and merge decisions"},
    };
    return manual;
}

} // namespace stage3
