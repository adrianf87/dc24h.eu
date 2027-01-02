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
