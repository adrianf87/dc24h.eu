constexpr std::string_view marker = "UPSTREAM_MARKER";
const HttpHeaders form{{"Content-Type", "application/x-www-form-urlencoded"}, {"X-DC24H-Admin", "1"},
                       {"Origin", "https://dc24h.eu"}};
const std::string grant = [] {
    std::string value;
    for (int i = 0; i < 32; ++i) {
        value += "ab";
    }
    return value;
}();
const std::string session_id(32, 'c');
const std::string csrf(64, 'e');

struct Exchange {
    HttpResponse response;
    std::vector<UpstreamRequest> upstream;
};

void check_template(const fs::path& example) {
    const auto text = read_file(example);
    std::istringstream lines(text);
    for (std::string line; std::getline(lines, line);) {
        const auto first = line.find_first_not_of(" \t");
        if (first == line.npos || line[first] == '#') {
            continue;
        }
        std::transform(line.begin(), line.end(), line.begin(), [](unsigned char ch) {
            return static_cast<char>(std::tolower(ch));
        });
        require(line.find("unix:") == line.npos && line.find("bearer ") == line.npos,
                "Proxy directive contains a socket target or service token");
    }
    require(text.find("ProxyRequests Off") != text.npos && text.find("ProxyPassInherit Off") != text.npos &&
            text.find("%{CONN_REMOTE_ADDR}") != text.npos, "Missing local-only proxy policy");
}

void check_mismatched_key(ApacheOptions options, const std::string& openssl, const fs::path& folder) {
    const auto key = folder / "wrong.key";
    run_command({openssl, "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", key.string()},
                folder / "key.log", "Generate unrelated test key", 15s);
    options.tls->key = key;
    try {
        const ApacheFixture invalid(options);
    } catch (const std::runtime_error& error) {
        const std::string_view message(error.what());
        require(message.find("do not match") != message.npos || message.find("mismatch") != message.npos,
                "Apache gave an unexpected mismatched-key diagnostic: " + std::string(message));
        return;
    }
    throw std::runtime_error("Apache started with a mismatched private key");
}
