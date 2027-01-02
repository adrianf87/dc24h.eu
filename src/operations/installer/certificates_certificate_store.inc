void verify_certificate(const EndpointCertificate& certificate, std::string_view domain, bool exact_name) {
    verify({read_file(fs::canonical(certificate.chain), std::nullopt),
            read_file(fs::canonical(certificate.key), std::nullopt)},
            domain, certificate.public_trust, "/etc/ssl/certs/ca-certificates.crt", exact_name);
}

std::string certificate_pin(const fs::path& chain) {
    const auto bytes = read_file(fs::canonical(chain), std::nullopt);
    const std::unique_ptr<BIO, decltype(&BIO_free)>
        pem(BIO_new_mem_buf(bytes.data(), static_cast<int>(bytes.size())), BIO_free);
    const std::unique_ptr<X509, decltype(&X509_free)>
        leaf(pem ? PEM_read_bio_X509(pem.get(), nullptr, nullptr, nullptr) : nullptr, X509_free);
    std::array<unsigned char, SHA256_DIGEST_LENGTH> digest{};
    unsigned size{};
    require(leaf && X509_digest(leaf.get(), EVP_sha256(), digest.data(), &size) == 1 && size == digest.size(),
            "Cannot calculate ADCS certificate fingerprint");
    constexpr std::string_view alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    std::string pin;
    unsigned bits = 0;
    unsigned available = 0;
    for (const auto byte : digest) {
        bits = (bits << 8U) | byte;
        available += 8;
        while (available >= 5) {
            available -= 5;
            pin += alphabet[(bits >> available) & 31U];
        }
    }
    if (available) {
        pin += alphabet[(bits << (5U - available)) & 31U];
    }
    return pin;
}

CertificateStore::CertificateStore(fs::path store, uid_t owner, fs::path live, fs::path archive, fs::path ca_file)
    : store_(std::move(store)), owner_(owner), live_(std::move(live)), archive_(std::move(archive)),
      ca_file_(std::move(ca_file)) {}

fs::path CertificateStore::lineage_path(std::string_view directory) const {
    static const std::regex syntax("[A-Za-z0-9][A-Za-z0-9_.-]{0,254}");
    const fs::path path(directory);
    require(path.parent_path() == live_ && (live_ / path.filename()).native() == directory &&
            std::regex_match(path.filename().string(), syntax), "Use a Certbot directory in /etc/letsencrypt/live");
    return path;
}

json CertificateStore::domains() const {
    (void)trusted_directory(store_, owner_, true);
    auto result = json::parse(read_file(store_ / "settings.json", owner_, true), nullptr, false);
    validate_domains(result);
    return result;
}

void CertificateStore::save_domains(const json& value) const {
    validate_domains(value);
    const auto lock = lock_store(store_, owner_);
    const TemporaryDirectory temporary(store_);
    const auto staged = temporary.path / "settings.json";
    write_file(staged, value.dump() + '\n');
    fs::rename(staged, store_ / "settings.json");
    sync_directory(store_, owner_);
}

json CertificateStore::selection(std::string_view target, const json& domain) const {
    validate_target(target);
    if (domain.is_null()) {
        return nullptr;
    }
    const auto selected_domain = required_domain(domain);
    const auto directory = store_ / target;
    (void)trusted_directory(directory, owner_, true);
    const auto current = directory / "current";
    const auto destination = owned_symlink(current, owner_);
    static const std::regex version("versions/[a-f0-9]{64}");
    const auto custom = std::regex_match(destination.string(), version);
    return {{"domain", selected_domain}, {"mode", custom ? "custom" : "letsencrypt"},
            {"directory", (custom ? current : lineage_path(destination.native())).string()},
            {"staged_directory", (directory / "staged").string()}};
}

json CertificateStore::status() const {
    const auto configured = domains();
    return {{"hub", selection("hub", configured.at("hub"))},
            {"webadmin", selection("webadmin", configured.at("webadmin"))}};
}

void CertificateStore::publish(std::string_view target, std::string_view domain,
                               std::string_view mode, std::string_view source) const {
    const auto root = store_ / target;
    const auto staging = root / "staged";
    const auto versions = root / "versions";
    for (const auto& path : {root, staging, versions}) {
        (void)private_directory(path, owner_);
    }
    Files files;
    std::string link;
    if (mode == "letsencrypt") {
        const auto path = lineage_path(source);
        files = acquire_certbot(path, live_, archive_, owner_);
        link = path.string();
    } else {
        require(mode == "custom" && source.empty(), "Invalid certificate source");
        files = {read_file(staging / names[0], owner_), read_file(staging / names[1], owner_, true)};
        link = custom_link(files);
    }

    verify(files, domain, mode == "letsencrypt", ca_file_);
    const TemporaryDirectory temporary(root);
    if (mode == "custom") {
        const auto previous = root / link;
        if (fs::exists(fs::symlink_status(previous))) {
            (void)trusted_directory(previous, owner_, true);
            require(files == Files{read_file(previous / names[0], owner_, true),
                                  read_file(previous / names[1], owner_, true)},
                    "Stored certificate differs from its original contents");
        } else {
            const auto incoming = temporary.path / "certificate";
            (void)private_directory(incoming, owner_);
            for (std::size_t i = 0; i < names.size(); ++i) {
                write_file(incoming / names[i], files[i]);
            }
            sync_directory(incoming, owner_);
            fs::rename(incoming, previous);
            sync_directory(versions, owner_);
        }
    }
    const auto new_link = temporary.path / "current";
    fs::create_symlink(link, new_link);
    fs::rename(new_link, root / "current");
    sync_directory(root, owner_);
}
