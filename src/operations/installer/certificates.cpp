#include "certificates.hpp"

#include "dc24h/storage/file.hpp"

#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/sha.h>
#include <openssl/x509v3.h>

#include <array>
#include <cerrno>
#include <fcntl.h>
#include <memory>
#include <optional>
#include <regex>
#include <sys/file.h>
#include <sys/stat.h>
#include <utility>

namespace dc24h::installer {
namespace {
namespace fs = std::filesystem;
using storage::FileDescriptor;
using nlohmann::json;

constexpr std::array targets{"hub", "webadmin"};
constexpr std::array names{"fullchain.pem", "privkey.pem"};
constexpr std::size_t limit = 128 * 1024;
using Files = std::array<std::string, names.size()>;

void require(bool ok, const char* message) {
    if (!ok) {
        throw CertificateError(message);
    }
}

bool valid_domain(std::string_view domain) {
    static const std::regex syntax("[a-z0-9][a-z0-9.-]{0,252}");
    return std::regex_match(domain.begin(), domain.end(), syntax);
}

void validate_target(std::string_view target) {
    require(target == targets[0] || target == targets[1], "Invalid certificate target");
}

std::string required_domain(const json& domain) {
    require(domain.is_string() && valid_domain(domain.get_ref<const std::string&>()), "Invalid certificate domain");
    return domain.get<std::string>();
}

void validate_domains(const json& domains) {
    require(domains.is_object() && domains.size() == targets.size() && domains.contains("hub") &&
            domains.contains("webadmin") && domains.at("hub").is_string(), "Invalid TLS settings");
    for (const auto* target : targets) {
        if (!domains.at(target).is_null()) {
            (void)required_domain(domains.at(target));
        }
    }
}

FileDescriptor trusted_directory(const fs::path& directory, uid_t owner, bool private_only) {
    FileDescriptor fd(::open(directory.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    struct stat status{};
    require(fd && ::fstat(fd.get(), &status) == 0 && status.st_uid == owner &&
            (status.st_mode & 0022) == 0 && (!private_only || (status.st_mode & 07777) == 0700),
            "Unsafe certificate directory");
    return fd;
}

FileDescriptor private_directory(const fs::path& directory, uid_t owner) {
    require(::mkdir(directory.c_str(), 0700) == 0 || errno == EEXIST, "Cannot create certificate directory");
    return trusted_directory(directory, owner, true);
}

FileDescriptor lock_store(const fs::path& path, uid_t owner) {
    auto directory = private_directory(path, owner);
    require(directory && ::flock(directory.get(), LOCK_EX) == 0, "Cannot lock certificate store");
    return directory;
}

std::string read_file(const fs::path& path, std::optional<uid_t> owner, bool private_only = false) {
    const FileDescriptor fd(::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
    struct stat status{};
    require(fd && ::fstat(fd.get(), &status) == 0, "Cannot read certificate file");
    require(S_ISREG(status.st_mode) && (!owner || (status.st_uid == *owner &&
            (status.st_mode & (private_only ? 0077 : 0022)) == 0)), "Unsafe certificate file");
    require(status.st_size > 0 && status.st_size <= static_cast<off_t>(limit), "Invalid certificate file size");
    std::string bytes;
    std::array<char, 8192> buffer{};
    for (;;) {
        const auto count = ::read(fd.get(), buffer.data(), buffer.size());
        if (count < 0 && errno == EINTR) {
            continue;
        }
        require(count >= 0, "Cannot read certificate file");
        if (count == 0) {
            break;
        }
        bytes.append(buffer.data(), static_cast<std::size_t>(count));
        require(bytes.size() <= limit, "Invalid certificate file size");
    }
    require(!bytes.empty(), "Invalid certificate file size");
    return bytes;
}

fs::path owned_symlink(const fs::path& path, uid_t owner) {
    struct stat status{};
    require(::lstat(path.c_str(), &status) == 0 && S_ISLNK(status.st_mode) && status.st_uid == owner,
            "Invalid certificate symlink");
    return fs::read_symlink(path);
}

void sync_directory(const fs::path& path, uid_t owner) {
    const auto fd = trusted_directory(path, owner, true);
    require(fd && ::fsync(fd.get()) == 0, "Cannot sync certificate directory");
}

void write_file(const fs::path& path, std::string_view bytes) {
    const FileDescriptor fd(::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600));
    require(fd && ::fchmod(fd.get(), 0600) == 0, "Cannot create private certificate file");
    while (!bytes.empty()) {
        const auto count = ::write(fd.get(), bytes.data(), bytes.size());
        if (count < 0 && errno == EINTR) {
            continue;
        }
        require(count > 0, "Cannot write private certificate file");
        bytes.remove_prefix(static_cast<std::size_t>(count));
    }
    require(::fsync(fd.get()) == 0, "Cannot sync certificate file");
}

struct TemporaryDirectory {
    fs::path path;
    explicit TemporaryDirectory(const fs::path& parent) {
        auto pattern = (parent / ".incoming.XXXXXX").string();
        require(::mkdtemp(pattern.data()) != nullptr, "Cannot create temporary certificate directory");
        path = std::move(pattern);
    }
    ~TemporaryDirectory() {
        std::error_code error;
        fs::remove_all(path, error);
    }
    TemporaryDirectory(const TemporaryDirectory&) = delete;
    TemporaryDirectory& operator=(const TemporaryDirectory&) = delete;
};

Files acquire_certbot(const fs::path& directory, const fs::path& live, const fs::path& archive, uid_t owner) {
    const auto version_directory = archive / directory.filename();
    for (const auto& parent : {live.parent_path(), live, archive, directory, version_directory}) {
        (void)trusted_directory(parent, owner, false);
    }
    Files files;
    std::string generation;
    for (std::size_t index = 0; index < names.size(); ++index) {
        const auto resolved = (directory / owned_symlink(directory / names[index], owner)).lexically_normal();
        const auto filename = resolved.filename().string();
        const std::regex version(fs::path(names[index]).stem().string() + R"(([1-9][0-9]*)\.pem)");
        std::smatch match;
        require(resolved.parent_path() == version_directory && std::regex_match(filename, match, version),
                "Invalid Certbot archive path");
        require(index == 0 || generation == match[1], "Certbot certificate and key versions differ");
        generation = match[1];
        files[index] = read_file(resolved, owner);
    }
    return files;
}

void verify(const Files& files, std::string_view domain, bool public_trust,
            const fs::path& ca_file, bool exact_name = false) {
    const auto no_password = [](char* buffer, int size, int, void*) {
        if (size > 0) {
            buffer[0] = '\0';
        }
        return 0;
    };
    const std::unique_ptr<BIO, decltype(&BIO_free)>
        pem(BIO_new_mem_buf(files[0].data(), static_cast<int>(files[0].size())), BIO_free),
        key_pem(BIO_new_mem_buf(files[1].data(), static_cast<int>(files[1].size())), BIO_free);
    require(pem && key_pem, "Cannot read certificate data");
    using Certificate = std::unique_ptr<X509, decltype(&X509_free)>;
    const Certificate leaf(PEM_read_bio_X509_AUX(pem.get(), nullptr, no_password, nullptr), X509_free);
    const std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>
        key(PEM_read_bio_PrivateKey(key_pem.get(), nullptr, no_password, nullptr), EVP_PKEY_free);
    require(leaf && key && X509_check_private_key(leaf.get(), key.get()) == 1,
            "Certificate requires a DNS SAN and a matching key");
    require((X509_get_extension_flags(leaf.get()) & (EXFLAG_INVALID | EXFLAG_CA)) == 0,
            "Certificate is not a valid server leaf");

    const auto free_chain = [](STACK_OF(X509)* chain) { sk_X509_pop_free(chain, X509_free); };
    const std::unique_ptr<STACK_OF(X509), decltype(free_chain)> chain(sk_X509_new_null(), free_chain);
    const std::unique_ptr<X509_STORE, decltype(&X509_STORE_free)> store(X509_STORE_new(), X509_STORE_free);
    require(chain && store, "Cannot initialize certificate chain");
    if (public_trust) {
        require(X509_STORE_load_file(store.get(), ca_file.c_str()) == 1, "Cannot load public certificate authorities");
    } else {
        require(X509_STORE_add_cert(store.get(), leaf.get()) == 1 &&
                X509_STORE_set_flags(store.get(), X509_V_FLAG_PARTIAL_CHAIN) == 1,
                "Cannot initialize custom certificate trust");
    }
    for (;;) {
        ERR_clear_error();
        Certificate next(PEM_read_bio_X509(pem.get(), nullptr, no_password, nullptr), X509_free);
        if (!next) {
            const auto error = ERR_peek_last_error();
            require(ERR_GET_LIB(error) == ERR_LIB_PEM && ERR_GET_REASON(error) == PEM_R_NO_START_LINE,
                    "Invalid certificate chain");
            ERR_clear_error();
            break;
        }
        require(sk_X509_push(chain.get(), next.get()) > 0, "Cannot load certificate chain");
        (void)next.release();
    }

    const std::unique_ptr<X509_STORE_CTX, decltype(&X509_STORE_CTX_free)>
        context(X509_STORE_CTX_new(), X509_STORE_CTX_free);
    require(context && X509_STORE_CTX_init(context.get(), store.get(), leaf.get(), chain.get()) == 1 &&
            X509_STORE_CTX_set_purpose(context.get(), X509_PURPOSE_SSL_SERVER) == 1,
            "Cannot initialize certificate validation");
    auto* parameters = X509_STORE_CTX_get0_param(context.get());
    X509_VERIFY_PARAM_set_hostflags(parameters, X509_CHECK_FLAG_NEVER_CHECK_SUBJECT |
        (exact_name ? X509_CHECK_FLAG_NO_WILDCARDS : 0U));
    require(X509_VERIFY_PARAM_set1_host(parameters, domain.data(), domain.size()) == 1 &&
            X509_verify_cert(context.get()) == 1, "Certificate validation failed");
}

std::string custom_link(const Files& files) {
    const auto digest = [](std::string_view bytes) {
        std::array<unsigned char, SHA256_DIGEST_LENGTH> result{};
        require(SHA256(reinterpret_cast<const unsigned char*>(bytes.data()), bytes.size(), result.data()) != nullptr,
                "Cannot hash certificate file");
        return result;
    };
    const auto chain = digest(files[0]);
    const auto key = digest(files[1]);
    std::string material(reinterpret_cast<const char*>(chain.data()), chain.size());
    material += '\0';
    material.append(reinterpret_cast<const char*>(key.data()), key.size());
    std::string link = "versions/";
    constexpr std::string_view hex = "0123456789abcdef";
    for (const auto byte : digest(material)) {
        link += hex[byte >> 4U];
        link += hex[byte & 0x0fU];
    }
    return link;
}
} // namespace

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

void CertificateStore::select(std::string_view target, const json& domain, std::string_view mode,
                              std::string_view source) const {
    validate_target(target);
    const auto selected_domain = required_domain(domain);
    const auto lock = lock_store(store_, owner_);
    publish(target, selected_domain, mode, source);
}

json CertificateStore::select_configured(std::string_view target, std::string_view mode, std::string_view source) const {
    validate_target(target);
    const auto lock = lock_store(store_, owner_);
    const auto configured = domains();
    const auto& domain = configured.at(std::string(target));
    if (domain.is_null()) {
        return {{"error", "invalid_input"}};
    }
    try {
        publish(target, required_domain(domain), mode, source);
    } catch (const CertificateError&) {
        return {{"error", "invalid_certificate"}};
    } catch (const fs::filesystem_error& error) {
        if (error.code() == std::errc::no_such_file_or_directory) {
            return {{"error", "invalid_certificate"}};
        }
        throw;
    }
    return status();
}

void CertificateStore::import_files(std::string_view target, std::string_view domain,
                                    const fs::path& chain, const fs::path& key, std::string_view mode) const {
    validate_target(target);
    require(valid_domain(domain), "Invalid certificate domain");
    const auto lock = lock_store(store_, owner_);
    if (mode != "custom" && chain.filename() == names[0] && key == chain.parent_path() / names[1]) {
        fs::path lineage;
        try {
            lineage = lineage_path(chain.parent_path().native());
        } catch (const CertificateError&) {
            // A non-Certbot pair can still be imported in automatic mode.
        }
        if (!lineage.empty()) {
            publish(target, domain, "letsencrypt", lineage.native());
            return;
        }
    }
    require(mode.empty() || mode == "custom", "Use fullchain.pem and privkey.pem in a Certbot directory");
    const auto staging = store_ / target / "staged";
    (void)private_directory(staging.parent_path(), owner_);
    (void)private_directory(staging, owner_);
    const Files files{read_file(fs::canonical(chain), owner_), read_file(fs::canonical(key), owner_)};
    const TemporaryDirectory temporary(staging);
    for (std::size_t i = 0; i < names.size(); ++i) {
        write_file(temporary.path / names[i], files[i]);
    }
    for (const auto* name : names) {
        fs::rename(temporary.path / name, staging / name);
    }
    sync_directory(staging, owner_);
    publish(target, domain, "custom", "");
}

} // namespace dc24h::installer
