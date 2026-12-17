#include "files.hpp"

#include "../private_files.hpp"

#include <array>
#include <ctime>
#include <memory>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>
#include <sys/stat.h>

namespace dc24h::tls_renewal {
namespace {
constexpr std::size_t pem_limit = 65536;
using Pem = std::unique_ptr<BIO, decltype(&BIO_free)>;
using X509Ptr = std::unique_ptr<X509, decltype(&X509_free)>;
constexpr std::string_view begin_marker = "-----BEGIN CERTIFICATE-----";
constexpr std::string_view end_marker = "-----END CERTIFICATE-----";

void require_certificate(bool ok) {
    if (!ok) {
        throw Refused("invalid_certificate");
    }
}

Pem memory(std::string_view bytes) {
    require_certificate(bytes.size() <= pem_limit && !bytes.empty());
    Pem pem(BIO_new_mem_buf(bytes.data(), static_cast<int>(bytes.size())), BIO_free);
    require_certificate(static_cast<bool>(pem));
    return pem;
}

X509Ptr parse(std::string_view bytes) {
    const auto pem = memory(bytes);
    X509Ptr certificate(PEM_read_bio_X509(pem.get(), nullptr, nullptr, nullptr), X509_free);
    require_certificate(static_cast<bool>(certificate));
    return certificate;
}

void exact_san(X509* leaf, const std::string& hostname) {
    const std::unique_ptr<GENERAL_NAMES, decltype(&GENERAL_NAMES_free)> names(
        static_cast<GENERAL_NAMES*>(X509_get_ext_d2i(leaf, NID_subject_alt_name, nullptr, nullptr)), GENERAL_NAMES_free);
    require_certificate(names && sk_GENERAL_NAME_num(names.get()) == 1);
    const auto* name = sk_GENERAL_NAME_value(names.get(), 0);
    require_certificate(name && name->type == GEN_DNS && name->d.dNSName);
    const auto* bytes = ASN1_STRING_get0_data(name->d.dNSName);
    const auto length = ASN1_STRING_length(name->d.dNSName);
    require_certificate(length > 0 && bytes && hostname == std::string_view(
        reinterpret_cast<const char*>(bytes), static_cast<std::size_t>(length)));
    const std::unique_ptr<BASIC_CONSTRAINTS, decltype(&BASIC_CONSTRAINTS_free)> constraints(
        static_cast<BASIC_CONSTRAINTS*>(X509_get_ext_d2i(leaf, NID_basic_constraints, nullptr, nullptr)),
        BASIC_CONSTRAINTS_free);
    require_certificate(!constraints || !constraints->ca);
}

std::int64_t epoch(const ASN1_TIME* time) {
    std::tm decoded{};
    require_certificate(time && ASN1_TIME_to_tm(time, &decoded) == 1);
    return ::timegm(&decoded);
}

std::string issuer_name(X509* leaf) {
    const Pem output(BIO_new(BIO_s_mem()), BIO_free);
    if (!output || X509_NAME_print_ex(output.get(), X509_get_issuer_name(leaf), 0, XN_FLAG_RFC2253) < 0) {
        return "Unknown issuer";
    }
    const char* data = nullptr;
    const auto length = BIO_get_mem_data(output.get(), &data);
    std::string name;
    for (long offset = 0; offset < length && name.size() < 120; ++offset) {
        const auto c = static_cast<unsigned char>(data[offset]);
        if (c >= 32 && c <= 126) {
            name += static_cast<char>(c);
        }
    }
    return name.empty() ? "Unknown issuer" : name;
}
} // namespace

std::int64_t now() { return std::time(nullptr); }

std::string trim(std::string_view text) {
    const auto start = text.find_first_not_of(" \t\r\n\v\f");
    return start == text.npos ? std::string{} : std::string(text.substr(start, text.find_last_not_of(" \t\r\n\v\f") - start + 1));
}

void root_directory(const fs::path& path) {
    struct stat status{};
    if (::lstat(path.c_str(), &status) != 0) {
        throw std::system_error(errno, std::generic_category(), "Cannot inspect TLS directory");
    }
    if (!S_ISDIR(status.st_mode) || status.st_uid != 0 || (status.st_mode & 0022) != 0) {
        throw Refused("invalid_config");
    }
}

std::string read_file(const fs::path& path, std::size_t limit, bool private_file, std::optional<gid_t> group) {
    return operations::read_checked(path, limit, 0, private_file ? 0077 : 0022, group);
}

Json load_json(const fs::path& path, Json fallback) {
    try {
        return Json::parse(read_file(path, 8192, true));
    } catch (const std::system_error& error) {
        if (error.code() != std::errc::no_such_file_or_directory) {
            throw;
        }
        return fallback;
    }
}

void save_json(const fs::path& path, const Json& value) {
    operations::replace_private_file(path, value.dump(-1, ' ', true) + '\n');
}

Json Certificate::summary() const {
    return {{"hostname", hostname}, {"issuer", issuer}, {"not_before", not_before}, {"not_after", not_after}};
}

std::string fingerprint(X509* certificate) {
    std::array<unsigned char, 32> digest{};
    unsigned size = 0;
    require_certificate(certificate && X509_digest(certificate, EVP_sha256(), digest.data(), &size) == 1 &&
                        size == digest.size());
    std::string result;
    result.reserve(64);
    constexpr std::string_view hex = "0123456789abcdef";
    for (const auto byte : digest) {
        result += hex[byte >> 4U];
        result += hex[byte & 15U];
    }
    return result;
}

Certificate validate_certificate(std::string chain, std::string key, std::string hostname, const fs::path& trust_file) {
    ERR_clear_error();
    const auto free_chain = [](STACK_OF(X509)* list) { sk_X509_pop_free(list, X509_free); };
    const std::unique_ptr<STACK_OF(X509), decltype(free_chain)> intermediates(sk_X509_new_null(), free_chain);
    const std::unique_ptr<X509_STORE, decltype(&X509_STORE_free)> store(X509_STORE_new(), X509_STORE_free);
    const std::unique_ptr<X509_STORE_CTX, decltype(&X509_STORE_CTX_free)> verifier(X509_STORE_CTX_new(), X509_STORE_CTX_free);
    require_certificate(chain.size() <= pem_limit && intermediates && store && verifier);
    X509Ptr leaf(nullptr, X509_free);
    std::string_view pem(chain);
    for (unsigned count = 0;; ++count) {
        const auto next = pem.find_first_not_of(" \t\r\n");
        if (next == pem.npos) {
            break;
        }
        pem.remove_prefix(next);
        const auto end = pem.find(end_marker);
        require_certificate(count < 8 && pem.starts_with(begin_marker) && end != pem.npos);
        const auto block = pem.substr(0, end + end_marker.size());
        auto certificate = parse(block);
        if (!leaf) {
            leaf = std::move(certificate);
        } else {
            require_certificate(sk_X509_push(intermediates.get(), certificate.get()) > 0);
            (void)certificate.release();
        }
        pem.remove_prefix(block.size());
    }
    require_certificate(static_cast<bool>(leaf));
    exact_san(leaf.get(), hostname);
    const auto private_pem = memory(key);
    const auto no_password = [](char*, int, int, void*) { return 0; };
    const std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> private_key(
        PEM_read_bio_PrivateKey(private_pem.get(), nullptr, no_password, nullptr), EVP_PKEY_free);
    require_certificate(private_key && X509_check_private_key(leaf.get(), private_key.get()) == 1);
    const auto before = epoch(X509_get0_notBefore(leaf.get()));
    const auto after = epoch(X509_get0_notAfter(leaf.get()));
    const auto time = now();
    require_certificate(before <= time && after > time && X509_STORE_load_file(store.get(), trust_file.c_str()) == 1 &&
        X509_STORE_CTX_init(verifier.get(), store.get(), leaf.get(), intermediates.get()) == 1 &&
        X509_STORE_CTX_set_purpose(verifier.get(), X509_PURPOSE_SSL_SERVER) == 1);
    auto* parameters = X509_STORE_CTX_get0_param(verifier.get());
    X509_VERIFY_PARAM_set_auth_level(parameters, 2);
    X509_VERIFY_PARAM_set_hostflags(parameters, X509_CHECK_FLAG_NEVER_CHECK_SUBJECT | X509_CHECK_FLAG_NO_WILDCARDS);
    require_certificate(X509_VERIFY_PARAM_set1_host(parameters, hostname.c_str(), hostname.size()) == 1 &&
                        X509_verify_cert(verifier.get()) == 1);
    return {std::move(chain), std::move(key), fingerprint(leaf.get()), std::move(hostname),
            issuer_name(leaf.get()), before, after};
}

Certificate read_certificate(const Configuration& config, const fs::path& chain, const fs::path& key,
                             const fs::path& trust, bool private_key, std::optional<gid_t> group) {
    try {
        return validate_certificate(read_file(chain, pem_limit, false, group), read_file(key, pem_limit, private_key, group),
                                    config.hostname, trust);
    } catch (const std::exception&) {
        throw Refused("invalid_certificate");
    }
}

std::string leaf_fingerprint(const fs::path& path) {
    return fingerprint(parse(read_file(path, pem_limit)).get());
}
} // namespace dc24h::tls_renewal
