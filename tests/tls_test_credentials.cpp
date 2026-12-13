#include "tls_test_credentials.hpp"

#include <utility>

namespace process_test {

TlsTestCredentials::TlsTestCredentials(std::string openssl, fs::path directory)
    : openssl_(std::move(openssl)), directory_(std::move(directory)) {}

void TlsTestCredentials::command(std::vector<std::string> arguments, const fs::path& directory) const {
    arguments.insert(arguments.begin(), openssl_);
    run_command(std::move(arguments), directory / "openssl.log", "Generate TLS fixture credentials", 15s);
}

TlsCredentials TlsTestCredentials::authority(std::string_view name, std::string_view common_name) const {
    const auto folder = directory_ / name;
    fs::create_directory(folder);
    const TlsCredentials result{folder / "certificate.pem", folder / "private.key"};
    command({"req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
             "-subj", "/CN=" + std::string(common_name), "-addext", "basicConstraints=critical,CA:TRUE,pathlen:1",
             "-addext", "keyUsage=critical,keyCertSign,cRLSign",
             "-keyout", result.key.string(), "-out", result.cert.string()}, folder);
    return result;
}

TlsCredentials TlsTestCredentials::issue(std::string_view name, const TlsCredentials& issuer,
                                         std::string_view common_name, std::string_view extensions,
                                         bool ecdsa, bool expired) const {
    const auto folder = directory_ / name;
    fs::create_directory(folder);
    const TlsCredentials result{folder / "certificate.pem", folder / "private.key"};
    const auto request = folder / "request.pem";
    std::vector<std::string> args{"req", "-new", "-newkey"};
    if (ecdsa) {
        args.insert(args.end(), {"ec", "-pkeyopt", "ec_paramgen_curve:prime256v1"});
    } else {
        args.push_back("rsa:2048");
    }
    args.insert(args.end(), {"-nodes", "-subj", "/CN=" + std::string(common_name),
                            "-keyout", result.key.string(), "-out", request.string()});
    command(std::move(args), folder);
    const auto extfile = folder / "extensions.cnf";
    write_private_file(extfile, extensions);
    if (expired) {
        const auto config = folder / "ca.cnf";
        write_private_file(folder / "index", "");
        write_private_file(folder / "serial", "01\n");
        write_private_file(config, "[ca]\ndefault_ca=signer\n[signer]\ndatabase=" + (folder / "index").string() +
                           "\nserial=" + (folder / "serial").string() + "\nnew_certs_dir=" + folder.string() +
                           "\ndefault_md=sha256\npolicy=names\n[names]\ncommonName=supplied\n");
        command({"ca", "-batch", "-config", config.string(), "-cert", issuer.cert.string(),
                 "-keyfile", issuer.key.string(), "-startdate", "20000101000000Z", "-enddate", "20000102000000Z",
                 "-extfile", extfile.string(), "-in", request.string(), "-out", result.cert.string(), "-notext"}, folder);
    } else {
        command({"x509", "-req", "-in", request.string(), "-CA", issuer.cert.string(), "-CAkey", issuer.key.string(),
                 "-CAcreateserial", "-days", "1", "-extfile", extfile.string(), "-out", result.cert.string()}, folder);
    }
    return result;
}

TlsCredentials TlsTestCredentials::server(std::string_view name, const TlsCredentials& issuer,
                                          std::string_view hostname, bool ecdsa, bool expired) const {
    const std::string usage = ecdsa ? "digitalSignature" : "digitalSignature,keyEncipherment";
    return issue(name, issuer, hostname, "basicConstraints=critical,CA:FALSE\nkeyUsage=critical," + usage +
                 "\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:" + std::string(hostname) +
                 ",IP:127.0.0.1,IP:::1\n", ecdsa, expired);
}

} // namespace process_test
