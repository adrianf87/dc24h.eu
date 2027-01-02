Context::Context(const std::string& certificate_chain, const std::string& private_key,
                 std::string_view trusted_hostname, std::stop_token shutdown) {
    if (certificate_chain.empty() || private_key.empty() ||
        certificate_chain.find('\0') != std::string::npos ||
        private_key.find('\0') != std::string::npos) {
        throw std::invalid_argument("ADCS needs both --tls-cert and --tls-key");
    }
    ERR_clear_error();
    context_ = SSL_CTX_new(TLS_server_method());
    if (context_ == nullptr) { throw std::runtime_error("Cannot initialize TLS context"); }
    try {
        if (SSL_CTX_set_min_proto_version(context_, TLS1_2_VERSION) != 1 ||
            SSL_CTX_set_max_proto_version(context_, TLS1_3_VERSION) != 1) {
            throw std::runtime_error("Cannot set TLS version range");
        }
        SSL_CTX_set_options(context_, SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION |
                                          SSL_OP_NO_TICKET | SSL_OP_CIPHER_SERVER_PREFERENCE);
        // Never let unattended startup prompt on a terminal for a PEM password.
        SSL_CTX_set_default_passwd_cb(context_, [](char*, int, int, void*) { return 0; });
        SSL_CTX_set_session_cache_mode(context_, SSL_SESS_CACHE_OFF);
        if (SSL_CTX_set_num_tickets(context_, 0) != 1 ||
            SSL_CTX_set_cipher_list(context_,
                "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
                "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
                "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305") != 1 ||
            SSL_CTX_set_ciphersuites(context_,
                "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256") != 1) {
            throw std::runtime_error("Cannot set TLS cipher policy");
        }
        const auto now = std::time(nullptr);
        if (now == std::time_t{-1}) { throw std::runtime_error("TLS certificate is not valid at startup"); }
        const auto no_password = SSL_CTX_get_default_passwd_cb(context_);
        load_pem(certificate_chain, shutdown, "Cannot load TLS certificate chain", false, [this, shutdown, no_password, now](BIO* bio, const char* error) {
            std::unique_ptr<X509, decltype(&X509_free)> cert(
                PEM_read_bio_X509_AUX(bio, nullptr, no_password, nullptr), X509_free);
            if (!cert) { throw std::runtime_error(error); }
            require_leaf(cert.get(), now);
            if (SSL_CTX_use_certificate(context_, cert.get()) != 1) { throw std::runtime_error(error); }
            for (;;) {
                check_running(shutdown);
                ERR_clear_error();
                cert.reset(PEM_read_bio_X509(bio, nullptr, no_password, nullptr));
                if (!cert) {
                    // This is the EOF convention of OpenSSL's chain-file loader.
                    const auto reason = ERR_peek_last_error();
                    if (ERR_GET_LIB(reason) == ERR_LIB_PEM && ERR_GET_REASON(reason) == PEM_R_NO_START_LINE) {
                        ERR_clear_error();
                        break;
                    }
                    throw std::runtime_error(error);
                }
                require_current(cert.get(), now);
                if (SSL_CTX_add1_chain_cert(context_, cert.get()) != 1) { throw std::runtime_error(error); }
            }
        });
        load_pem(private_key, shutdown, "Cannot load TLS private key", true, [this, no_password](BIO* bio, const char* error) {
            const std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(
                PEM_read_bio_PrivateKey(bio, nullptr, no_password, nullptr), EVP_PKEY_free);
            if (!key || SSL_CTX_use_PrivateKey(context_, key.get()) != 1) { throw std::runtime_error(error); }
        });
        if (SSL_CTX_check_private_key(context_) != 1) {
            throw std::runtime_error("TLS certificate and private key do not match");
        }
        if (!trusted_hostname.empty()) { require_trust(context_, trusted_hostname); }
        const auto keyprint = certificate_keyprint(SSL_CTX_get0_certificate(context_));
        if (!keyprint) { throw std::runtime_error("Cannot calculate ADCS certificate keyprint"); }
        keyprint_ = *keyprint;
        check_running(shutdown);
    } catch (...) {
        SSL_CTX_free(context_);
        context_ = nullptr;
        throw;
    }
}

Context::~Context() { SSL_CTX_free(context_); }
