TlsContext client_context(const fs::path& ca, int protocol) {
    TlsContext ctx(SSL_CTX_new(TLS_client_method()), SSL_CTX_free);
    require(ctx && SSL_CTX_set_min_proto_version(ctx.get(), protocol == 0 ? TLS1_2_VERSION : protocol) == 1 &&
            (protocol == 0 || SSL_CTX_set_max_proto_version(ctx.get(), protocol) == 1),
            "Cannot configure TLS qualification client");
    SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_PEER, nullptr);
    SSL_CTX_set_options(ctx.get(), SSL_OP_IGNORE_UNEXPECTED_EOF);
    require((ca.empty() ? SSL_CTX_set_default_verify_paths(ctx.get()) :
             SSL_CTX_load_verify_locations(ctx.get(), ca.c_str(), nullptr)) == 1, "Cannot load TLS trust anchors");
    return ctx;
}

Tls::Tls(const TlsContext& context, const Endpoint& endpoint)
    : socket_(connect_tcp(endpoint)), session_(SSL_new(context.get()), SSL_free) {
    require(session_ && SSL_set_fd(session_.get(), socket_.get()) == 1 &&
            SSL_set_tlsext_host_name(session_.get(), endpoint.hostname.c_str()) == 1 &&
            SSL_set1_host(session_.get(), endpoint.hostname.c_str()) == 1, "Cannot configure TLS peer identity");
    SSL_set_hostflags(session_.get(), X509_CHECK_FLAG_NEVER_CHECK_SUBJECT);
    const auto deadline = Clock::now() + 6s;
    for (;;) {
        ERR_clear_error();
        const int result = SSL_connect(session_.get());
        if (result == 1) {
            return;
        }
        if (retry_tls(session_.get(), result, socket_.get(), deadline)) {
            continue;
        }
        const long code = SSL_get_verify_result(session_.get());
        if (code != X509_V_OK) {
            throw CertificateError(code);
        }
        throw Mismatch("Verified TLS handshake failed");
    }
}

std::string Tls::read(Clock::time_point deadline) {
    std::array<char, 4096> buffer{};
    for (;;) {
        ERR_clear_error();
        const int result = SSL_read(session_.get(), buffer.data(), static_cast<int>(buffer.size()));
        if (result > 0) {
            return std::string(buffer.data(), static_cast<std::size_t>(result));
        }
        if (!retry_tls(session_.get(), result, socket_.get(), deadline)) {
            expect(SSL_get_error(session_.get(), result) == SSL_ERROR_ZERO_RETURN, "TLS peer read failed");
            return {};
        }
    }
}

void Tls::write(std::string_view bytes) {
    const auto deadline = Clock::now() + 6s;
    while (!bytes.empty()) {
        ERR_clear_error();
        std::size_t written = 0;
        const int result = SSL_write_ex(session_.get(), bytes.data(), bytes.size(), &written);
        if (result == 1 && written > 0) {
            bytes.remove_prefix(written);
        } else {
            expect(retry_tls(session_.get(), result, socket_.get(), deadline), "TLS peer write failed");
        }
    }
}

void Tls::reset_on_close() const {
    const linger reset{1, 0};
    require(::setsockopt(socket_.get(), SOL_SOCKET, SO_LINGER, &reset, sizeof(reset)) == 0,
            "Cannot configure fixture transport interruption");
}

Identity new_identity() {
    dc24h::adc::TigerDigest pid{};
    require(RAND_bytes(pid.data(), static_cast<int>(pid.size())) == 1, "Cannot generate synthetic guest identity");
    const auto cid = dc24h::adc::tiger192(pid);
    require(cid.has_value(), "Cannot hash synthetic guest identity");
    return {dc24h::adc::tiger_base32(pid), dc24h::adc::tiger_base32(*cid)};
}

std::string suffix() { return random_token().substr(0, 12); }

std::vector<std::string> fields(std::string_view frame) {
    std::istringstream input{std::string(frame)};
    std::vector<std::string> result;
    for (std::string word; input >> word;) {
        result.push_back(std::move(word));
    }
    return result;
}

std::string inf_field(const std::string& frame, std::string_view name) {
    const auto parts = fields(frame);
    for (std::size_t i = 2; i < parts.size(); ++i) {
        if (parts[i].starts_with(name)) {
            return parts[i].substr(name.size());
        }
    }
    return {};
}

bool is_guest(const std::string& frame, const std::string& nick, const std::string& cid) {
    const auto parts = fields(frame);
    if (parts.size() < 3 || parts.front() != "BINF" || !valid_sid(parts[1])) {
        return false;
    }
    bool named = false;
    bool identified = cid.empty();
    for (std::size_t i = 2; i < parts.size(); ++i) {
        const auto& field = parts[i];
        if (field.starts_with("PD") || (field.starts_with("CT") && field != "CT0" && field != "CT1")) {
            return false;
        }
        named |= field == "NI" + nick;
        identified |= field == "ID" + cid;
    }
    return named && identified;
}

bool has_prefix(const std::string& frame, std::string_view command, std::string_view sid) {
    const auto parts = fields(frame);
    return parts.size() >= 2 && parts[0] == command && parts[1] == sid;
}

bool attributed(const std::string& frame, std::string_view command, const std::string& marker, const std::string& expected) {
    const auto parts = fields(frame);
    if (parts.empty() || parts.front() != command || std::ranges::find(parts, marker) == parts.end()) {
        return false;
    }
    expect(frame == expected, "Synthetic frame arrived with incorrect attribution or fields");
    return true;
}

Guest::Guest(const TlsContext& context, const Endpoint& endpoint, const std::string& nick, const Identity& identity)
    : tls_(context, endpoint) {
    const auto deadline = Clock::now() + 6s;
    send("HSUP ADBASE ADTIGR");
    expect(line(deadline) == "ISUP ADBASE ADTIGR", "Unexpected ADCS SUP negotiation");
    const auto reply = line(deadline);
    expect(reply.starts_with("ISID ") && valid_sid(std::string_view(reply).substr(5)), "ADCS did not assign a valid SID");
    sid_ = reply.substr(5);
    send("BINF " + sid_ + " NI" + nick + " ID" + identity.cid + " PD" + identity.pid + " I40.0.0.0 DEStageIIIProbe");
    std::string roster;
    for (unsigned i = 0; i < 1024 && Clock::now() < deadline; ++i) {
        const auto frame = line(deadline);
        expect(!frame.starts_with("IGPA ") && !frame.starts_with("ISTA 1") &&
               !frame.starts_with("ISTA 2") && !has_prefix(frame, "IQUI", sid_), "Guest login was rejected");
        if (has_prefix(frame, "BINF", sid_)) {
            expect(is_guest(frame, nick, identity.cid), "Guest login identity or privilege did not match");
            expect(roster.size() + pending_.size() <= 65536, "Initial guest list exceeded its bound");
            pending_.insert(0, roster);
            return;
        }
        if (frame.starts_with("BINF ")) {
            roster += frame + '\n';
            expect(roster.size() <= 65536, "Initial guest list exceeded its bound");
        }
    }
    throw Mismatch("Guest login did not reach NORMAL within its bounds");
}

std::string Guest::line(Clock::time_point deadline, const std::function<void()>& pump) {
    while (Clock::now() < deadline) {
        if (pump) {
            pump();
        }
        const auto end = pending_.find('\n');
        if (end != pending_.npos) {
            auto frame = pending_.substr(0, end);
            pending_.erase(0, end + 1);
            return frame;
        }
        std::string chunk;
        try {
            chunk = tls_.read(pump ? std::min(deadline, Clock::now() + 100ms) : deadline);
        } catch (const Deadline&) {
            continue;
        }
        expect(!chunk.empty() && pending_.size() + chunk.size() <= 65536, "ADC session closed or exceeded the frame bound");
        pending_ += chunk;
    }
    throw Deadline("ADC frame observation timed out");
}

std::string Guest::until(const Predicate& predicate, std::string_view label, std::chrono::milliseconds timeout,
                         const std::function<void()>& pump) {
    const auto deadline = Clock::now() + timeout;
    try {
        for (;;) {
            auto frame = line(deadline, pump);
            if (frame.starts_with("BMSG ")) {
                ++message_frames_;
            }
            if (predicate(frame)) {
                return frame;
            }
            if (frame.starts_with("ISTA 1") || frame.starts_with("ISTA 2")) {
                const auto parts = fields(frame);
                const auto code = parts.size() >= 2 && parts[1].size() == 3 &&
                    parts[1].find_first_not_of("0123456789") == std::string::npos ? parts[1] : "unknown";
                throw Mismatch("ADC rejected " + std::string(label) + " with ISTA " + code);
            }
            expect(!has_prefix(frame, "IQUI", sid_), "Own ADC session disconnected during " + std::string(label));
        }
    } catch (const Deadline&) {
        throw Mismatch("Timed out waiting for " + std::string(label));
    }
}

void Guest::send(const std::string& frame) { tls_.write(frame + '\n'); }

void Guest::see_exact(const std::string& frame, std::string_view label) {
    until([&](const auto& observed) { return observed == frame; }, label);
}

std::string Guest::see_identity(const std::string& nick, const std::string& cid, const std::string& sid) {
    const auto frame = until([&](const auto& candidate) {
        return is_guest(candidate, nick, cid) && (sid.empty() || has_prefix(candidate, "BINF", sid));
    }, "guest identity visibility");
    return fields(frame).at(1);
}

void Guest::see_quit(const std::string& sid) {
    until([&](const auto& frame) { return has_prefix(frame, "IQUI", sid); }, "guest disconnect");
}

void Guest::expect_closed() {
    expect(pending_.empty() && tls_.read(Clock::now() + 3s).empty(), "Unexpected data after closing the guest session");
}

std::string certificate_der(SSL* session) {
    const X509* cert = SSL_get0_peer_certificate(session);
    require(cert != nullptr, "TLS peer did not present its certificate");
    const int size = i2d_X509(cert, nullptr);
    require(size > 0, "Cannot measure peer certificate DER");
    std::string der(static_cast<std::size_t>(size), '\0');
    auto* out = reinterpret_cast<unsigned char*>(der.data());
    require(i2d_X509(cert, &out) == size, "Cannot encode peer certificate DER");
    return der;
}

std::string keyprint(std::string_view der) {
    std::array<unsigned char, EVP_MAX_MD_SIZE> digest{};
    unsigned size = 0;
    require(EVP_Digest(der.data(), der.size(), digest.data(), &size, EVP_sha256(), nullptr) == 1, "Cannot hash certificate");
    return base32(std::span(digest.data(), size));
}
