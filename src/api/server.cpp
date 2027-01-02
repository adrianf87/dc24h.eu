#include "server/impl.hpp"

namespace dc24h::api {
using namespace server_detail;

namespace {
bool path_text(const std::string& value) {
    return value.size() <= 4096 && std::none_of(value.begin(), value.end(), [](unsigned char c) { return c < 32 || c == 127; });
}
} // namespace

void validate(const Options& options) {
    const auto path = std::filesystem::path(options.socket_path);
    if (!path_text(options.socket_path) || !path_text(options.token_file) ||
        options.max_connections == 0 || options.max_connections > 128 ||
        options.request_timeout == 0 || options.request_timeout > 30 ||
        (!options.socket_path.empty() && (!path.is_absolute() || options.socket_path.size() >= sizeof(sockaddr_un::sun_path) ||
            path.filename().empty() || path.filename().string().size() > 64 || path.filename() == "." || path.filename() == "..")) ||
        (options.enabled && (options.socket_path.empty() || options.token_file.empty()))) {
        throw std::invalid_argument("Invalid local API settings");
    }
}

Server::Impl::Impl(logging::Logger& log, Options config, StatusProvider provider, FailureHandler handler,
     AccountHandler account_handler, UsersProvider user_provider, TlsReload reload,
     AccountHandler kick_handler,std::string instance, AccountHandler name_handler, AccountHandler hublist_handler,
     std::stop_token stop)
    : logger(log), options(std::move(config)), status(std::move(provider)), failure(std::move(handler)),
      accounts(std::move(account_handler)), users(std::move(user_provider)), tls_reload(std::move(reload)),
      live_kick(std::move(kick_handler)), hub_profile(std::move(name_handler)), hublist(std::move(hublist_handler)),
      moderation_instance(std::move(instance)), shutdown(std::move(stop)) {
    validate(options);
    if (!options.enabled || !status) { throw std::invalid_argument("Invalid local API settings"); }
    if (live_kick) { form_paths.push_back("/api/v1/stage4/kick"); }
    if (hub_profile) {
        form_paths.insert(form_paths.end(), {hub_name_path, stage4_hub_name_path, hub_profile_path, stage4_hub_profile_path,
            stage4_hub_language_path, stage4_hub_welcome_path, stage4_hub_messages_path, hub_share_limits_path, stage4_hub_share_limits_path, hub_user_limits_path,
            stage4_hub_user_limits_path});
    }
    if (hublist) {
        form_paths.insert(form_paths.end(), {hublist_path, hublist_entry_path, hublist_limit_path, stage4_hublist_path,
            stage4_hublist_status_path, stage4_hublist_entry_path, stage4_hublist_limit_path});
    }
    (void)load_token();
    next_token_check = Clock::now() + token_check_interval;
}

Server::Impl::~Impl() {
    OPENSSL_cleanse(token.data(), token.size());
}

void Server::Impl::bind_socket() {
    listener.open(options.socket_path, static_cast<int>(options.max_connections));
}

Server::Server(logging::Logger& logger, Options options, StatusProvider status, FailureHandler failure,
               AccountHandler accounts, UsersProvider users, TlsReload tls_reload,
               AccountHandler live_kick,std::string moderation_instance, AccountHandler hub_profile, AccountHandler hublist,
               std::stop_token shutdown)
    : impl_(std::make_unique<Impl>(logger, std::move(options), std::move(status), std::move(failure),
                                  std::move(accounts), std::move(users), std::move(tls_reload),
                                  std::move(live_kick),std::move(moderation_instance),std::move(hub_profile),std::move(hublist),
                                  std::move(shutdown))) {}
Server::~Server() {
    // The worker accesses impl_ through this Server. Join before destroying it.
    impl_->worker.request_stop();
    if (impl_->worker.joinable()) { impl_->worker.join(); }
}
void Server::start() {
    if (impl_->started) { throw std::logic_error("Local API start may only be called once"); }
    impl_->started = true;
    if (impl_->shutdown.stop_requested()) { return; }
    try {
        impl_->bind_socket();
        if (impl_->shutdown.stop_requested()) { impl_->listener.close(); return; }
        impl_->worker = std::jthread([this](std::stop_token stop) { impl_->supervise(stop); });
        impl_->logger.info("Local API listening");
        impl_->logger.event_json(JsonCategory::hub, "api_listening");
    } catch (...) { impl_->listener.close(); throw; }
}
bool Server::failed() const noexcept { return impl_->failed.load(); }

} // namespace dc24h::api
