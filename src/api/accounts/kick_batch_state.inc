class DelayedKicks {
    struct Settlement {
        std::uint64_t id, actor;
        std::string result;
        bans::Timestamp at;
    };
    struct Job {
        audit::KickEvent event;
        std::string session;
        Clock::time_point due;
        bans::Timestamp due_at;
        Job(audit::KickEvent item, std::string_view digest) :
            event(std::move(item)), session(digest), due(Clock::now() + delayed_kick_wait),
            due_at(bans::Directory::now() + delayed_kick_wait.count()) {}
        Job(Job&&) noexcept = default;
        Job& operator=(Job&&) = delete;
        ~Job() { OPENSSL_cleanse(session.data(),session.size()); }
    };
public:
    DelayedKicks(database::Options options, LiveModerator live)
        : worker_([this,options=std::move(options),live=std::move(live)](std::stop_token stop) mutable {
            options.shutdown = stop;
            while (!stop.stop_requested()) {
                auto job = next(stop);
                if (stop.stop_requested()) { break; }
                settle_one(options);
                if (!job) {
                    // Pending work uses the steady clock. GCC 11's ThreadSanitizer
                    // misses the mutex release in the corresponding timed wait.
                    std::this_thread::sleep_for(std::chrono::milliseconds(200));
                    continue;
                }
                try {
                    std::optional<database::Connection> connection;
                    std::optional<admin::VerifiedKickActor> verifier;
                    std::string_view refusal = "unavailable";
                    try {
                        connection.emplace(options);
                        const auto actor = stage4_actor(*connection,job->session,stage4_now());
                        if (actor.account.id != job->event.actor) { throw HttpError{403,"forbidden"}; }
                        verifier = authorized(*connection,actor);
                    } catch (const HttpError& error) {
                        if (error.status == 401 || error.status == 403) { refusal = "stale"; }
                    } catch (const database::Error&) {}
                    if (!verifier) {
                        // Preflight failed before the reactor could change the session.
                        if (connection) { record_result(*connection, job->event.id, job->event.actor, refusal); }
                        else { remember(job->event.id, job->event.actor, refusal, bans::Directory::now()); }
                        continue;
                    }
                    const auto [event,saved] = execute(*connection,*verifier,live,std::move(job->event));
                    if (!saved) { remember(event); }
                } catch (...) {}
            }
        }) {}
    ~DelayedKicks() {
        worker_.request_stop();
        // Pair the shutdown notification with the mutex used by the wait predicate.
        std::lock_guard lock(mutex_);
        changed_.notify_one();
    }

    void remember(const audit::KickEvent& event) {
        remember(event.id, event.actor, event.result, bans::Directory::now());
    }
    void record_result(database::Connection& connection, std::uint64_t id, std::uint64_t actor, std::string_view result) {
        const auto at = bans::Directory::now();
        try {
            audit::Repository(connection).finish_kick(id, actor, result, at);
        } catch (...) {
            remember(id, actor, result, at);
            throw HttpError{503,"outcome_unknown"};
        }
    }
    std::optional<bans::Timestamp> put(audit::KickEvent event, std::string_view digest) {
        std::lock_guard lock(mutex_);
        if (queue_.size() == 16 || std::ranges::any_of(queue_,[&](const auto& job) {
            return job.second.event.actor == event.actor;
        })) { return {}; }
        const auto id = event.id;
        const auto queued = queue_.try_emplace(id, std::move(event), digest).first;
        changed_.notify_one();
        return queued->second.due_at;
    }
    bool cancel(std::uint64_t id, std::uint64_t actor) {
        std::lock_guard lock(mutex_);
        const auto found = queue_.find(id);
        if (found == queue_.end() || found->second.event.actor != actor) { return false; }
        queue_.erase(found);
        return true;
    }
    [[nodiscard]] std::optional<bans::Timestamp> due_at(std::uint64_t id) {
        std::lock_guard lock(mutex_);
        const auto queued = queue_.find(id);
        return queued == queue_.end() ? std::nullopt : std::optional{queued->second.due_at};
    }
private:
    void remember(std::uint64_t id, std::uint64_t actor, std::string_view result, bans::Timestamp at) {
        std::lock_guard lock(mutex_);
        if (settlements_.size() < 64) {
            settlements_.push_back({id, actor, std::string(result), at});
            changed_.notify_one();
        }
    }
    void settle_one(const database::Options& options) {
        std::optional<Settlement> pending;
        {
            std::lock_guard lock(mutex_);
            if (settlements_.empty() || retry_at_ > Clock::now()) { return; }
            pending = std::move(settlements_.front());
            settlements_.pop_front();
        }
        try {
            database::Connection connection(options);
            audit::Repository audit(connection);
            const auto prior = audit.kick(pending->id);
            if (prior && prior->actor == pending->actor && prior->outcome == "started") {
                audit.finish_kick(pending->id,pending->actor,pending->result,pending->at);
            }
        } catch (...) {
            std::lock_guard lock(mutex_);
            if (settlements_.size() < 64) { settlements_.push_back(std::move(*pending)); }
            retry_at_ = Clock::now()+std::chrono::seconds(1);
        }
    }
    std::optional<Job> next(std::stop_token stop) {
        std::unique_lock lock(mutex_);
        changed_.wait(lock, [&] {
            return stop.stop_requested() || !queue_.empty() || !settlements_.empty();
        });
        if (stop.stop_requested()) { return {}; }
        const auto now = Clock::now();
        const auto found = std::ranges::find_if(queue_,[&](const auto& job) { return job.second.due <= now; });
        if (found == queue_.end()) { return {}; }
        auto job = std::move(found->second);
        queue_.erase(found);
        return job;
    }
    std::mutex mutex_;
    std::condition_variable changed_;
    std::map<std::uint64_t,Job> queue_;
    std::deque<Settlement> settlements_;
    Clock::time_point retry_at_{};
    std::jthread worker_;
};

std::string batch_id(std::string_view group, std::uint64_t target) {
    const auto input = std::string(group) + ':' + std::to_string(target);
    std::array<unsigned char,32> bytes{};
    unsigned size{};
    if (EVP_Digest(input.data(),input.size(),bytes.data(),&size,EVP_sha256(),nullptr) != 1 || size != bytes.size()) {
        throw HttpError{503,"unavailable"};
    }
    std::string result;
    constexpr char hex[] = "0123456789abcdef";
    for (std::size_t i=0;i<16;++i) {
        if (i==4 || i==6 || i==8 || i==10) { result += '-'; }
        result += hex[bytes[i]>>4]; result += hex[bytes[i]&15];
    }
    return result;
}
std::string bind_batch(std::string_view group, const std::vector<std::uint64_t>& sessions) {
    std::string targets;
    for (const auto session : sessions) { targets += ":" + std::to_string(session); }
    return std::string(group) + ":" + batch_id(targets,sessions.size());
}
