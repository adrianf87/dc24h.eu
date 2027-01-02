#include "dc24h/core/server.hpp"
#include "dc24h/logging/logger.hpp"
#include "dc24h/network/tcp_server.hpp"

#include <stdexcept>

namespace dc24h::core {

Server::Server(logging::Logger& logger, network::TcpServer* network) noexcept
    : logger_(logger), network_(network) {}

void Server::mark_running() noexcept {
    state_ = State::running;
    reached_running_ = true;
    wakeup_.notify_all();
    logger_.info("Core running");
}

void Server::run(const std::function<void()>& stopping) {
    std::unique_lock lock(mutex_);
    if (run_started_) {
        throw std::logic_error("Server::run() may only be called once");
    }
    run_started_ = true;
    if (!stop_requested_) {
        if (network_ != nullptr) {
            state_ = State::starting;
            lock.unlock();
            try {
                network_->run([this] {
                    const std::lock_guard guard(mutex_);
                    if (!stop_requested_) { mark_running(); }
                }, [this, &stopping] {
                    if (stopping) { stopping(); }
                    const std::lock_guard guard(mutex_);
                    state_ = State::draining;
                    logger_.info("Core stopping");
                });
            } catch (...) {
                // Transport RAII has already closed partial startup and client resources.
                lock.lock();
                state_ = State::stopped;
                wakeup_.notify_all();
                logger_.error("Core stopped after Network failure");
                throw;
            }
            lock.lock();
        } else {
            mark_running();
            wakeup_.wait(lock, [this] { return stop_requested_; });
        }
    }

    if (state_ != State::draining) {
        state_ = State::stopping;
        logger_.info("Core stopping");
    }
    // The Network run loop has released its sockets before reaching this point.
    state_ = State::stopped;
    wakeup_.notify_all();
    logger_.info("Core stopped");
}

void Server::request_stop() {
    {
        const std::lock_guard lock(mutex_);
        stop_requested_ = true;
        if (state_ != State::stopped && state_ != State::draining) {
            state_ = State::stopping;
        }
    }
    if (network_ != nullptr) { network_->request_stop(); }
    wakeup_.notify_all();
}

bool Server::wait_until_started() {
    std::unique_lock lock(mutex_);
    wakeup_.wait(lock, [this] { return reached_running_ || stop_requested_ || state_ == State::stopped; });
    return reached_running_;
}

State Server::state() const {
    const std::lock_guard lock(mutex_);
    return state_;
}

} // namespace dc24h::core
