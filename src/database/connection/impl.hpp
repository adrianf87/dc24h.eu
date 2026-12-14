#pragma once

#include "internal.hpp"

namespace dc24h::database {
using namespace connection_detail;

struct Connection::Impl {
    const std::uint64_t owner{thread_identity()};
    const Options options; // Paths/settings only; never cache the application password.
    MYSQL* handle{};
    Clock::time_point deadline{Clock::time_point::max()};
    bool transaction_active{false}, transaction_failed{false};
    std::atomic<bool> retire_requested{false};
    std::atomic<bool> scope_active{false}; // Survives transport retirement until scope cleanup.
    explicit Impl(const Options& settings) : options(settings) {}
    ~Impl() { retire(); }
    void connect();
    void open_transport();
    [[nodiscard]] Session connect_with_name();
    void retire() noexcept;
    void check_owner(Operation operation) const;
    void check(Operation operation, bool allow_failed = false);
    [[noreturn]] void connection_lost(Operation operation, bool started);
    void check_progress(Operation operation, bool started);
    int events(Operation operation, int wanted);
    template<class Ret, class Start, class Resume, class Object, class... Args>
    Ret call(Operation operation, Start start, Resume resume, Object* object, Args... args) {
        check_progress(operation, false);
        Ret result{};
        int wanted = start(&result, object, args...);
        while (wanted != 0) { wanted = resume(&result, object, events(operation, wanted)); }
        return result;
    }
    DeferredShape deferred(std::string_view sql) const noexcept;
    void after(Operation operation);
    void failure(ErrorKind kind) noexcept;
    template<class F> auto run(Operation operation, F&& function) {
        check(operation);
        const detail::OperationBudget budget(*this);
        try { auto result = function(); after(operation); return result; }
        catch (const Error& error) { failure(error.kind()); throw; }
        catch (...) { failure(ErrorKind::statement); throw; }
    }
    void control(std::string_view sql, Operation operation);

    struct Statement {
        Impl& connection;
        MYSQL_STMT* handle{};
        std::vector<MYSQL_BIND> bindings;
        std::vector<unsigned long> lengths;
        std::vector<long long> signed_values;
        std::vector<unsigned long long> unsigned_values;
        char empty{};
        Statement(Impl& state, std::string_view sql, const Parameters& parameters);
        void execute(const Parameters& parameters);
        [[noreturn]] void fail(Operation operation) const;
        void close() noexcept;
        ~Statement();
        Statement(const Statement&) = delete;
        Statement& operator=(const Statement&) = delete;
    };
};

} // namespace dc24h::database
