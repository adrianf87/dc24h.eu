#include "diagnostics.hpp"
#include "dc24h/logging/logger.hpp"
#include "dc24h/platform/windows.hpp"

#include <atomic>
#include <new>
#include <process.h>
#include <utility>

namespace dc24h::windows {
namespace {
using logging::Level;

struct Record {
    Level level;
    std::string_view line;
};

Record record_for(DiagnosticEvent event) noexcept {
    switch (event) {
    case DiagnosticEvent::starting: return {Level::info, "dc24h.eu INFO hub starting\r\n"};
    case DiagnosticEvent::ready: return {Level::info, "dc24h.eu INFO hub ready\r\n"};
    case DiagnosticEvent::stopped: return {Level::info, "dc24h.eu INFO hub stopped\r\n"};
    case DiagnosticEvent::failed: return {Level::error, "dc24h.eu ERROR hub failed\r\n"};
    case DiagnosticEvent::moderation_failure:
        return {Level::warning, "dc24h.eu WARN moderation result unconfirmed. Inspect the audit log.\r\n"};
    }
    return {Level::off, {}};
}

std::atomic_flag writing;
std::atomic<ULONGLONG> moderation_after{};

struct PendingWrite {
    Handle output;
    std::string_view line;
};

unsigned __stdcall write_record(void* context) noexcept {
    {
        const std::unique_ptr<PendingWrite> pending(static_cast<PendingWrite*>(context));
        DWORD written{};
        (void)WriteFile(pending->output.get(), pending->line.data(), static_cast<DWORD>(pending->line.size()), &written, nullptr);
    }
    writing.clear();
    return 0;
}
} // namespace

void diagnostic(Level threshold, DiagnosticEvent event) noexcept {
    const auto record = record_for(event);
    if (record.line.empty() || threshold > record.level) { return; }
    if (event == DiagnosticEvent::moderation_failure) {
        const auto now = GetTickCount64();
        auto allowed_after = moderation_after.load(std::memory_order_relaxed);
        if (now < allowed_after || !moderation_after.compare_exchange_strong(allowed_after, now + 1000, std::memory_order_relaxed)) {
            return;
        }
    }
    const auto stderr_handle = GetStdHandle(STD_ERROR_HANDLE);
    if (!stderr_handle || stderr_handle == INVALID_HANDLE_VALUE || writing.test_and_set()) { return; }

    const auto self = GetCurrentProcess();
    HANDLE duplicate{};
    if (!DuplicateHandle(self, stderr_handle, self, &duplicate, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
        writing.clear();
        return;
    }
    Handle output(duplicate);
    auto* pending = new (std::nothrow) PendingWrite{std::move(output), record.line};
    if (!pending) {
        writing.clear();
        return;
    }
    const Handle thread(reinterpret_cast<HANDLE>(_beginthreadex(nullptr, 0, write_record, pending, 0, nullptr)));
    if (!thread) {
        delete pending;
        writing.clear();
        return;
    }
    // Redirected stderr can block. Bound the caller's wait and try to cancel
    // its write. A pending worker owns the duplicate and prevents new writers.
    if (WaitForSingleObject(thread.get(), 25) == WAIT_TIMEOUT) {
        (void)CancelSynchronousIo(thread.get());
    }
}
} // namespace dc24h::windows
