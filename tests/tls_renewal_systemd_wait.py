"""Bounded readiness check for the isolated systemd TLS timer fixture."""

import time


def wait_for_next_check(renewal, host, timer, timeout=12):
    """Wait for systemd to publish a realtime elapse after enable --now.

    An older systemd may report active/enabled before its next realtime elapse
    becomes available. Keep the due-time requirement: a timer that never
    schedules a future check must fail, with controlled diagnostic fields.
    """
    deadline = time.monotonic() + timeout
    while True:
        schedule, due = renewal.schedule()
        if schedule == "active" and isinstance(due, int):
            return due
        if time.monotonic() >= deadline:
            fields = host.show(timer, "LoadState", "ActiveState", "UnitFileState", "NextElapseUSecRealtime")
            raise AssertionError(f"Timer did not publish a next check: schedule={schedule}, next={due}, fields={fields}")
        time.sleep(0.2)
