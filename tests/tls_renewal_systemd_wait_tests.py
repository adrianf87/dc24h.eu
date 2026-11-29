"""Regression tests for transient and persistent timer scheduling gaps."""

import unittest
from unittest import mock

import tls_renewal_systemd_wait as timer_wait


class TimerScheduleReadinessTests(unittest.TestCase):
    def test_waits_for_systemd_to_expose_a_future_elapse(self):
        renewal = mock.Mock()
        renewal.schedule.side_effect = [("active", None), ("active", None), ("active", 1795990000)]
        host = mock.Mock()
        with mock.patch.object(timer_wait.time, "sleep") as pause:
            self.assertEqual(timer_wait.wait_for_next_check(renewal, host, "synthetic.timer"), 1795990000)
        self.assertEqual(pause.call_count, 2)
        host.show.assert_not_called()

    def test_fails_when_no_elapse_is_scheduled(self):
        renewal = mock.Mock()
        renewal.schedule.return_value = ("active", None)
        host = mock.Mock()
        host.show.return_value = {"LoadState": "loaded", "ActiveState": "active",
                                  "UnitFileState": "enabled", "NextElapseUSecRealtime": "n/a"}
        with self.assertRaisesRegex(AssertionError, "Timer did not publish a next check"):
            timer_wait.wait_for_next_check(renewal, host, "synthetic.timer", timeout=0)
        host.show.assert_called_once()


if __name__ == "__main__":
    unittest.main()
