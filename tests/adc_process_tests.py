"""Compatibility helpers for process suites migrated to native C++ checks.

The actual ADC process scenarios run via native_process_assertion_tests.
Other existing tests still import the shared counters helper.
"""

from native_process_fixtures.adc_process_tests_fixture import ADC_COUNTERS, counters

__all__ = ["ADC_COUNTERS", "counters"]
