"""Compatibility imports for the shared ADC socket fixture helpers.

The nine process assertions moved to native_process_assertion_tests.cpp.
Legacy Python process fixtures still use Peer/pair to construct ADC sessions.
The underlying wire fixtures continue to identify the hub as dc24h.eu.
"""
from native_process_fixtures.adc_login_process_tests_fixture import Peer, pair, HUB_WELCOME

__all__ = ["Peer", "pair", "HUB_WELCOME"]
