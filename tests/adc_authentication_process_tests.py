"""Compatibility imports for archived Stage I qualification fixtures.

The executable ADC authentication assertions now run in C++20 via
native_process_assertion_tests. The historical qualification runner imports
Client, Hub and Peer from this module, so preserve its import contract.
"""

from native_process_fixtures.adc_authentication_process_tests_fixture import Client, Hub, Peer

__all__ = ["Client", "Hub", "Peer"]
