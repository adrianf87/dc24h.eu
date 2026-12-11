"""ADCS integration using actual TLS sockets and disposable credentials."""
import errno
import pathlib
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from network_process_tests import BINARY, Hub, drain_until_eof
from adc_login_process_tests import Peer
from adc_process_tests import counters
from ipv6_loopback_support import ipv6_loopback_available
from tls_support import credentials, connect_tls, tls_endpoint, finish_tls, TLS_READY

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / 'scripts'))
import install_dc24h as installer
from dc24h_web_install import check_bindings


class AdcsProcessTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix='dc24h-adcs-')
        self.addCleanup(self.directory.cleanup)
        self.cert, self.key = credentials(self.directory.name)

    def hub(self, *extra):
        return Hub(self, '--listen', '127.0.0.1:0', '--adcs-listen', '127.0.0.1:0',
                   '--tls-cert', self.cert, '--tls-key', self.key,
                   *extra, listeners=1)

    def tls_endpoint(self, hub):
        return tls_endpoint(hub)

    def connect_tls(self, hub, version=None):
        return connect_tls(self, hub, self.cert, version, suppress_ragged_eofs=False)

    def test_browser_upgrade_can_rebind_after_stopping_live_adcs_sessions(self):
        address = '127.0.0.1'

        def start(port):
            return Hub(self, '--listen', 'none', '--adcs-listen', f'{address}:{port}',
                       '--tls-cert', self.cert, '--tls-key', self.key, ready_pattern=TLS_READY)

        running = start(0)
        port = self.tls_endpoint(running)[1]
        first, second = [Peer(self, connect_tls(self, running, self.cert, suppress_ragged_eofs=False)) for _ in range(2)]
        first.login(b'UpgradeFirst', 48)
        second.login(b'UpgradeSecond', 49)
        self.assertTrue(first.line().startswith(b'BINF ' + second.sid + b' '))

        web = installer.Endpoint('localhost', address, address, '443', self.cert, self.key)
        hub = installer.HubEndpoint('localhost', address, address, str(port), self.cert, self.key, 'none')
        with patch.object(installer, 'assigned_ipv4_addresses', return_value=[address]):
            with self.assertRaises(installer.InstallationError):
                check_bindings(installer, web, hub, 'https')
            running.stop()
            for client in (first, second):
                self.assertEqual(client.peer.recv(1), b'')
                client.peer.close()
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as old_probe:
                with self.assertRaises(OSError) as caught:
                    old_probe.bind((address, port))
                self.assertEqual(caught.exception.errno, errno.EADDRINUSE)
            check_bindings(installer, web, hub, 'https')

        upgraded = start(port)
        Peer(self, self.connect_tls(upgraded)).login(b'UpgradeReconnected', 50)
        upgraded.stop()

    def test_tls12_or_later_and_adc_parser(self):
        hub = self.hub()
        peer = self.connect_tls(hub)
        self.assertIn(peer.version(), ('TLSv1.2', 'TLSv1.3'))
        peer.sendall('HSUP ADBASE\nBMSG ABC2 Cześć\\s😀\n'.encode())
        finish_tls(peer)
        hub.stop()
        self.assertEqual(counters(self, hub), (2, 0, 0, 0))
        self.assertIn(b'ADCS stopped; handshakes=1', hub.log)

    def test_reference_client_checks_dns_or_ip_san_by_requested_identity(self):
        """CA/hostname verification differs from explicit ADC KEYP pinning.

        A trusted leaf with DNS:localhost only is valid for a localhost URL,
        never for a literal 127.0.0.1 URL in a strict reference TLS client.
        ncdc's separately supplied ?kp=SHA256 pin is a different trust mode.
        """
        dns_only = pathlib.Path(self.directory.name) / 'dns-only'
        dns_only.mkdir()
        cert, key = credentials(dns_only, subject_alt_names='DNS:localhost')
        hub = Hub(self, '--adcs-listen', '127.0.0.1:0', '--tls-cert', cert,
                  '--tls-key', key, ready_pattern=TLS_READY)
        context = ssl.create_default_context(cafile=cert)
        endpoint = tls_endpoint(hub)
        with socket.create_connection(endpoint, timeout=3) as raw:
            with self.assertRaises(ssl.SSLCertVerificationError):
                context.wrap_socket(raw, server_hostname='127.0.0.1')
        with socket.create_connection(endpoint, timeout=3) as raw:
            with context.wrap_socket(raw, server_hostname='localhost') as peer:
                self.assertIn(peer.version(), ('TLSv1.2', 'TLSv1.3'))
                peer.sendall(b'HSUP ADBASE\n')
        hub.stop()

    def test_base_argument_syntax_recovers_inside_tls(self):
        hub = self.hub()
        peer = self.connect_tls(hub)
        wire = b'ISID ABC0\nHMSG hi lowerPRIVATETLS\nHSUP ADBASE ADTIGR\nBINF ABC2 NIJoanna DE\n'
        for offset in range(0, len(wire), 3):
            peer.sendall(wire[offset:offset + 3])
        finish_tls(peer)
        hub.stop()
        self.assertEqual(counters(self, hub), (2, 0, 2, 0))
        self.assertNotIn(b'PRIVATETLS', hub.log)

    def test_mixed_listeners_and_bad_handshakes(self):
        hub = self.hub()
        with socket.create_connection(self.tls_endpoint(hub), timeout=3) as invalid:
            invalid.sendall(b'NOT TLS\n')
            invalid.settimeout(3)
            try:
                invalid.recv(1024)
            except ConnectionResetError:
                pass
        with socket.create_connection(hub.endpoints[0], timeout=3) as plain:
            plain.sendall(b'HSUP ADBASE\n')
            plain.shutdown(socket.SHUT_WR)
            drain_until_eof(plain)
        peer = self.connect_tls(hub)
        peer.sendall(b'HSUP ADTIGR\n')
        finish_tls(peer)
        hub.stop(signal.SIGINT)
        self.assertEqual(counters(self, hub)[0], 2)
        self.assertIn(b'ADCS stopped; handshakes=1 incomplete=1', hub.log)

    def test_missing_and_invalid_credentials(self):
        for args in (
            ('--adcs-listen', '127.0.0.1:0'),
            ('--tls-cert', self.cert),
            ('--tls-key', self.key),
        ):
            with self.subTest(args=args):
                result = subprocess.run([BINARY, *args], capture_output=True, timeout=5)
                self.assertEqual(result.returncode, 2, result.stderr)
        result = subprocess.run([BINARY, '--listen', '127.0.0.1:0',
                                 '--adcs-listen', '127.0.0.1:0',
                                 '--tls-cert', self.cert, '--tls-key', self.cert],
                                capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertNotIn(b' listening on ', result.stderr)

    def test_explicit_tls12_and_tls13(self):
        for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
            with self.subTest(version=version):
                hub = self.hub()
                peer = self.connect_tls(hub, version)
                self.assertEqual(peer.version(), 'TLSv1.2' if version == ssl.TLSVersion.TLSv1_2 else 'TLSv1.3')
                peer.sendall(b'HSUP ADBASE\n')
                finish_tls(peer)
                hub.stop()
                self.assertEqual(counters(self, hub), (1, 0, 0, 0))

    def test_tls_only_and_fragmented_frames(self):
        hub = Hub(self, '--adcs-listen', '127.0.0.1:0', '--tls-cert', self.cert,
                  '--tls-key', self.key, ready_pattern=TLS_READY)
        peer = self.connect_tls(hub)
        for byte in b'HSUP ADBASE\n':
            peer.sendall(bytes([byte]))
        finish_tls(peer)
        hub.stop()
        self.assertNotIn(b'Network listening on', hub.log)
        self.assertEqual(counters(self, hub), (1, 0, 0, 0))

    def test_adcs_ipv6_login_and_graceful_close(self):
        if not ipv6_loopback_available():
            self.skipTest('IPv6 loopback unavailable')
        hub = Hub(self, '--listen', 'none', '--adcs-listen', '[::1]:0',
                  '--tls-cert', self.cert, '--tls-key', self.key, ready_pattern=TLS_READY)
        self.assertEqual(tls_endpoint(hub)[0], '::1')
        peer = self.connect_tls(hub, ssl.TLSVersion.TLSv1_3)
        client = Peer(self, peer)
        client.handshake()
        client.send(client.identity(b'IPv6Client', 51).replace(b' I40.0.0.0', b' I6::'))
        self.assertIn(b' I6::1', client.read_roster()[-1])
        client.read_welcome(b'IPv6Client')
        with peer.unwrap():
            pass
        hub.stop()
        self.assertEqual(counters(self, hub), (2, 0, 0, 0))

    def test_stalled_handshake_timeout_and_recovery(self):
        hub = self.hub('--idle-timeout', '1')
        with socket.create_connection(tls_endpoint(hub), timeout=3) as stalled:
            stalled.sendall(b'\x16')  # Incomplete ClientHello must not refresh the deadline.
            self.assertEqual(stalled.recv(1), b'')
        peer = self.connect_tls(hub)
        peer.sendall(b'HSUP ADBASE\n')
        finish_tls(peer)
        hub.stop()
        self.assertIn(b'handshakes=1 incomplete=1', hub.log)
        self.assertEqual(counters(self, hub), (1, 0, 0, 0))

    def test_legacy_tls_rejected_and_next_client_survives(self):
        hub = self.hub()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        context.minimum_version = ssl.TLSVersion.TLSv1
        context.maximum_version = ssl.TLSVersion.TLSv1_1
        context.set_ciphers('ALL:@SECLEVEL=0')
        with socket.create_connection(tls_endpoint(hub), timeout=3) as raw:
            with self.assertRaises(ssl.SSLError):
                context.wrap_socket(raw, server_hostname='localhost')
        peer = self.connect_tls(hub)
        peer.sendall(b'HSUP ADBASE\n')
        finish_tls(peer)
        hub.stop()
        self.assertIn(b'handshakes=1 incomplete=1', hub.log)

    def test_bad_key_mismatch_encryption_and_missing_file_fail_before_ready(self):
        other = pathlib.Path(self.directory.name) / 'other'
        other.mkdir()
        _, other_key = credentials(other)
        encrypted = str(other / 'encrypted.pem')
        subprocess.run(['openssl', 'pkey', '-in', self.key, '-aes-256-cbc',
                        '-passout', 'pass:temporary-test-only', '-out', encrypted],
                       check=True, timeout=5, capture_output=True)
        for key in (other_key, encrypted, str(other / 'missing.pem')):
            with self.subTest(key=key):
                result = subprocess.run([BINARY, '--adcs-listen', '127.0.0.1:0',
                                         '--tls-cert', self.cert, '--tls-key', key],
                                        capture_output=True, timeout=5, stdin=subprocess.DEVNULL)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertNotIn(b' listening on ', result.stderr)
                self.assertNotIn(b'Enter PEM pass phrase', result.stderr)

    def test_resets_during_handshake_do_not_raise_sigpipe(self):
        import struct
        # This test exercises transport cleanup below the handshake quota.
        config = pathlib.Path(self.directory.name) / 'hub.ini'
        config.write_text('[security]\nmax_tls_handshakes_per_ip=64\ntls_start_burst=64\n', encoding='utf-8')
        hub = self.hub('--config', str(config))
        hello = ssl.MemoryBIO()
        context = ssl.create_default_context(cafile=self.cert)
        client = context.wrap_bio(ssl.MemoryBIO(), hello, server_hostname='localhost')
        with self.assertRaises(ssl.SSLWantReadError):
            client.do_handshake()
        wire = hello.read()
        for _ in range(32):
            with socket.create_connection(tls_endpoint(hub), timeout=3) as peer:
                peer.sendall(wire)
                peer.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
        peer = self.connect_tls(hub)
        peer.sendall(b'HSUP ADBASE\n')
        finish_tls(peer)
        hub.stop()
        self.assertEqual(counters(self, hub), (1, 0, 0, 0))

    def test_concurrent_bad_tls_handshakes_leave_restarted_adcs_healthy(self):
        for generation in range(2):
            with self.subTest(generation=generation):
                hub = self.hub()
                endpoint = tls_endpoint(hub)

                def abort_bad_handshake(_):
                    with socket.create_connection(endpoint, timeout=3) as peer:
                        peer.sendall(b'NOT TLS\n')

                with ThreadPoolExecutor(max_workers=8) as pool:
                    list(pool.map(abort_bad_handshake, range(12)))
                peer = self.connect_tls(hub)
                peer.sendall(b'HSUP ADBASE\n')
                finish_tls(peer)
                hub.stop()
                self.assertEqual(counters(self, hub), (1, 0, 0, 0))
                self.assertNotIn(b'event=output_limit', hub.log)

    def test_tls_start_budget_preserves_plain_connections(self):
        config = pathlib.Path(self.directory.name) / 'hub.ini'
        config.write_text('[security]\ntls_starts_per_second=1\ntls_start_burst=1\n', encoding='utf-8')
        hub = self.hub('--config', str(config))
        first = self.connect_tls(hub)
        Peer(self, first).handshake()
        with socket.create_connection(tls_endpoint(hub), timeout=3) as denied:
            self.assertEqual(denied.recv(1), b'')
        Peer(self, hub.connect()).handshake()
        finish_tls(first)
        time.sleep(1.05)
        recovered = self.connect_tls(hub)
        Peer(self, recovered).handshake()
        finish_tls(recovered)
        hub.stop()
        self.assertIn(b'ADCS handshake start rate reached', hub.log)

    def test_simultaneous_large_tls_streams_and_shutdown(self):
        # Exercise buffered TLS scheduling with explicit budgets for this workload.
        config = pathlib.Path(self.directory.name) / 'hub.ini'
        config.write_text('[security]\nmax_frames_per_second=100000\nframe_burst=100000\n'
                          'parser_work_burst=67108864\n', encoding='utf-8')
        hub = self.hub('--config', str(config))
        clients = [Peer(self, self.connect_tls(hub)) for _ in range(12)]
        payload = b'\n' * 60000
        for index, client in enumerate(clients):
            client.login(f'Throughput{index}'.encode(), index + 1)
            client.peer.settimeout(10)

        start = threading.Barrier(len(clients), timeout=5)

        def exchange(client):
            start.wait()
            client.peer.sendall(payload)
            own_info = b'BINF ' + client.sid
            client.send(own_info + b' DEStreamComplete')
            while True:
                reply = client.line()
                if reply.startswith(own_info + b' ') and b'DEStreamComplete' in reply:
                    return

        with ThreadPoolExecutor(max_workers=len(clients)) as pool:
            list(pool.map(exchange, clients))
        stalled = socket.create_connection(tls_endpoint(hub), timeout=3)
        self.addCleanup(stalled.close)
        active = self.connect_tls(hub)
        Peer(self, active).handshake()
        hub.stop()
        self.assertEqual(counters(self, hub), (37, 0, 0, 720000))
        for client in clients:
            while client.peer.recv(8192):
                pass
        self.assertEqual(active.recv(1), b'')
        self.assertEqual(drain_until_eof(stalled), b'')

if __name__ == '__main__':
    unittest.main()
