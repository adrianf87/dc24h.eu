"""Deterministic startup and shutdown checks against disposable processes."""
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from adc_login_process_tests import Peer
from api_support import enable_api, fetch_status
from network_process_tests import BINARY, drain_until_eof
from tls_support import credentials, secure_client_context

TEST_HUB = os.path.abspath(sys.argv.pop(1))


def wait_marker(case, stream, marker, timeout=6):
    matches = marker.search if isinstance(marker, re.Pattern) else lambda output: marker in output
    deadline = time.monotonic() + timeout
    output = bytearray()
    with selectors.DefaultSelector() as selector:
        selector.register(stream, selectors.EVENT_READ)
        while not matches(output):
            remaining = deadline - time.monotonic()
            case.assertTrue(remaining > 0 and selector.select(remaining), output)
            chunk = os.read(stream.fileno(), 8192)
            case.assertTrue(chunk, output)
            output.extend(chunk)
    return bytes(output)


class ShutdownTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix='dc24h-stop-')
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.ini = self.folder / 'hub.ini'
        self.ini.write_text('[network]\nlisten=127.0.0.1:0\n', encoding='utf-8')

    def start(self, phase=None, **kwargs):
        env = os.environ.copy()
        env.pop('DC24H_TEST_PAUSE', None)
        if phase:
            env['DC24H_TEST_PAUSE'] = phase
        env.update(kwargs.pop('env', {}))
        arguments = {'stdin': subprocess.PIPE, 'stdout': subprocess.PIPE, 'stderr': subprocess.PIPE, 'bufsize': 0}
        arguments.update(kwargs)
        child = subprocess.Popen([TEST_HUB if phase else BINARY, '--config', str(self.ini)], env=env, **arguments)
        self.addCleanup(self.cleanup, child)
        return child

    @staticmethod
    def cleanup(child):
        if child.poll() is None:
            child.kill()
        child.communicate(timeout=3)

    def tls(self):
        if shutil.which('openssl') is None:
            self.skipTest('openssl CLI unavailable')
        certificate, key = credentials(self.folder)
        self.ini.write_text(self.ini.read_text() + 'adcs_listen=127.0.0.1:0\n' +
                            f'[tls]\ncertificate={certificate}\nprivate_key={key}\n', encoding='utf-8')
        return certificate

    def request(self, endpoint, token, method, path, body=b''):
        with socket.socket(socket.AF_UNIX) as peer:
            peer.settimeout(3)
            peer.connect(str(endpoint))
            peer.sendall((f'{method} {path} HTTP/1.1\r\nHost: local\r\nAuthorization: Bearer {token}\r\n' +
                          f'Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {len(body)}\r\n\r\n').encode() + body)
            headers, payload = drain_until_eof(peer).split(b'\r\n\r\n', 1)
            return int(headers.split()[1]), json.loads(payload)

    def listener(self, child, transport):
        marker = re.compile(transport + rb' listening on 127\.0\.0\.1:(\d+)\n')
        log = wait_marker(self, child.stderr, marker)
        return '127.0.0.1', int(marker.search(log)[1])

    def test_ini_directory_replacement_cannot_change_the_base_directory(self):
        original = self.folder / 'source'
        original.mkdir()
        self.ini = self.ini.rename(original / self.ini.name)
        child = self.start('ini_directory')
        wait_marker(self, child.stdout, b'ini_directory\n')
        original.rename(self.folder / 'moved')
        original.mkdir()
        self.ini.write_text('[logging]\nfile=unexpected.log\n', encoding='utf-8')
        _, stderr = child.communicate(input=b'x', timeout=4)
        self.assertEqual(child.returncode, 2, stderr)
        self.assertIn(b'Configuration path changed while reading', stderr)
        self.assertFalse((original / 'unexpected.log').exists())

    def test_internal_fatal_exception_is_redacted_and_localized(self):
        self.tls()
        with self.ini.open('a', encoding='utf-8') as config:
            config.write('[logging]\nlevel=off\n[general]\nlanguage=pl\n')
        diagnostics = self.folder / 'fatal.jsonl'
        child = self.start('fatal', env={'DC24H_CONNECTION_LOG': str(diagnostics)})
        _, stderr = child.communicate(timeout=4)
        self.assertEqual(child.returncode, 1, stderr)
        self.assertEqual(len(stderr.splitlines()), 1)
        self.assertIn('Błąd huba: Nieoczekiwany błąd procesu'.encode(), stderr)
        records = [json.loads(line) for line in diagnostics.read_bytes().splitlines()]
        self.assertEqual(sum(row['event'] == 'hub_failed' for row in records), 1)
        for output in (stderr, diagnostics.read_bytes()):
            self.assertNotIn(b'TEST_PRIVATE_FATAL', output)
            self.assertNotIn(b'UNTRUSTED_LINE', output)
            self.assertNotIn(b'\x1b', output)

    def test_internal_fatal_error_with_blocked_stderr(self):
        self.tls()
        with self.ini.open('a', encoding='utf-8') as config:
            config.write('[logging]\nlevel=off\n')
        for keep_reader in (True, False):
            with self.subTest(full=keep_reader):
                reader, writer = os.pipe()
                try:
                    if keep_reader:
                        os.set_blocking(writer, False)
                        with self.assertRaises(BlockingIOError):
                            while True:
                                os.write(writer, b'x' * 4096)
                        os.set_blocking(writer, True)
                    else:
                        os.close(reader)
                    child = self.start('fatal', stderr=writer)
                    self.assertEqual(child.wait(timeout=4), 1)
                    self.assertTrue(os.get_blocking(writer))
                finally:
                    os.close(writer)
                    if keep_reader:
                        os.close(reader)

    def test_fatal_diagnostic_to_a_regular_stderr_file_is_bounded(self):
        self.tls()
        with self.ini.open('a', encoding='utf-8') as config:
            config.write('[logging]\nlevel=off\n')
        target = self.folder / 'fatal.log'
        with target.open('wb') as stderr:
            child = self.start('fatal', stderr=stderr)
            self.assertEqual(child.wait(timeout=4), 1)
        self.assertIn(b'Hub failure: Unexpected process error', target.read_bytes())
        with target.open('wb') as stderr:
            child = self.start('fatal_blocked_stderr', stderr=stderr)
            self.assertEqual(child.wait(timeout=4), 1)

    def test_sigterm_interrupts_mariadb_handshake(self):
        endpoint = self.folder / 'db.sock'
        password = self.folder / 'db.password'
        password.write_text('fixture-only-password\n', encoding='utf-8')
        password.chmod(0o600)
        self.ini.write_text(self.ini.read_text() + f'[database]\nenabled=on\nsocket={endpoint}\n' +
                            f'password_file={password}\ntimeout=60\n', encoding='utf-8')
        with socket.socket(socket.AF_UNIX) as db:
            db.bind(str(endpoint)); db.listen(1); db.settimeout(5)
            child = self.start()
            with db.accept()[0] as connection:
                # The connector is waiting for its greeting, with a 60 s timeout.
                child.send_signal(signal.SIGTERM)
                _, log = child.communicate(timeout=4)
                connection.settimeout(1)
                self.assertEqual(connection.recv(16), b'')
            self.assertEqual(child.returncode, 0, log)
            self.assertIn(b'Received SIGTERM', log)
            self.assertNotIn(b'Core running', log)

    def test_sigterm_while_api_is_binding_cleans_its_socket(self):
        endpoint, _ = enable_api(self.ini, self.folder)
        child = self.start('api')
        wait_marker(self, child.stdout, b'api\n')
        self.assertTrue(endpoint.is_socket())
        child.send_signal(signal.SIGTERM)
        log = wait_marker(self, child.stderr, b'Received SIGTERM')
        _, tail = child.communicate(input=b'x', timeout=4)
        self.assertEqual(child.returncode, 0, log + tail)
        self.assertFalse(endpoint.exists())
        self.assertNotIn(b'Core running', log + tail)

    def test_api_accept_resource_errors_back_off(self):
        endpoint, token = enable_api(self.ini, self.folder)
        child = self.start('api_resources')
        self.listener(child, b'Network')
        start = time.monotonic()
        counters = fetch_status(endpoint, token)['api_security']
        self.assertGreaterEqual(time.monotonic() - start, 1.4)
        self.assertEqual(counters['accept_resource_pauses'], 4)
        self.assertEqual(counters['worker_failures'], 0)
        child.send_signal(signal.SIGTERM)
        self.assertEqual(child.wait(timeout=4), 0)

    def test_adc_and_adcs_continue_after_repeated_api_worker_failures(self):
        cert = self.tls()
        endpoint, token = enable_api(self.ini, self.folder)
        child = self.start('api_worker')
        both_listeners = re.compile(rb'(?s)(?=.*Network listening on 127\.0\.0\.1:\d+\n)(?=.*ADCS listening on 127\.0\.0\.1:\d+\n)')
        listeners = wait_marker(self, child.stderr, both_listeners)
        addresses = {
            protocol: ('127.0.0.1', int(port)) for protocol, port in
            re.findall(rb'(Network|ADCS) listening on 127\.0\.0\.1:(\d+)\n', listeners)
        }
        for protocol in (b'Network', b'ADCS'):
            with socket.socket(socket.AF_UNIX) as api:
                api.settimeout(3)
                api.connect(str(endpoint))
                try:
                    self.assertEqual(api.recv(1), b'')
                except ConnectionResetError:
                    pass
            with socket.create_connection(addresses[protocol], timeout=3) as raw:
                if protocol == b'ADCS':
                    with secure_client_context(cert).wrap_socket(raw, server_hostname='localhost') as tls:
                        Peer(self, tls).handshake()
                else:
                    Peer(self, raw).handshake()
            wait_marker(self, child.stderr, b'Local API worker recovered')
        status = fetch_status(endpoint, token)
        self.assertTrue(status['server']['core_running'])
        self.assertEqual(status['api_security']['worker_failures'], 2)
        self.assertEqual(status['api_security']['worker_restarts'], 2)
        child.send_signal(signal.SIGTERM)
        self.assertEqual(child.wait(timeout=4), 0)

    def test_api_cleanup_preserves_a_replacement_during_rename(self):
        endpoint, _ = enable_api(self.ini, self.folder)
        child = self.start('api_replacement')
        self.listener(child, b'Network')
        child.send_signal(signal.SIGTERM)
        wait_marker(self, child.stdout, b'api_replacement\n')
        endpoint.rename(self.folder / 'original.sock')
        endpoint.write_text('replacement', encoding='ascii')
        _, stderr = child.communicate(input=b'x', timeout=4)
        self.assertEqual(child.returncode, 0, stderr)
        self.assertEqual(endpoint.read_text(encoding='ascii'), 'replacement')

    def test_sigterm_while_loading_tls_keeps_core_unready(self):
        self.tls()
        endpoint, token = enable_api(self.ini, self.folder)
        child = self.start('tls')
        wait_marker(self, child.stdout, b'tls\n')
        self.assertFalse(fetch_status(endpoint, token)['server']['core_running'])
        self.assertEqual(self.request(endpoint, token, 'GET', '/api/v1/ready')[0], 503)
        child.send_signal(signal.SIGTERM)
        log = wait_marker(self, child.stderr, b'Received SIGTERM')
        _, tail = child.communicate(input=b'x', timeout=4)
        self.assertEqual(child.returncode, 0, log + tail)
        self.assertNotIn(b'listening on 127.0.0.1', log + tail)
        self.assertFalse(endpoint.exists())

    def test_listener_failure_closes_api_admission_before_socket_cleanup(self):
        with socket.socket() as occupied:
            occupied.bind(('127.0.0.1', 0)); occupied.listen()
            with self.ini.open('a', encoding='utf-8') as config:
                config.write(f'listen=127.0.0.1:{occupied.getsockname()[1]}\n')
            endpoint, token = enable_api(self.ini, self.folder)
            child = self.start('bind_failure')
            wait_marker(self, child.stdout, b'listener_cleanup\n')
            self.assertEqual(self.request(endpoint, token, 'GET', '/api/v1/ready')[0], 503)
            self.assertEqual(self.request(endpoint, token, 'POST', '/api/v1/hub/name', b'name=Changed'),
                             (503, {'error': 'shutting_down'}))
            _, log = child.communicate(input=b'x', timeout=4)
            self.assertEqual(child.returncode, 1, log)
            self.assertNotIn(b'Core running', log)
            self.assertFalse(endpoint.exists())

    def test_hard_deadline_reports_the_blocked_module(self):
        self.tls()
        child = self.start('tls')
        wait_marker(self, child.stdout, b'tls\n')
        start = time.monotonic()
        child.send_signal(signal.SIGTERM)
        wait_marker(self, child.stderr, b'Received SIGTERM')
        child.send_signal(signal.SIGINT)
        # Keep the mock TLS call blocked, including while waiting for exit.
        self.assertEqual(child.wait(timeout=17), 1)
        self.assertGreaterEqual(time.monotonic() - start, 11)
        self.assertIn(b'Shutdown deadline exceeded in Network/TLS', child.stderr.read())

    def test_full_log_pipe_and_socket_cannot_hold_up_exit(self):
        for transport in ('pipe', 'socket'):
            with self.subTest(transport=transport):
                if transport == 'pipe':
                    reader, writer = os.pipe()
                    close = lambda: (os.close(reader), os.close(writer))
                else:
                    reader_socket, writer_socket = socket.socketpair()
                    writer = writer_socket.fileno()
                    close = lambda: (reader_socket.close(), writer_socket.close())
                try:
                    os.set_blocking(writer, False)
                    with self.assertRaises(BlockingIOError):
                        while True:
                            os.write(writer, b'x' * 4096)
                    os.set_blocking(writer, True)
                    diagnostics = self.folder / f'{transport}.jsonl'
                    child = self.start(stderr=writer, env={'DC24H_CONNECTION_LOG': str(diagnostics)})
                    deadline = time.monotonic() + 6
                    while not diagnostics.exists() or '"event":"hub_ready"' not in diagnostics.read_text():
                        self.assertIsNone(child.poll())
                        self.assertLess(time.monotonic(), deadline, 'Hub did not reach readiness')
                        time.sleep(0.02)
                    self.assertTrue(os.get_blocking(writer), 'Logger changed the inherited stderr flags')
                    child.send_signal(signal.SIGTERM)
                    self.assertEqual(child.wait(timeout=4), 0)
                finally:
                    close()

    def test_pending_adc_output_drains_before_disconnect(self):
        with self.ini.open('a', encoding='utf-8') as config:
            config.write('[security]\nclose_timeout=10\n')
        for phase, expected in [('adc_output', b'ISUP ADBASE ADTIGR\n'), ('adc_stalled', b'')]:
            with self.subTest(phase=phase):
                child = self.start(phase)
                with socket.create_connection(self.listener(child, b'Network'), timeout=4) as peer:
                    peer.sendall(b'HSUP ADBASE ADTIGR\n')
                    wait_marker(self, child.stdout, b'adc_output\n')
                    child.send_signal(signal.SIGTERM)
                    log = wait_marker(self, child.stderr, b'Received SIGTERM')
                    child.stdin.write(b'x')
                    self.assertEqual(drain_until_eof(peer), expected)
                _, tail = child.communicate(timeout=4)
                self.assertEqual(child.returncode, 0, log + tail)
                if phase == 'adc_stalled':
                    self.assertIn(b'Network drain deadline exceeded', log + tail)

    def test_adcs_close_notify_and_api_write_gate_during_drain(self):
        cert = self.tls()
        with self.ini.open('a', encoding='utf-8') as config:
            config.write('[hub]\nname_file=hub-name.txt\n')
        name = self.folder / 'hub-name.txt'
        name.write_text('Original\n', encoding='utf-8')
        endpoint, token = enable_api(self.ini, self.folder)
        child = self.start('drain')
        raw = socket.create_connection(self.listener(child, b'ADCS'), timeout=3)
        self.addCleanup(raw.close)
        peer = secure_client_context(cert).wrap_socket(raw, server_hostname='localhost', suppress_ragged_eofs=False)
        self.addCleanup(peer.close)
        Peer(self, peer).handshake()
        child.send_signal(signal.SIGTERM)
        wait_marker(self, child.stdout, b'drain\n')
        self.assertEqual(self.request(endpoint, token, 'GET', '/api/v1/ready')[0], 503)
        self.assertEqual(self.request(endpoint, 'invalid', 'POST', '/api/v1/hub/name', b'name=Changed')[0], 401)
        self.assertEqual(self.request(endpoint, token, 'POST', '/api/v1/hub/name', b'name=Changed'),
                         (503, {'error': 'shutting_down'}))
        self.assertEqual(name.read_text(), 'Original\n')
        child.stdin.write(b'x')
        self.assertEqual(peer.recv(10), b'')
        self.assertEqual(child.wait(timeout=4), 0)
        self.assertFalse(endpoint.exists())


if __name__ == '__main__':
    unittest.main()
