"""Real network/logging integration without disclosing client ADC contents."""
import re
import json
import os
from unittest.mock import patch
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import pathlib
import time
import unittest

from network_process_tests import BINARY, Hub, drain_until_eof
from adc_process_tests import counters
from adc_login_process_tests import Peer, pair
from api_support import enable_api, fetch_status
from tls_support import credentials, connect_tls, finish_tls, tls_endpoint, assert_fatal_tls_alert_or_eof


class LoggingProcessTests(unittest.TestCase):
    def test_json_hub_activity_and_payload_privacy(self):
        with tempfile.TemporaryDirectory(prefix="dc24h-json-activity-") as directory:
            ini = pathlib.Path(directory) / "hub.ini"
            ini.write_text("[network]\nlisten=127.0.0.1:0\n")
            endpoint, token = enable_api(ini, directory)
            logfile = pathlib.Path(directory) / "connections.jsonl"
            with patch.dict(os.environ, {"DC24H_CONNECTION_LOG": str(logfile)}):
                hub = Hub(self, "--config", str(ini))
            source, target = Peer(self, hub.connect()), Peer(self, hub.connect())
            source.login(b"LogSource", 1, fragmented=True)
            target.login(b"LogTarget", 2)
            self.assertTrue(source.line().startswith(b"BINF " + target.sid + b" "))

            update = b"BINF " + source.sid + ' NIGość" SUTCP4'.encode()
            source.send(update)
            for peer in (source, target):
                self.assertIn('NIGość"'.encode(), peer.line())

            private_message = b"DMSG " + source.sid + b" " + target.sid + b" PRIVATE_CHAT_MARKER"
            source.peer.sendall(private_message[:8])
            source.peer.sendall(private_message[8:] + b"\n")
            self.assertEqual(target.line(), private_message)
            search = b"BSCH " + source.sid + b" ANPRIVATE_SEARCH_MARKER TOPRIVATE_SEARCH_TOKEN"
            source.send(search)
            for peer in (source, target):
                self.assertEqual(peer.line(), search)
            transfer = b"DCTM " + source.sid + b" " + target.sid + b" ADC/1.0 1515 PRIVATE_TRANSFER_TOKEN"
            source.send(transfer)
            self.assertEqual(target.line(), transfer)

            source.peer.sendall(b"\nHMSG PRIVATE_INVALID_MARKER\\q\n")
            source.send(b"BMSG " + source.sid + b" !hubinfo")
            self.assertTrue(source.bot_reply().startswith(b"Hub:"))
            source.send(b"BMSG " + source.sid + b" +kick\\sLogTarget\\sPRIVATE_KICK_REASON")
            self.assertTrue(source.line().startswith(b"ISTA 125 "))
            source.send(b"HSTA 299 PRIVATE_STATUS_MARKER")
            drain_until_eof(source.peer)
            self.assertEqual(target.line(), b"IQUI " + source.sid)

            partial = hub.connect()
            partial.sendall(b"HMSG PRIVATE_TRUNCATED_MARKER")
            partial.shutdown(socket.SHUT_WR)
            drain_until_eof(partial)
            fetch_status(endpoint, token)
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as api:
                api.settimeout(3)
                api.connect(str(endpoint))
                api.sendall((f"GET /missing?secret=PRIVATE_HTTP_VALUE HTTP/1.1\r\nHost: local\r\n"
                             f"Authorization: Bearer {token}\r\n\r\n").encode())
                self.assertTrue(drain_until_eof(api).startswith(b"HTTP/1.1 404 "))
            hub.stop()

            data = logfile.read_text(encoding="utf-8")
            rows = [json.loads(line) for line in data.splitlines()]

            def row(event, **fields):
                matches = [item for item in rows if item["event"] == event and
                           all(item.get(key) == value for key, value in fields.items())]
                self.assertEqual(len(matches), 1, (event, fields, matches))
                return matches[0]

            self.assertEqual(len({(item["pid"], item["run_id"]) for item in rows}), 1)
            row("hub_starting", category="hub")
            row("listener_ready", transport="ADC")
            row("hub_ready")
            row("network_stopped", successful_logins=2, peak_online_users=2, invalid_frames=2)
            row("hub_stopped", outcome="completed")
            source_id = row("login_ready", nickname="LogSource", role="guest")["connection_id"]
            target_id = row("login_ready", nickname="LogTarget", role="guest")["connection_id"]
            row("user_updated", connection_id=source_id, nickname='Gość"')
            row("adc_received", command="MSG", message_type="D", connection_id=source_id, queued=1,
                frame_bytes=len(private_message) + 1, source_sid=source.sid.decode(), target_sid=target.sid.decode(),
                outcome="private_dispatch")
            row("adc_sent", command="MSG", message_type="D", source_sid=source.sid.decode(),
                connection_id=target_id, frame_bytes=len(private_message) + 1)
            row("adc_received", command="SCH", outcome="routed", queued=2)
            row("adc_received", command="CTM", outcome="routed", queued=1)
            row("adc_keepalive", connection_id=source_id, frame_bytes=1)
            row("adc_invalid_frame", connection_id=source_id, reason="invalid_escape")
            row("adc_invalid_frame", reason="truncated_frame", frame_bytes=len(b"HMSG PRIVATE_TRUNCATED_MARKER"))
            row("adc_received", hub_command="!hubinfo", outcome="hub_command")
            row("kick", category="admin", actor_connection_id=source_id, target_connection_id=target_id, outcome="forbidden")
            row("adc_received", command="STA", connection_id=source_id, adc_status_code="299")
            row("peer_status", connection_id=source_id, invalid_frames=1, keepalives=1)
            row("api_request", category="api", operation="status", method="GET", status=200)
            row("api_request", operation="unmatched", status=404)
            self.assertNotIn("PRIVATE_", data)
            self.assertNotIn("PrivateUnknown", data)
            self.assertNotIn(token, data)
            for credential in (*pair(1), *pair(2)):
                self.assertNotIn(credential.decode(), data)

    def test_private_json_connection_lifecycle(self):
        with tempfile.TemporaryDirectory(prefix="dc24h-json-log-") as directory:
            logfile = pathlib.Path(directory) / "connections.jsonl"
            with patch.dict(os.environ, {"DC24H_CONNECTION_LOG": str(logfile)}):
                hub = Hub(self, "--listen", "127.0.0.1:0")
            peer = hub.connect()
            port = peer.getsockname()[1]
            peer.sendall(b"HSUP ADBASE ADTIGR\n")
            with peer.makefile("rb") as wire:
                self.assertTrue(wire.readline().startswith(b"ISUP "))
            hub.stop()
            rows = [json.loads(line) for line in logfile.read_text().splitlines()]
            accepted = next(row for row in rows if row["event"] == "accepted")
            closed = next(row for row in rows if row["event"] == "shutdown")
            self.assertEqual(accepted["connection_id"], closed["connection_id"])
            self.assertEqual(accepted["peer_ip"], "127.0.0.1")
            self.assertEqual(accepted["peer_port"], port)
            self.assertEqual(accepted["transport"], "ADC")
            self.assertEqual(accepted["terminal_cause"], "")
            self.assertGreater(closed["received_bytes"], 0)
            self.assertEqual(closed["terminal_cause"], "shutdown")
            self.assertEqual(logfile.stat().st_mode & 0o777, 0o600)
            self.assertNotIn("HSUP", logfile.read_text())
            self.assertNotIn(b"Connection id=", hub.log)

    def test_stalled_file_writer_keeps_hub_and_json_running(self):
        with tempfile.TemporaryDirectory(prefix="dc24h-stalled-logging-") as directory:
            text = pathlib.Path(directory) / "hub.log"
            diagnostics = pathlib.Path(directory) / "events.jsonl"
            env = dict(os.environ, DC24H_CONNECTION_LOG=str(diagnostics))
            process = subprocess.Popen([BINARY, "--listen", "127.0.0.1:0", "--log-file", str(text),
                                        "--log-connections", "on"], env=env, start_new_session=True,
                                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

            def wait_for(probe):
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    result = probe()
                    if result:
                        return result
                    self.assertIsNone(process.poll())
                    time.sleep(0.01)
                self.fail("Timed out waiting for log output")

            def events():
                if not diagnostics.exists():
                    return []
                return [json.loads(line) for line in diagnostics.read_bytes().splitlines(keepends=True)
                        if line.endswith(b"\n")]

            try:
                ready = wait_for(lambda: text.exists() and
                                 re.search(rb"Network listening on 127\.0\.0\.1:(\d+)", text.read_bytes()))
                wait_for(lambda: any(entry["event"] == "hub_ready" for entry in events()))
                children = pathlib.Path(f"/proc/{process.pid}/task/{process.pid}/children").read_text().split()
                text_writers = [int(pid) for pid in children
                                if os.readlink(f"/proc/{pid}/fd/2") == str(text)]
                self.assertEqual(len(text_writers), 1)
                writer = text_writers[0]
                os.kill(writer, signal.SIGSTOP)
                with socket.create_connection(("127.0.0.1", int(ready.group(1))), timeout=3) as peer:
                    Peer(self, peer).handshake()
                    wait_for(lambda: any(entry["category"] == "connection" and entry["event"] == "accepted"
                                         for entry in events()))
                start = time.monotonic()
                process.send_signal(signal.SIGTERM)
                self.assertEqual(process.wait(timeout=4), 0)
                self.assertLess(time.monotonic() - start, 3)
                shutdown_events = {entry["event"] for entry in events()}
                self.assertTrue({"shutdown_requested", "hub_stopped"} <= shutdown_events)
                deadline = time.monotonic() + 2
                while pathlib.Path(f"/proc/{writer}").exists() and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertFalse(pathlib.Path(f"/proc/{writer}").exists(), "stalled writer survived shutdown")
            finally:
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGKILL)
                process.communicate(timeout=4)

    def test_accept_close_warnings_and_no_payload(self):
        hub = Hub(self, "--listen", "127.0.0.1:0", "--log-connections", "on")
        peer = hub.connect()
        peer.sendall(b"HPAS PRIVATE_HASH_DO_NOT_LOG\nHMSG INVALID\\q\nHSUP ADBASE\n")
        drain_until_eof(peer)
        hub.stop(signal.SIGINT)
        self.assertEqual(counters(self, hub), (2, 0, 1, 0))
        log = bytes(hub.log)
        self.assertIn(b"[INFO] Starting dc24h.eu RC.2 Build 57 (0.9.20-rc.2+build.57)", log)
        self.assertIn(b"Startup settings: adc_listeners=", log)
        self.assertRegex(log, rb"Connection id=\d+ transport=ADC event=accepted")
        self.assertRegex(log, rb"Connection id=\d+ transport=ADC event=login_rejected")
        self.assertIn(b"[WARN] ADC invalid frame rejected; payload omitted", log)
        self.assertNotIn(b"PRIVATE_HASH_DO_NOT_LOG", log)
        self.assertNotIn(b"INVALID", log)

    def test_warning_level_using_direct_process(self):
        with tempfile.TemporaryDirectory(prefix="dc24h-logging-") as directory:
            logfile = pathlib.Path(directory) / "hub.log"
            with socket.socket() as available:
                available.bind(('127.0.0.1', 0))
                port = available.getsockname()[1]
            process = subprocess.Popen([BINARY, "--listen", f"127.0.0.1:{port}",
                                         "--log-level", "warning", "--log-connections", "on",
                                         "--log-file", str(logfile)],
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            self.addCleanup(self.cleanup, process)
            deadline = time.monotonic() + 3
            while True:
                self.assertIsNone(process.poll(), 'Server exited before listening')
                try:
                    peer = socket.create_connection(('127.0.0.1', port), timeout=0.1)
                    break
                except OSError:
                    self.assertLess(time.monotonic(), deadline)
                    time.sleep(0.01)
            with peer:
                peer.settimeout(3)
                peer.sendall(b'HMSG BAD\\q\n')
                peer.shutdown(socket.SHUT_WR)
                drain_until_eof(peer)
            process.terminate()
            stdout, stderr = process.communicate(timeout=3)
            self.assertEqual(process.returncode, 0, stderr)
            self.assertEqual((stdout, stderr), (b'', b''))
            data = logfile.read_bytes()
            self.assertIn(b'[WARN] ADC invalid frame rejected', data)
            self.assertNotIn(b'[INFO]', data)
            self.assertNotIn(b'Connection id=', data)

    def test_rate_limited_warning_categories_are_independent(self):
        hub = Hub(self, '--listen', '127.0.0.1:0', '--max-connections', '1', '--idle-timeout', '1')
        peer = hub.connect()
        peer.settimeout(0.1)
        with self.assertRaises(socket.timeout):
            peer.recv(1)
        for _ in range(5):
            excess = hub.connect()
            self.assertEqual(excess.recv(1), b'')
        peer.sendall(b'HMSG BAD\\q\n' * 32)
        peer.settimeout(3)
        drain_until_eof(peer)
        hub.stop()
        self.assertEqual(counters(self, hub), (0, 0, 32, 0))
        for text in (b'ADC invalid frame rejected', b'Network connection limit reached',
                     b'Network idle connection closed'):
            self.assertEqual(hub.log.count(text), 1, hub.log)
        self.assertNotIn(b'Connection id=', hub.log, 'Per-peer logging must default to off')

    def test_tls_events_bad_handshake_and_timeout(self):
        with tempfile.TemporaryDirectory(prefix='dc24h-log-tls-') as directory:
            cert, key = credentials(directory)
            logfile = pathlib.Path(directory) / 'connections.jsonl'
            with patch.dict(os.environ, {'DC24H_CONNECTION_LOG': str(logfile)}):
                hub = Hub(self, '--listen', '127.0.0.1:0', '--adcs-listen', '127.0.0.1:0',
                          '--tls-cert', cert, '--tls-key', key, '--idle-timeout', '1',
                          '--log-connections', 'on')
            with socket.create_connection(tls_endpoint(hub), timeout=3) as probe:
                probe_port = probe.getsockname()[1]
                probe.shutdown(socket.SHUT_WR)
                self.assertEqual(drain_until_eof(probe), b'')
            with socket.create_connection(tls_endpoint(hub), timeout=3) as bad:
                # The hub rejects the malformed header as soon as it arrives.
                bad.sendall(b'NOT_TLS_SECRET_MARKER\n')
                assert_fatal_tls_alert_or_eof(self, drain_until_eof(bad))
            with socket.create_connection(tls_endpoint(hub), timeout=3) as stalled:
                self.assertEqual(stalled.recv(1), b'')
            with socket.create_connection(tls_endpoint(hub), timeout=3) as incomplete:
                incomplete.sendall(b'\x16\x03')
                self.assertEqual(incomplete.recv(1), b'')
            peer = connect_tls(self, hub, cert, ssl.TLSVersion.TLSv1_3, suppress_ragged_eofs=False)
            peer.sendall(b'HPAS PRIVATE_HASH_DO_NOT_LOG\n')
            self.assertTrue(drain_until_eof(peer).startswith(b'ISTA '))
            with peer.unwrap():
                pass
            healthy = connect_tls(self, hub, cert)
            healthy.sendall(b'\n')
            finish_tls(healthy)
            hub.stop()
            for event in (b'tls_handshake_failed', b'handshake_timeout', b'tls_ready', b'login_rejected', b'tls_closed'):
                self.assertIn(b'event=' + event, hub.log)
            self.assertIn(b'[WARN] ADCS handshake timed out', hub.log)
            self.assertIn(b'[WARN] ADCS handshake failed', hub.log)
            self.assertNotIn(b'NOT_TLS_SECRET_MARKER', hub.log)
            self.assertNotIn(b'PRIVATE_HASH_DO_NOT_LOG', hub.log)
            text = logfile.read_text()
            rows = [json.loads(line) for line in text.splitlines()]
            timeouts = {row['tls_timeout_stage']: row for row in rows if row['event'] == 'handshake_timeout'}
            timeout = timeouts['no_tls_bytes_read']
            incomplete = timeouts['handshake_incomplete']
            peer_closed = next(row for row in rows if row['event'] == 'peer_closed' and row['peer_port'] == probe_port)
            failed = next(row for row in rows if row['event'] == 'tls_handshake_failed')
            ready = next(row for row in rows if row['event'] == 'tls_ready')
            rejected = next(row for row in rows if row['event'] == 'login_rejected')
            self.assertEqual(timeout['transport_received_bytes'], 0)
            self.assertEqual(timeout['terminal_cause'], 'handshake_timeout')
            self.assertFalse(timeout['tls_ready'])
            self.assertFalse(timeout['tls_close_notify_sent'])
            self.assertGreater(incomplete['transport_received_bytes'], 0)
            self.assertFalse(incomplete['tls_ready'])
            self.assertEqual(peer_closed['transport_received_bytes'], 0)
            self.assertEqual(peer_closed['tls_handshake_calls'], 0)
            self.assertEqual(peer_closed['terminal_cause'], 'peer_closed')
            self.assertGreater(failed['transport_received_bytes'], 0)
            self.assertGreater(failed['tls_error'], 0)
            self.assertEqual(failed['tls_error_kind'], 'protocol')
            self.assertEqual(failed['terminal_cause'], 'tls_handshake_failed')
            self.assertTrue(ready['tls_ready'])
            self.assertGreater(ready['transport_received_bytes'], 0)
            self.assertTrue(ready['tls_version'].startswith('TLS'))
            self.assertGreater(rejected['adc_status'], 0)
            self.assertEqual(rejected['terminal_cause'], 'protocol_rejected')
            self.assertTrue(rejected['tls_close_notify_sent'])
            self.assertTrue(rejected['tls_close_notify_received'])
            self.assertTrue(any(row['event'] == 'adc_received' and row.get('command') == 'PAS' and
                                row['transport'] == 'ADCS' for row in rows))
            self.assertTrue(any(row['event'] == 'adc_sent' and row.get('adc_status_code') == f"{rejected['adc_status']:03}" and
                                row['connection_id'] == rejected['connection_id'] for row in rows))
            self.assertNotIn('NOT_TLS_SECRET_MARKER', text)
            self.assertNotIn('PRIVATE_HASH_DO_NOT_LOG', text)
            peer_records = [line for line in hub.log.splitlines() if b'Connection id=' in line]
            for line in peer_records:
                self.assertRegex(line, rb'Connection id=\d+ transport=(ADC|ADCS) event=[a-z_]+$')
                self.assertNotIn(b'127.0.0.1', line)

    def test_adcs_replies_to_client_close_notify_and_releases_login(self):
        with tempfile.TemporaryDirectory(prefix='dc24h-log-tls-close-') as directory:
            cert, key = credentials(directory)
            logfile = pathlib.Path(directory) / 'connections.jsonl'
            with patch.dict(os.environ, {'DC24H_CONNECTION_LOG': str(logfile)}):
                hub = Hub(self, '--listen', '127.0.0.1:0', '--adcs-listen', '127.0.0.1:0',
                          '--tls-cert', cert, '--tls-key', key)
            observer = Peer(self, hub.connect())
            observer.login(b'CloseObserver', 3)
            for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
                with self.subTest(version=version):
                    tls = connect_tls(self, hub, cert, version, suppress_ragged_eofs=False)
                    peer = Peer(self, tls)
                    peer.login(b'ClosePeer', 4)
                    self.assertTrue(observer.line().startswith(b'BINF ' + peer.sid + b' '))
                    tls.unwrap().close()
                    self.assertEqual(observer.line(), b'IQUI ' + peer.sid)
            hub.stop()
            rows = [json.loads(line) for line in logfile.read_text().splitlines()]
            closed = [row for row in rows if row['event'] == 'tls_closed']
            self.assertEqual([row['tls_version'] for row in closed], ['TLSv1.2', 'TLSv1.3'])
            for row in closed:
                self.assertTrue(row['login_ready'])
                self.assertTrue(row['tls_close_notify_sent'])
                self.assertTrue(row['tls_close_notify_received'])
                self.assertEqual(row['terminal_cause'], 'tls_closed')

    def test_error_level_reports_startup_failure(self):
        with tempfile.TemporaryDirectory(prefix='dc24h-log-error-') as directory, socket.socket() as occupied:
            occupied.bind(('127.0.0.1', 0))
            occupied.listen()
            log = pathlib.Path(directory) / 'error.log'
            result = subprocess.run([BINARY, '--listen', f'127.0.0.1:{occupied.getsockname()[1]}',
                                     '--log-level', 'error', '--log-file', str(log)],
                                    capture_output=True, timeout=3)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, b'')
            self.assertEqual(result.stderr.count(b'bind TCP listener'), 1)
            data = log.read_bytes()
            self.assertIn(b'[ERROR]', data)
            self.assertIn(b'bind TCP listener', data)
            self.assertNotIn(b'[INFO]', data)
            self.assertNotIn(b'[WARN]', data)

    def test_fatal_startup_reports_with_logging_off(self):
        with tempfile.TemporaryDirectory(prefix='dc24h-log-off-') as directory, socket.socket() as occupied:
            root = pathlib.Path(directory)
            occupied.bind(('127.0.0.1', 0))
            occupied.listen()
            commands = [
                (['--listen', f'127.0.0.1:{occupied.getsockname()[1]}'], b'bind TCP listener'),
            ]
            cert, key = credentials(root)
            pathlib.Path(cert).write_text('PRIVATE_CERTIFICATE_TEST\n', encoding='utf-8')
            commands.append((['--adcs-listen', '127.0.0.1:0', '--tls-cert', str(cert),
                              '--tls-key', str(key)], b'Cannot load TLS certificate chain'))
            for arguments, reason in commands:
                with self.subTest(reason=reason):
                    result = subprocess.run([BINARY, '--log-level', 'off', *arguments],
                                            capture_output=True, timeout=4)
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertEqual(len(result.stderr.splitlines()), 1, result.stderr)
                    self.assertIn(reason, result.stderr)
                    self.assertNotIn(b'PRIVATE_CERTIFICATE_TEST', result.stderr)

    def test_json_startup_warning_reaches_stderr_at_every_text_level(self):
        with tempfile.TemporaryDirectory(prefix='dc24h-json-sink-') as directory, socket.socket() as occupied:
            root = pathlib.Path(directory)
            backup = root / 'diag.jsonl.1'
            backup.write_bytes(b'KEEP_BACKUP\n')
            backup.chmod(0o644)
            occupied.bind(('127.0.0.1', 0))
            occupied.listen()
            env = dict(os.environ, DC24H_CONNECTION_LOG=str(root / 'diag.jsonl'))
            for level in ('info', 'warning', 'error', 'off'):
                with self.subTest(level=level):
                    result = subprocess.run([BINARY, '--listen', f'127.0.0.1:{occupied.getsockname()[1]}',
                                             '--log-level', level], env=env, capture_output=True, timeout=4)
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertEqual(result.stderr.count(b'Connection JSON sink unavailable at startup'), 1)
                    self.assertNotIn(b'KEEP_BACKUP', result.stderr)
            self.assertEqual(backup.read_bytes(), b'KEEP_BACKUP\n')

    def test_ini_logging_options_and_cli_precedence(self):
        with tempfile.TemporaryDirectory(prefix='dc24h-log-config-') as directory:
            ini = pathlib.Path(directory) / 'hub.ini'
            ini.write_text('[network]\nlisten=127.0.0.1:0\n'
                           '[logging]\nlevel=warning\nconnections=off\n', encoding='utf-8')
            hub = Hub(self, '--config', str(ini), '--log-level', 'info', '--log-connections', 'on')
            peer = hub.connect()
            peer.shutdown(socket.SHUT_WR)
            drain_until_eof(peer)
            hub.stop()
            self.assertIn(b'event=accepted', hub.log)
            self.assertIn(b'event=peer_closed', hub.log)
            self.assertIn(b'Startup settings: adc_listeners=1 adcs_listeners=0', hub.log)
            self.assertIn(b'connection_logging=on', hub.log)
            ini.write_text('[logging]\nconnections=SECRET_VALUE\n', encoding='utf-8')
            result = subprocess.run([BINARY, '--config', str(ini), '--check-config'],
                                    capture_output=True, timeout=3)
            self.assertEqual(result.returncode, 2)
            self.assertNotIn(b'SECRET_VALUE', result.stderr)

    def test_private_log_and_security_record(self):
        with tempfile.TemporaryDirectory(prefix='dc24h-log-private-') as directory:
            blocked = pathlib.Path(directory) / 'open.log'
            blocked.write_bytes(b'earlier\n')
            blocked.chmod(0o644)
            refused = subprocess.run([BINARY, '--listen', '127.0.0.1:0', '--log-file', str(blocked)],
                                     capture_output=True, timeout=3)
            self.assertEqual(refused.returncode, 1, refused.stderr)
            self.assertIn(b'Configured log file must be private', refused.stderr)
            self.assertNotIn(b'earlier', refused.stderr)
            self.assertEqual(blocked.read_bytes(), b'earlier\n')
            self.assertEqual(blocked.stat().st_mode & 0o777, 0o644)

            logfile = pathlib.Path(directory) / 'hub.log'
            logfile.write_bytes(b'kept\n')
            logfile.chmod(0o600)
            with socket.socket() as available:
                available.bind(('127.0.0.1', 0))
                port = available.getsockname()[1]
            process = subprocess.Popen(
                [BINARY, '--listen', f'127.0.0.1:{port}', '--partial-frame-timeout', '1',
                 '--log-file', str(logfile)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            self.addCleanup(self.cleanup, process)
            deadline = time.monotonic() + 3
            while True:
                self.assertIsNone(process.poll(), logfile.read_bytes())
                try:
                    peer = socket.create_connection(('127.0.0.1', port), timeout=0.1)
                    break
                except OSError:
                    self.assertLess(time.monotonic(), deadline)
                    time.sleep(0.01)
            with peer:
                peer.settimeout(3)
                peer.sendall(b'HMSG PRIVATE_PARTIAL_DO_NOT_LOG')
                drain_until_eof(peer)
            process.terminate()
            stdout, stderr = process.communicate(timeout=3)
            self.assertEqual(process.returncode, 0, stderr)
            self.assertEqual((stdout, stderr), (b'', b''))
            data = logfile.read_bytes()
            self.assertTrue(data.startswith(b'kept\n'), data)
            self.assertIn(b'[INFO] Starting dc24h.eu RC.2 Build 57 (0.9.20-rc.2+build.57)', data)
            self.assertIn(b'[WARN] Security record=partial_frame_timeout', data)
            self.assertNotIn(b'Connection id=', data)
            self.assertNotIn(b'PRIVATE_PARTIAL_DO_NOT_LOG', data)
            self.assertEqual(logfile.stat().st_mode & 0o777, 0o600)

    def test_invalid_log_configuration_values(self):
        for value in ("TRACE", "debug", "", "INVALID"):
            with self.subTest(value=value):
                result = subprocess.run([BINARY, "--log-level", value], capture_output=True, timeout=3)
                self.assertEqual(result.returncode, 2, result.stderr)
        for value in ("yes", "true", "1", ""):
            with self.subTest(value=value):
                result = subprocess.run([BINARY, "--log-connections", value],
                                        capture_output=True, timeout=3)
                self.assertEqual(result.returncode, 2, result.stderr)

    @staticmethod
    def cleanup(process):
        if process.poll() is None:
            process.kill()
        process.communicate()

if __name__ == "__main__":
    unittest.main()
