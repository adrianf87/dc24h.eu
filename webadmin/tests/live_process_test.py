"""Isolated real C++ + Vite + Chromium integration; no host configuration/secrets."""
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import selectors
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest

binary = str(Path(sys.argv[1]).resolve())
root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root.parent / 'tests'))
from adc_login_process_tests import Peer

class UnixHttp(http.client.HTTPConnection):
    def __init__(self, endpoint):
        super().__init__('localhost', timeout=1)
        self.endpoint = endpoint

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(self.timeout)
        self.sock.connect(str(self.endpoint))


def json_get(client, path, headers=None):
    try:
        client.request('GET', path, headers=headers or {})
        response = client.getresponse()
        return response.status, json.loads(response.read(16_384))
    finally:
        client.close()


def wait_for(process, probe, label, diagnose):
    deadline = time.monotonic() + 30
    while process.poll() is None and time.monotonic() < deadline:
        try:
            value = probe()
            if value:
                return value
        except (OSError, ValueError, http.client.HTTPException):
            pass
        time.sleep(0.1)
    raise AssertionError(label + ' failed to become ready: ' + diagnose())


with tempfile.TemporaryDirectory(prefix='dc24h-web-live-') as temp:
    folder = Path(temp)
    token = secrets.token_hex(32)
    credential = folder / 'admin.token'
    credential.write_text(token + '\n'); credential.chmod(0o600)
    endpoint = folder / 'admin.sock'
    config = folder / 'hub.ini'
    config.write_text('[network]\nlisten=127.0.0.1:0\n[chat]\nmax_text_bytes=64\n[api]\nenabled=on\nsocket=admin.sock\ntoken_file=admin.token\n')
    config.write_text(config.read_text() + '[database]\nenabled=off\ntimeout=8\nread_timeout=2\nwrite_timeout=9\n')
    config.write_text(config.read_text() + '[transfers]\nallowed_protocols=ADC/1.0,ADCS/1.0,Future"\\Protocol/1.0\nrequest_rate=9\n')
    native_log = folder / 'hub.log'
    with native_log.open('wb') as output:
        server = subprocess.Popen([binary, '--config', str(config)], stdout=output, stderr=output)
    vite = None
    live = None
    peers = []
    try:
        def diagnostics(path):
            return path.read_text(errors='replace').replace(token, '[redacted]')[-2000:]

        def native_ready():
            listener = re.search(rb'Network listening on 127\.0\.0\.1:(\d+)', native_log.read_bytes())
            if listener and json_get(UnixHttp(endpoint), '/api/v1/health',
                                     {'Authorization': 'Bearer ' + token}) == (200, {'status': 'ok'}):
                return int(listener[1])

        port = wait_for(server, native_ready, 'C++ health API and ADC listener', lambda: diagnostics(native_log))
        case = unittest.TestCase()
        for index in range(2):
            peer = Peer(case, socket.create_connection(('127.0.0.1', port), timeout=3))
            peers.append(peer)
            peer.login(f'WebChatSecretUser{index}'.encode(), index + 1)
            for earlier in peers[:-1]:
                case.assertTrue(earlier.line().startswith(b'BINF ' + peer.sid + b' '))
        source, target = peers
        for kind in (b'BMSG', b'DMSG', b'EMSG'):
            frame = kind + b' ' + source.sid + (b' ' + target.sid if kind != b'BMSG' else b'') + b' WebChatSecretBody'
            source.send(frame)
            for recipient in (peers if kind != b'DMSG' else [target]):
                case.assertEqual(recipient.line(), frame)
        source.send(b'DMSG ' + source.sid + b' ZZZZ WebChatSecretMissing')
        case.assertTrue(source.line().startswith(b'ISTA 140 '))
        source.send(b'BMSG ' + source.sid + b' ' + b'WebChatSecret' * 8)
        case.assertTrue(source.line().startswith(b'ISTA 100 '))
        update = b'BINF ' + source.sid + b' SUTCP4'
        source.send(update)
        for peer in peers: case.assertEqual(peer.line(), update)
        offer = b'ECTM ' + source.sid + b' ' + target.sid + b' ADC/1.0 01515 WebTransferSecretToken'
        source.send(offer)
        for peer in peers: case.assertEqual(peer.line(), offer)
        reverse = b'DRCM ' + target.sid + b' ' + source.sid + b' ADCS/1.0 WebTransferSecretToken'
        target.send(reverse); case.assertEqual(source.line(), reverse)
        failure = b'DSTA ' + target.sid + b' ' + source.sid + b' 142 WebTransferSecretFailure PRADC/1.0 TOWebTransferSecretToken'
        target.send(failure); case.assertEqual(source.line(), failure)
        query = b'DSCH ' + source.sid + b' ' + target.sid + b' ANWebSearchSecret TOWebSearchSecretToken'
        source.send(query); case.assertEqual(target.line(), query)
        result = b'DRES ' + target.sid + b' ' + source.sid + b' FN/WebSearchSecret SI0 TR' + b'A'*39 + b' TOWebSearchSecretToken'
        target.send(result); case.assertEqual(source.line(), result)
        source.send(b'BMSG ' + source.sid + b' +kick\\sWebChatSecretUser1\\sPrivateKickReason')
        case.assertTrue(source.line().startswith(b'ISTA 125 Kick\\sdenied'))
        vite_log = folder / 'vite.log'
        with vite_log.open('wb') as output:
            vite = subprocess.Popen(['node', 'tests/test-vite.mjs'], cwd=root,
                env={**os.environ, 'DC24H_API_SOCKET': str(endpoint), 'DC24H_API_TOKEN_FILE': str(credential)},
                stdout=output, stderr=output)

        def vite_ready():
            listener = re.search(rb'WebAdmin test server ready http://127\.0\.0\.1:(\d+)', vite_log.read_bytes())
            if not listener:
                return None
            candidate = int(listener[1])
            health = json_get(http.client.HTTPConnection('127.0.0.1', candidate, timeout=1), '/admin-api/v1/health')
            if health == (200, {'status': 'ok'}):
                return candidate

        webport = wait_for(vite, vite_ready, 'Vite adapter health API', lambda: diagnostics(vite_log))
        live = subprocess.Popen(['node', 'tests/live-panel.mjs', 'http://127.0.0.1:' + str(webport) + '/', str(credential)], cwd=root,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)
        live.stdin.write(token + '\n'); live.stdin.close(); live.stdin = None
        with selectors.DefaultSelector() as ready:
            ready.register(live.stdout, selectors.EVENT_READ)
            assert ready.select(45), 'Browser baseline timed out'
            marker = live.stdout.readline().strip()
            if marker != 'SEARCH_MONITOR_READY':
                live_out, live_err = live.communicate(timeout=10)
                raise AssertionError('Browser did not establish its search baseline: ' + live_err.replace(token, '[redacted]'))
        for index in range(2):
            window = b'WebSearchSecretToken' + str(index).encode()
            query = b'DSCH ' + source.sid + b' ' + target.sid + b' ANWebSearchSecret TO' + window
            source.send(query); case.assertEqual(target.line(), query)
            result = b'DRES ' + target.sid + b' ' + source.sid + b' FN/WebSearchSecret SI0 TR' + b'A'*39 + b' TO' + window
            target.send(result); case.assertEqual(source.line(), result)
            # New traffic after the browser baseline must produce observed
            # transfer rates through the real C++ API, not mocked JSON.
            source.send(offer)
            for peer in peers: case.assertEqual(peer.line(), offer)
            target.send(reverse); case.assertEqual(source.line(), reverse)
        live_out, live_err = live.communicate(timeout=40)
        assert live.returncode == 0, live_err.replace(token, '[redacted]')
        print(live_out.strip().replace(token, '[redacted]'))
        server.send_signal(signal.SIGTERM)
        server.wait(timeout=10)
        log = native_log.read_bytes() + vite_log.read_bytes()
        assert server.returncode == 0 and not endpoint.exists(), 'C++/API shutdown failed'
        assert token.encode() not in log, 'Credential leaked in C++ output'
        assert b'WebSearchSecret' not in log, 'Search data leaked in C++ output'
        assert b'WebChatSecret' not in log, 'Chat data leaked in C++ output'
        assert b'WebTransferSecret' not in log, 'Transfer data leaked in C++ output'
    finally:
        if live is not None and live.poll() is None:
            os.killpg(live.pid, signal.SIGKILL)
            live.communicate(timeout=5)
        for peer in peers: peer.peer.close()
        if vite is not None:
            vite.terminate()
            try: vite.wait(timeout=3)
            except subprocess.TimeoutExpired: vite.kill(); vite.wait()
        if server.poll() is None: server.kill()
        server.communicate(timeout=3)
