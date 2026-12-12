"""Guest login, presence, rejection and resource policy on the actual TCP/TLS hub."""
import base64
import ctypes
import pathlib
import sys
import socket
import ssl
import tempfile
import time
import unittest

from network_process_tests import Hub
from tls_support import credentials, connect_tls, tls_endpoint

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / 'scripts'))
from stage4_perf_probe import process_cpu_seconds, rss_kib

HUB_WELCOME = b'IMSG Welcome\\s<user-login>\\sto\\s<hub-name>'
HUB_SOFTWARE = b'IMSG Software:\\sdc24h.eu\\s0.9.20-rc.2+build.59'


def hub_welcome(nick, hub_name):
    def escape(value):
        return value.replace(b'\\', b'\\\\').replace(b' ', b'\\s')
    return b'IMSG Welcome\\s' + escape(nick) + b'\\sto\\s' + escape(hub_name)


def pair(seed):
    pid = bytes((i + seed) % 256 for i in range(24))
    gcrypt = ctypes.CDLL('libgcrypt.so.20')
    gcrypt.gcry_md_hash_buffer.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
    digest = ctypes.create_string_buffer(24)
    gcrypt.gcry_md_hash_buffer(306, digest, pid, 24)  # TIGER1 / NESSIE ordering
    encode = lambda value: base64.b32encode(value).rstrip(b'=')
    return encode(pid), encode(digest.raw)


class Peer:
    def __init__(self, case, peer):
        self.case, self.peer, self.pending = case, peer, b''

    def line(self):
        while b'\n' not in self.pending:
            chunk = self.peer.recv(4096)
            self.case.assertTrue(chunk, 'Hub closed before a complete reply')
            self.pending += chunk
            self.case.assertLessEqual(len(self.pending), 256 * 1024)
        line, self.pending = self.pending.split(b'\n', 1)
        return line

    def send(self, wire):
        self.peer.sendall(wire + b'\n')

    def handshake(self, fragmented=False):
        wire = b'HSUP ADBASE ADTIGR\n'
        if fragmented:
            for byte in wire:
                self.peer.sendall(bytes([byte]))
        else:
            self.peer.sendall(wire)
        self.case.assertEqual(self.line(), b'ISUP ADBASE ADTIGR')
        line = self.line()
        self.case.assertRegex(line, rb'^ISID [A-Z2-7]{4}$')
        self.sid = line[5:]
        return self.sid

    def identity(self, nick, seed):
        pid, cid = pair(seed)
        return b'BINF ' + self.sid + b' NI' + nick + b' ID' + cid + b' PD' + pid + b' I40.0.0.0 DEHello\\sworld XXPrivateUnknown'

    def read_welcome(self, nick, hub_name=b'dc24h.eu'):
        frames = [self.line() for _ in range(5)]
        self.case.assertEqual(frames[0], hub_welcome(nick, hub_name))
        self.case.assertEqual(frames[1], HUB_SOFTWARE)
        self.case.assertRegex(frames[2], rb'^IMSG Uptime:\\s[0-9]+\\s(?:year|week|day|hour|minute|second)s?')
        self.case.assertRegex(frames[3], rb'^IMSG Users:\\s[1-9][0-9]*$')
        self.case.assertRegex(frames[4], rb'^IMSG Share:\\s[0-9]+(?:\.[0-9]{2})?\\s(?:[KMGTPEZY]i)?B$')
        return frames

    def read_roster(self):
        frames = [self.line()]
        self.case.assertTrue(frames[0].startswith(b'IINF '), frames)
        while not frames[-1].startswith(b'BINF ' + self.sid + b' '):
            frames.append(self.line())
            self.case.assertLess(len(frames), 100)
        bot = frames[-2].split()
        self.case.assertEqual(bot[0], b'BINF')
        self.case.assertIn(b'CT23', bot)
        self.bot_sid = bot[1]
        self.case.assertNotEqual(self.bot_sid, self.sid)
        return frames

    def bot_reply(self, line=None):
        if line is None:
            line = self.line()
        prefix = b'DMSG ' + self.bot_sid + b' ' + self.sid + b' '
        suffix = b' PM' + self.bot_sid
        self.case.assertTrue(line.startswith(prefix) and line.endswith(suffix), line)
        return line[len(prefix):-len(suffix)]

    def login(self, nick, seed, fragmented=False, welcome=HUB_WELCOME, hub_name=b'dc24h.eu', share=None):
        self.handshake(fragmented)
        info = self.identity(nick, seed)
        if share is not None:
            info += f' SS{share}'.encode()
        wire = info + b'\n'
        if fragmented:
            for byte in wire:
                self.peer.sendall(bytes([byte]))
        else:
            self.peer.sendall(wire)
        result = self.read_roster()
        if welcome == HUB_WELCOME:
            result.extend(self.read_welcome(nick, hub_name))
        elif welcome is not None:
            result.append(self.line())
            self.case.assertEqual(result[-1], welcome)
        for line in result:
            self.case.assertNotIn(b' PD', line)
            self.case.assertNotIn(b' XX', line)
        return result


class LoginProcessTests(unittest.TestCase):
    def hub(self, *, idle_timeout=120, max_connections=1024, **settings):
        directory = tempfile.TemporaryDirectory(prefix='dc24h-login-')
        self.addCleanup(directory.cleanup)
        cert, key = credentials(directory.name)
        ini = pathlib.Path(directory.name) / 'hub.ini'
        security = {'max_connections_per_ip': 32, 'max_accepts_per_minute': 256,
                    'max_frames_per_second': 100000, **settings}
        ini.write_text('[network]\nlisten=127.0.0.1:0\nadcs_listen=127.0.0.1:0\n'
                       f'idle_timeout={idle_timeout}\nmax_connections={max_connections}\n'
                       '[tls]\ncertificate=certificate.pem\nprivate_key=private.pem\n'
                       '[security]\n' + ''.join(f'{key}={value}\n' for key, value in security.items()))
        return Hub(self, '--config', str(ini), '--log-connections', 'on'), cert

    def peer(self, hub, cert, encrypted=False):
        return Peer(self, connect_tls(self, hub, cert) if encrypted else hub.connect())

    def test_fragmented_malformed_frames_preserve_login_and_chat(self):
        for version in (None, ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
            with self.subTest(transport=version):
                hub, cert = self.hub()
                receiver = self.peer(hub, cert)
                receiver.login(b'RecoveryPeer', 61)
                transport = hub.connect() if version is None else connect_tls(self, hub, cert, version)
                sender = Peer(self, transport)
                invalid = b'HSUP ADwrong\nHMSG hi invalidTail\n'
                for index in range(0, len(invalid), 3):
                    transport.sendall(invalid[index:index + 3])
                sender.login(b'Recovered', 62, fragmented=True)
                self.assertTrue(receiver.line().startswith(b'BINF ' + sender.sid + b' '))

                sender.send(b'BXYZ ' + sender.sid + b' unknown')
                self.assertTrue(sender.line().startswith(b'ISTA 125 '))
                chat = b'DMSG ' + sender.sid + b' ' + receiver.sid + b' Recovered'
                transport.sendall(b'BMSG ' + sender.sid + b' bad\\q\n' + chat + b'\n')
                self.assertEqual(receiver.line(), chat)
                reply = b'DMSG ' + receiver.sid + b' ' + sender.sid + b' Acknowledged'
                receiver.send(reply)
                self.assertEqual(sender.line(), reply)
                hub.stop()
                self.assertIn(b'unknown_commands=1 invalid_frames=3', hub.log)

    def slow_reader_hub(self):
        # Leave room for the input that exercises the output queue deadline.
        return self.hub(output_timeout=1, frame_burst=4096, input_byte_burst=8 * 1024 * 1024,
                        ip_input_byte_burst=8 * 1024 * 1024, parser_work_burst=32 * 1024 * 1024)

    def test_adc_and_adcs_deliver_complete_frames_before_tcp_fin(self):
        for encrypted in (False, True):
            with self.subTest(encrypted=encrypted):
                hub, cert = self.hub()
                receiver = self.peer(hub, cert)
                receiver.login(b'FinReceiver', 41)
                sender = self.peer(hub, cert, encrypted)
                sender.login(b'FinSender', 42)
                self.assertTrue(receiver.line().startswith(b'BINF ' + sender.sid + b' '))
                extension = b'BXYZ ' + sender.sid + b' ' + b'x' * 2048 + b'\n'
                last = b'DMSG ' + sender.sid + b' ' + receiver.sid + b' BeforeFin'
                # More than one transport read turn. An ordinary message at
                # the end proves the application processed the final frame.
                sender.peer.sendall(extension * 40 + last + b'\n')
                sender.peer.shutdown(socket.SHUT_WR)
                self.assertEqual(receiver.line(), last)
                self.assertEqual(receiver.line(), b'IQUI ' + sender.sid)
                hub.stop()
                self.assertIn(b'unknown_commands=40', hub.log)

    def test_adcs_idle_deadline_tracks_inbound_keepalive_chat_and_search(self):
        hub, cert = self.hub(idle_timeout=2)
        quiet = Peer(self, connect_tls(self, hub, cert, ssl.TLSVersion.TLSv1_2, suppress_ragged_eofs=False))
        quiet.login(b'IdleQuiet', 40)
        active = self.peer(hub, cert, encrypted=True)
        active.login(b'IdleActive', 41)
        self.assertTrue(quiet.line().startswith(b'BINF ' + active.sid))
        for _ in range(6):
            active.send(b'')  # Empty ADC frames still reach the application over TLS.
            time.sleep(0.4)
        message = b'Idle\\sconnection\\stimed\\sout'
        self.assertEqual(quiet.line(), b'ISTA 230 ' + message)
        self.assertEqual(quiet.line(), b'IQUI ' + quiet.sid + b' MS' + message)
        self.assertEqual(quiet.peer.recv(1), b'')
        self.assertEqual(active.line(), b'IQUI ' + quiet.sid)
        time.sleep(1.0)
        search = b'BSCH ' + active.sid + b' ANneedle'
        active.send(search)
        self.assertEqual(active.line(), search)
        time.sleep(1.0)
        chat = b'BMSG ' + active.sid + b' StillActive'
        active.send(chat)
        self.assertEqual(active.line(), chat)
        hub.stop()
        self.assertIn(b'keepalives=6', hub.log)
        self.assertEqual(hub.log.count(b'event=idle_timeout'), 1)

    def test_outbound_activity_keeps_logged_in_readers_connected(self):
        hub, cert = self.hub(idle_timeout=2)
        peers = []
        for index, encrypted in enumerate((False, True, False)):
            peer = self.peer(hub, cert, encrypted)
            peer.login(f'IdleReader{index}'.encode(), 50 + index)
            for earlier in peers:
                self.assertTrue(earlier.line().startswith(b'BINF ' + peer.sid + b' '))
            peers.append(peer)
        sender = peers[-1]

        # A client can receive chat without sending keepalives while the
        # connection is active. Continue past the original idle deadline.
        for index in range(8):
            time.sleep(0.35)
            frame = b'BMSG ' + sender.sid + f' Message{index}'.encode()
            sender.send(frame)
            for peer in peers:
                self.assertEqual(peer.line(), frame)

        secure = peers[1]
        frame = b'BMSG ' + secure.sid + b' StillConnected'
        secure.send(frame)
        for peer in peers:
            self.assertEqual(peer.line(), frame)
        hub.stop()
        self.assertNotIn(b'event=idle_timeout', hub.log)

    def test_idle_off_preserves_adcs_handshake_login_partial_frame_and_capacity(self):
        hub, cert = self.hub(idle_timeout=0, max_connections=3,
                             tls_handshake_timeout=1, login_timeout=2, partial_frame_timeout=1)
        ready = self.peer(hub, cert, encrypted=True)
        ready.login(b'IdleOffReady', 42)
        with socket.create_connection(tls_endpoint(hub), timeout=4) as half_open:
            pending = self.peer(hub, cert, encrypted=True)
            pending.handshake()
            overflow = hub.connect()
            self.assertEqual(overflow.recv(1), b'')
            self.assertEqual(half_open.recv(1), b'')
        self.assertEqual(pending.line(), b'ISTA 240 Login\\stimed\\sout')
        self.assertTrue(pending.line().startswith(b'IQUI ' + pending.sid))
        self.assertEqual(pending.peer.recv(1), b'')
        chat = b'BMSG ' + ready.sid + b' StillConnected'
        ready.send(chat)
        self.assertEqual(ready.line(), chat)
        ready.peer.sendall(b'BSCH ')
        self.assertEqual(ready.line(), b'ISTA 240 Incomplete\\sframe\\stimed\\sout')
        self.assertTrue(ready.line().startswith(b'IQUI ' + ready.sid))
        self.assertEqual(ready.peer.recv(1), b'')
        hub.stop()
        for event in (b'handshake_timeout', b'login_timeout', b'partial_frame_timeout'):
            self.assertEqual(hub.log.count(b'event=' + event), 1)
        self.assertIn(b'Network connection limit reached', hub.log)
        self.assertNotIn(b'event=idle_timeout', hub.log)

    def test_mixed_transport_login_presence_updates_and_reconnect(self):
        hub, cert = self.hub()
        first = self.peer(hub, cert)
        first.login('Żółw'.encode(), 1, True)
        second = self.peer(hub, cert, True)
        listing = second.login(b'Second', 2, True)
        self.assertNotEqual(first.sid, second.sid)
        self.assertEqual(len(listing), 9)
        self.assertTrue(listing[1].startswith(b'BINF ' + first.sid + b' '))
        self.assertTrue(first.line().startswith(b'BINF ' + second.sid + b' '))
        first.send(b'BINF ' + first.sid + b' NIrenamed DE XX')
        update = first.line()
        self.assertEqual(update, second.line())
        self.assertIn(b' NIrenamed', update)
        self.assertIn(b' DE', update)
        self.assertNotIn(b'XX', update)
        first.peer.close()
        self.assertEqual(second.line(), b'IQUI ' + first.sid)
        replacement = self.peer(hub, cert)
        replacement.login(b'renamed', 1)
        self.assertTrue(second.line().startswith(b'BINF ' + replacement.sid + b' '))
        replacement.send(b'BMSG ' + replacement.sid + b' PendingChat')
        self.assertEqual(replacement.line(), b'BMSG '+replacement.sid+b' PendingChat')
        self.assertEqual(second.line(), b'BMSG '+replacement.sid+b' PendingChat')
        hub.stop()
        self.assertEqual(hub.log.count(b'event=login_ready'), 3)
        for private in (b'PrivateUnknown', b'PendingChat', pair(1)[0], pair(2)[0]):
            self.assertNotIn(private, hub.log)

    def test_dcpp_shaped_guest_wire_does_not_grant_operator_rights(self):
        """Synthetic DC++-style INF fields over ADC and ADCS, not a DC++ binary certification."""
        for encrypted in (False, True):
            with self.subTest(encrypted=encrypted):
                hub, cert = self.hub()
                observer = self.peer(hub, cert, not encrypted)
                observer.login(b'Observer', 31)
                client = self.peer(hub, cert, encrypted)
                client.handshake()
                client.send(client.identity(b'DCPlusPlus', 32).replace(
                    b' XXPrivateUnknown', b' APDC++ VE0.9.20 LOpl_PL CT1 SUADCS,TCP4 XXPrivateUnknown'))
                self.assertTrue(client.line().startswith(b'IINF CT32'))
                self.assertTrue(client.line().startswith(b'BINF ' + observer.sid))
                self.assertIn(b' CT23', client.line())
                own = client.line()
                self.assertTrue(own.startswith(b'BINF ' + client.sid + b' '), own)
                for field in (b' APDC++', b' VE0.9.20', b' LOpl_PL', b' CT1', b' SUADCS,TCP4'):
                    self.assertIn(field, own)
                self.assertNotIn(b' PD', own)
                self.assertNotIn(b' XX', own)
                client.read_welcome(b'DCPlusPlus')
                self.assertEqual(observer.line(), own)
                # Client application, hub transport and SU are public metadata;
                # none authorize an operator privilege bit in a later INF.
                client.send(b'BINF ' + client.sid + b' CT4 APDC++')
                self.assertTrue(client.line().startswith(b'ISTA 243 '))
                self.assertTrue(client.line().startswith(b'IQUI ' + client.sid))
                self.assertEqual(observer.line(), b'IQUI ' + client.sid)
                hub.stop()

    def test_failures_do_not_announce_or_steal_identity(self):
        hub, cert = self.hub()
        owner = self.peer(hub, cert)
        owner.login(b'Owner', 1)
        for encrypted in (False, True):
            for nick, seed, status in ((b'Owner', 2, b'222'), (b'Other', 1, b'224'), (b'dc24h.eu', 3, b'222')):
                peer = self.peer(hub, cert, encrypted)
                peer.handshake()
                peer.send(peer.identity(nick, seed))
                self.assertTrue(peer.line().startswith(b'ISTA ' + status + b' '))
                self.assertTrue(peer.line().startswith(b'IQUI '+peer.sid+b' '))
                self.assertEqual(peer.peer.recv(1), b'')
            # Invalid PID/CID must disconnect even when the nickname or CID
            # collides with an already connected user.
            for nick, wrong_seed in ((b'Bad',4), (b'Owner',4), (b'Bad',1)):
                bad = self.peer(hub, cert, encrypted)
                bad.handshake()
                bad.send(bad.identity(nick, 3).replace(pair(3)[1], pair(wrong_seed)[1]))
                self.assertTrue(bad.line().startswith(b'ISTA 227 '))
                self.assertTrue(bad.line().startswith(b'IQUI '+bad.sid+b' '))
                self.assertEqual(bad.peer.recv(1), b'')
        owner.send(b'BINF ' + owner.sid + b' DEStillHere')
        self.assertIn(b'DEStillHere', owner.line())  # No failed guest joined before this echo.
        attacker = self.peer(hub, cert)
        attacker.handshake()
        attacker.send(b'BINF AAAA NIspoof')
        self.assertTrue(attacker.line().startswith(b'ISTA 243 '))
        early = self.peer(hub, cert)
        early.send(b'BMSG AAAB premature')
        self.assertTrue(early.line().startswith(b'ISTA 244 '))
        hub.stop()
        self.assertEqual(hub.log.count(b'event=login_ready'), 1)

    def test_beta07_negotiation_refuses_duplicate_sup_and_preauth_frames(self):
        """Full TCP/OpenSSL reactor rejects invalid state without an identity leak.

        Existing ncdc cases prove the independent client's successful SUP,
        SID and INF. These adversarial peers share the same transport fixture;
        none may become NORMAL or change the next valid Unicode login.
        """
        for encrypted in (False, True):
            with self.subTest(encrypted=encrypted):
                hub, cert = self.hub()
                for command in (b'HSUP ADBASE ADTIGR', b'BMSG PLACEHOLDER preauth'):
                    bad = self.peer(hub, cert, encrypted)
                    bad.handshake()
                    wire = command.replace(b'PLACEHOLDER', bad.sid)
                    bad.send(wire)
                    self.assertTrue(bad.line().startswith(b'ISTA 244 '), wire)
                    self.assertTrue(bad.line().startswith(b'IQUI ' + bad.sid + b' '),
                        "protocol quit can include a non-sensitive ADC status message")
                    self.assertEqual(bad.peer.recv(1), b'')
                no_hash = self.peer(hub, cert, encrypted)
                no_hash.send(b'HSUP ADBASE')
                self.assertTrue(no_hash.line().startswith(b'ISTA 247 '))
                self.assertEqual(no_hash.peer.recv(1), b'')
                healthy = self.peer(hub, cert, encrypted)
                healthy.login('ŻółwBezpieczny'.encode('utf-8'), 172)
                hub.stop()
                self.assertEqual(hub.log.count(b'event=login_ready'), 1)
                self.assertNotIn('ŻółwBezpieczny'.encode('utf-8'), hub.log)
                self.assertNotIn(pair(172)[0], hub.log)

    def test_absolute_login_deadline_ignores_keepalives(self):
        hub, cert = self.hub(login_timeout=1, output_timeout=1)
        for identify in (False, True):
            peer = self.peer(hub, cert)
            if identify:
                peer.handshake()
            start = time.monotonic()
            for _ in range(4):
                peer.peer.sendall(b'\n')
                time.sleep(0.2)
            self.assertTrue(peer.line().startswith(b'ISTA 240 '))
            if identify:
                self.assertTrue(peer.line().startswith(b'IQUI '+peer.sid+b' '))
            self.assertEqual(peer.peer.recv(1), b'')
            self.assertLess(time.monotonic() - start, 2.5)
        healthy = self.peer(hub, cert, True)
        healthy.login(b'Healthy', 5)
        hub.stop()
        self.assertEqual(hub.log.count(b'event=login_timeout'), 2)

    def test_slow_reader_cannot_starve_other_login_or_shutdown(self):
        for encrypted in (False, True):
            with self.subTest(encrypted=encrypted):
                hub, cert = self.slow_reader_hub()
                slow = self.peer(hub, cert, encrypted)
                slow.peer.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024)
                slow.login(b'Slow', 7)
                slow.peer.settimeout(0.5)
                wire = b'BSTA ' + slow.sid + b' 199 ' + b'x' * 2048 + b'\n'
                # STA, not INF: presence updates are capped. This client keeps sending
                # without reading its own public echoes.
                # A closed slow reader may reset its sending side; that is expected.
                try:
                    slow.peer.sendall(wire * 2000)
                except (OSError, socket.timeout):
                    pass
                hub.wait_for(lambda: b'event=output_limit' in hub.log or b'event=output_timeout' in hub.log)
                healthy = self.peer(hub, cert)
                healthy.login(b'Healthy', 8)
                hub.stop()
                self.assertIn(b'event=login_ready', hub.log)

    def test_beta06_slow_reader_releases_budget_and_healthy_peers_remain_fair(self):
        for encrypted in (False, True):
            with self.subTest(encrypted=encrypted):
                hub, cert = self.slow_reader_hub()
                pid = hub.process.pid
                cpu_before = process_cpu_seconds(pid)
                slow = self.peer(hub, cert, encrypted)
                slow.peer.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024)
                slow.login(b'BudgetSlow', 160)
                slow.peer.settimeout(0.25)
                frame = b'BSTA ' + slow.sid + b' 199 ' + b'Z' * 2048 + b'\n'
                try:
                    slow.peer.sendall(frame * 2000)
                except (OSError, socket.timeout):
                    pass
                hub.wait_for(lambda: b'event=output_limit' in hub.log or b'event=output_timeout' in hub.log)
                fast = self.peer(hub, cert, encrypted)
                fast.login(b'BudgetFast', 161)
                second = self.peer(hub, cert, encrypted)
                second.login(b'BudgetSecond', 162)
                self.assertTrue(fast.line().startswith(b'BINF ' + second.sid + b' '))
                begin = time.monotonic()
                for i in range(8):
                    wire = b'BSTA ' + fast.sid + b' 000 FairProbe' + str(i).encode()
                    fast.send(wire)
                    self.assertEqual(fast.line(), wire)
                    self.assertEqual(second.line(), wire)
                self.assertLess(time.monotonic() - begin, 5.0)
                memory = rss_kib(pid)
                cpu_after = process_cpu_seconds(pid)
                self.assertIsNotNone(memory)
                self.assertLess(memory, 256 * 1024, 'Synthetic 3-peer RSS safety limit in KiB')
                self.assertIsNotNone(cpu_before)
                self.assertIsNotNone(cpu_after)
                self.assertLessEqual(cpu_after - cpu_before, 12.0, 'Synthetic overload CPU budget in seconds')
                hub.stop()



if __name__ == '__main__':
    unittest.main()
