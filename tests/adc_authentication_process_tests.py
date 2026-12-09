"""Account-backed GPA/PAS on the actual TCP/TLS reactor and real ncdc."""
import base64
import configparser
import json
import ctypes
import fcntl
from http.client import HTTPResponse, parse_headers
import os
from pathlib import Path
import pty
import select
import shutil
import signal
import socket
import ssl
import sqlite3
import struct
import subprocess
import sys
import tempfile
import termios
import time
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlencode

from network_process_tests import Hub, BINARY
from adc_login_process_tests import Peer, pair
from api_support import enable_api, fetch_status
from tls_support import credentials, connect_tls, tls_endpoint

BASE = Path(sys.argv.pop(1)).resolve()
KEY = Path(sys.argv.pop(1)).resolve()
NCDC = sys.argv.pop(1)
PASSWORD = b'ADC wire password 42!'
WELCOME = b'IMSG Authentication\\sready.'


def response(challenge, password=PASSWORD):
    salt = base64.b32decode(challenge + b'=' * ((-len(challenge)) % 8))
    assert len(salt) == 24
    value = password + salt
    gcrypt = ctypes.CDLL('libgcrypt.so.20')
    gcrypt.gcry_md_hash_buffer.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
    result = ctypes.create_string_buffer(24)
    gcrypt.gcry_md_hash_buffer(306, result, value, len(value))
    return base64.b32encode(result.raw).rstrip(b'=')


class Client:
    def __init__(self, case, folder):
        self.case = case
        self.master, slave = pty.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 30, 140, 0, 0))
        self.process = subprocess.Popen([NCDC, '-c', str(folder), '-n'], stdin=slave, stdout=slave, stderr=slave,
                                        start_new_session=True, env={**os.environ, 'TERM': 'xterm', 'LC_ALL': 'C.UTF-8'})
        os.close(slave)
        self.screen = bytearray()
        case.addCleanup(self.close)
        self.wait_screen(b'welcome')

    def poll(self, hub=None):
        inputs = [self.master] + ([hub.process.stderr] if hub else [])
        readable = select.select(inputs, [], [], 0.03)[0]
        for source in readable:
            chunk = os.read(source if isinstance(source, int) else source.fileno(), 65536)
            if source == self.master:
                self.screen.extend(chunk)
            else:
                hub.log.extend(chunk)

    def wait(self, condition, hub=None, timeout=8):
        deadline = time.monotonic() + timeout
        while not condition():
            # Do not print a terminal transcript containing typed passwords.
            self.case.assertIsNone(self.process.poll(), 'ncdc exited before its expected state')
            self.case.assertLess(time.monotonic(), deadline, 'ncdc authentication timed out')
            self.poll(hub)

    def wait_screen(self, marker, start=0, hub=None):
        self.wait(lambda: marker in bytes(self.screen[start:]).lower(), hub)

    def command(self, command):
        os.write(self.master, command + b'\r')

    def close(self):
        if self.process.poll() is None:
            self.process.kill()
        self.process.wait(timeout=3)
        if self.master is not None:
            os.close(self.master)
            self.master = None


class AuthenticationTests(unittest.TestCase):
    def config(self, require_tls=True, key=KEY, policy=''):
        folder = tempfile.TemporaryDirectory(prefix='dc24h-adc-auth-')
        self.addCleanup(folder.cleanup)
        root = Path(folder.name)
        cert, private = credentials(folder.name)
        source = configparser.ConfigParser(interpolation=None)
        self.assertTrue(source.read(BASE))
        database = dict(source['database'])
        for name in ('socket', 'password_file'):
            database[name] = str((BASE.parent / database[name]).resolve())
        ini = root / 'hub.ini'
        ini.write_text('[network]\nlisten=127.0.0.1:0\nadcs_listen=127.0.0.1:0\n'
                       '[tls]\ncertificate=' + cert + '\nprivate_key=' + private + '\n'
                       '[database]\n' + ''.join(k + '=' + v + '\n' for k, v in database.items()) +
                       '[authentication]\nenabled=on\nkey_file=' + str(key) + '\nrequire_tls=' +
                       ('on' if require_tls else 'off') + '\n'
                       '[security]\nlogin_timeout=2\nmax_accepts_per_minute=1000\n'
                       '[chat]\nwelcome_message=Authentication ready.\n' + policy)
        return root, ini, cert

    def hub(self, require_tls=True, policy=''):
        root, ini, cert = self.config(require_tls, policy=policy)
        return Hub(self, '--config', str(ini), '--log-connections', 'on'), root, cert

    def peer(self, hub, cert, secure=True):
        raw = connect_tls(self, hub, cert) if secure else hub.connect()
        self.addCleanup(raw.close)
        return Peer(self, raw)

    def source_peer(self, hub, cert, source, secure):
        endpoint = tls_endpoint(hub) if secure else hub.endpoints[0]
        raw = socket.create_connection(endpoint, timeout=3, source_address=(source, 0))
        self.addCleanup(raw.close)
        if secure:
            raw = ssl.create_default_context(cafile=cert).wrap_socket(raw, server_hostname='localhost')
            self.addCleanup(raw.close)
        return Peer(self, raw)

    def identify(self, peer, nick=b'RegisteredADC', seed=7):
        peer.handshake()
        peer.send(peer.identity(nick, seed))
        return peer.line()

    def failed(self, peer, first=None):
        line = first if first is not None else peer.line()
        self.assertTrue(line.startswith(b'ISTA 223 '), 'Authentication refusal missing')
        self.assertTrue(peer.line().startswith(b'IQUI ' + peer.sid + b' '))
        self.finish_terminal(peer)

    def finish_terminal(self, peer):
        self.assertEqual(peer.peer.recv(1), b'')
        if isinstance(peer.peer, ssl.SSLSocket):
            peer.peer.unwrap().close()

    def finish(self, peer):
        frames = peer.read_roster()
        self.assertEqual(peer.line(), WELCOME)
        return frames[-1]

    def command(self, peer, text):
        peer.send(b'BMSG ' + peer.sid + b' ' + text.encode().replace(b' ', rb'\s'))
        return peer.bot_reply() if text.startswith('!') else peer.line()

    def test_raw_challenges_failures_and_guest_separation(self):
        hub, _, cert = self.hub()
        observer = self.peer(hub, cert, False)
        observer.login(b'GuestObserver', 99, welcome=WELCOME)
        previous = None
        for secret in (b'Wrong ADC password!', None, PASSWORD):
            peer = self.peer(hub, cert)
            first = self.identify(peer)
            self.assertTrue(first.startswith(b'IGPA '))
            nonce = first[5:]
            answer = response(nonce, secret) if secret is not None else previous
            self.assertIsNotNone(answer)
            peer.send(b'HPAS ' + answer)
            if secret != PASSWORD:
                self.failed(peer)
            else:
                self.finish(peer)
                self.assertTrue(observer.line().startswith(b'BINF ' + peer.sid + b' '))
                peer.send(b'BMSG ' + peer.sid + b' AuthenticatedChat')
                self.assertEqual(peer.line(), b'BMSG ' + peer.sid + b' AuthenticatedChat')
                self.assertEqual(observer.line(), b'BMSG ' + peer.sid + b' AuthenticatedChat')
                peer.send(b'BINF ' + peer.sid + b' NIRenamedAccount')
                self.failed(peer)
                self.assertEqual(observer.line(), b'IQUI ' + peer.sid)
            # A correct response for one challenge must fail on the next connection.
            previous = response(nonce)
        for nick, seed, secure in ((b'DisabledADC', 8, True), (b'MissingADC', 9, True),
                                   (b'RegisteredADC', 7, False)):
            peer = self.peer(hub, cert, secure)
            self.failed(peer, self.identify(peer, nick, seed))
        hub.stop()
        self.assertEqual(hub.log.count(b'event=login_ready'), 2)
        for value in (PASSWORD, b'HPAS', b'IGPA', b'AuthenticatedChat', b'DC24HADC1', b'$dc24h-scrypt$'):
            self.assertNotIn(value, hub.log)

    def test_shared_owner_accepts_different_verified_session_cids_with_password(self):
        hub, _, cert = self.hub()
        for seed in (101, 102):
            peer = self.peer(hub, cert)
            challenge = self.identify(peer, b'SessionOwner', seed)
            self.assertTrue(challenge.startswith(b'IGPA '))
            peer.send(b'HPAS ' + response(challenge[5:], b'Account ownership password 42!'))
            self.finish(peer)
            peer.send(b'BINF ' + peer.sid + b' NIRenamed')
            self.failed(peer)
        peer = self.peer(hub, cert)
        challenge = self.identify(peer, b'SessionOwner', 103)
        self.assertTrue(challenge.startswith(b'IGPA '))
        peer.send(b'HPAS ' + response(challenge[5:], b'Wrong owner password!'))
        self.failed(peer)
        peer = self.peer(hub, cert, False)
        self.failed(peer, self.identify(peer, b'SessionOwner', 104))
        hub.stop()

    def test_registered_pid_cid_pair_is_verified_before_password_and_not_persisted(self):
        # The parent runs this suite against a disposable MariaDB instance.
        source = configparser.ConfigParser(interpolation=None)
        self.assertTrue(source.read(BASE))
        db_socket = source['database']['socket']
        self.assertTrue(Path(db_socket).is_socket())

        def mappings():
            result = subprocess.run(
                ['mariadb', '--no-defaults', '--skip-ssl', '--protocol=socket',
                 '--socket=' + db_socket, '--user=root', '--batch', '--skip-column-names'],
                input="SELECT account_id,nickname,cid,created_at FROM dc24h.dc24h_account_identities ORDER BY account_id;",
                text=True, capture_output=True, timeout=8)
            self.assertEqual(result.returncode, 0)
            return result.stdout

        before = mappings()
        hub, _, cert = self.hub()
        # The same protocol gate applies to every role and both transports,
        # regardless of whether that transport allows password authentication.
        for secure in (False, True):
            for nick in (b'UnregisteredGuest', b'RegisteredADC', b'SessionRegistered',
                         b'DisabledADC', b'VipADC', b'ModeratorADC', b'OperatorADC',
                         b'AdministratorADC', b'OwnerADC', b'SessionOwner'):
                with self.subTest(secure=secure, nick=nick):
                    peer = self.peer(hub, cert, secure)
                    peer.handshake()
                    pid, _ = pair(105)
                    _, wrong_cid = pair(106)
                    peer.send(b'BINF ' + peer.sid + b' NI' + nick + b' ID' + wrong_cid + b' PD' + pid + b' I40.0.0.0')
                    self.assertTrue(peer.line().startswith(b'ISTA 227 '))
                    self.assertTrue(peer.line().startswith(b'IQUI ' + peer.sid + b' '))
                    self.finish_terminal(peer)
        # Start a new hub so deliberate invalid identities cannot exhaust the
        # IP/identity attempt budgets of the positive password tests.
        hub.stop()
        for seed in (105, 106):
            pid, cid = pair(seed)
            self.assertNotIn(pid, hub.log)
            self.assertNotIn(cid, hub.log)
        hub, _, cert = self.hub()
        for nick in (b'RegisteredADC', b'SessionRegistered'):
            peer = self.peer(hub, cert)
            challenge = self.identify(peer, nick, 107)
            self.assertTrue(challenge.startswith(b'IGPA '))
            peer.send(b'HPAS ' + response(challenge[5:], b'Wrong ADC password!'))
            self.failed(peer)
            for seed in (105, 106):
                peer = self.peer(hub, cert)
                challenge = self.identify(peer, nick, seed)
                self.assertTrue(challenge.startswith(b'IGPA '))
                peer.send(b'HPAS ' + response(challenge[5:]))
                self.finish(peer)
                peer.send(b'BINF ' + peer.sid + b' NIRenamed')
                self.failed(peer)
        hub.stop()
        self.assertEqual(mappings(), before)
        for seed in (105, 106):
            pid, cid = pair(seed)
            self.assertNotIn(pid, hub.log)
            self.assertNotIn(cid, hub.log)

    def test_role_limits_apply_to_verified_roles_and_share_the_hub_ceiling(self):
        policy = '[users]\nmax_users=3\nmax_users_0=1\nmax_users_6=1\n'
        root, ini, cert = self.config(policy=policy)
        profile = root / 'profile.ini'
        profile.write_text('name=Limits Hub\ndescription=Direct Connect\ntopic=\n', encoding='utf-8')
        profile.chmod(0o600)
        with ini.open('a', encoding='utf-8') as config:
            config.write('\n[hub]\nprofile_file=profile.ini\n')
        hub = Hub(self, '--config', str(ini))
        guest = self.peer(hub, cert, False)
        guest.login(b'LimitGuest', 81, welcome=WELCOME)

        role_limit = rb'ISTA 211 Hub\suser\slimit\sfor\sthis\srole\sreached'
        global_limit = rb'ISTA 211 Hub\suser\slimit\sreached'

        def refused(peer, reply, expected):
            self.assertEqual(reply, expected)
            self.assertEqual(peer.line().split()[:2], [b'IQUI', peer.sid])
            self.assertEqual(peer.peer.recv(1), b'')

        def challenge(peer, nick, seed):
            reply = self.identify(peer, nick, seed)
            self.assertTrue(reply.startswith(b'IGPA '), reply)
            return reply[5:]

        another_guest = self.peer(hub, cert)
        refused(another_guest, self.identify(another_guest, b'AnotherGuest', 82), role_limit)

        owner = self.peer(hub, cert)
        owner.send(b'HPAS ' + response(challenge(owner, b'OwnerADC', 16)))
        self.assertEqual(self.finish(owner), guest.line())
        shared_password = b'Account ownership password 42!'
        another_owner = self.peer(hub, cert)
        another_owner.send(b'HPAS ' + response(challenge(another_owner, b'SessionOwner', 101), shared_password))
        refused(another_owner, another_owner.line(), role_limit)

        administrator = self.peer(hub, cert)
        pending = challenge(administrator, b'AdministratorADC', 13)
        vip = self.peer(hub, cert)
        vip.send(b'HPAS ' + response(challenge(vip, b'VipADC', 14)))
        vip_info = self.finish(vip)
        for observer in (guest, owner):
            self.assertEqual(observer.line(), vip_info)
        administrator.send(b'HPAS ' + response(pending))
        refused(administrator, administrator.line(), global_limit)

        owner.peer.close()
        for observer in (guest, vip):
            self.assertEqual(observer.line(), b'IQUI ' + owner.sid)
        replacement = self.peer(hub, cert)
        replacement.send(b'HPAS ' + response(challenge(replacement, b'SessionOwner', 101), shared_password))
        replacement_info = self.finish(replacement)
        for observer in (guest, vip):
            self.assertEqual(observer.line(), replacement_info)

        self.assertEqual(self.command(replacement, '!webadmin get users.max_users'), b'users.max_users=3')
        self.assertEqual(self.command(replacement, '!webadmin get users.max_users_0'), b'users.max_users_0=1')
        self.assertEqual(self.command(replacement, '!webadmin set users.max_users 0'), rb'Invalid\sWebAdmin\svalue')
        self.assertEqual(self.command(replacement, '!webadmin set users.max_users 4'), rb'Saved\susers.max_users')
        blocked = self.peer(hub, cert)
        refused(blocked, self.identify(blocked, b'AnotherGuest', 82), role_limit)
        self.assertEqual(self.command(replacement, '!webadmin set users.max_users_0 2'), rb'Saved\susers.max_users_0')
        newcomer = self.peer(hub, cert)
        newcomer.login(b'AnotherGuest', 82, welcome=WELCOME)
        for observer in (guest, vip, replacement):
            self.assertTrue(observer.line().startswith(b'BINF ' + newcomer.sid + b' '))
        self.assertEqual(self.command(replacement, '!webadmin set users.max_users 2'), rb'Saved\susers.max_users')
        self.assertIn(rb'Users:\s4\s/\s2', self.command(newcomer, '!hubinfo'))
        blocked = self.peer(hub, cert, False)
        refused(blocked, self.identify(blocked, b'GlobalLimit', 83), global_limit)
        hub.stop()

    def test_pinger_reads_hub_information_with_full_user_list(self):
        policy = ('[hub]\nname=Pinger Hub\n[users]\nmax_users=1\nmin_share=1024\n'
                  '[hublist.identity]\naddress=adcs://hub.example.test:1512\nowner=Test Owner\n')
        hub, _, cert = self.hub(policy=policy)
        member = self.peer(hub, cert)
        member.login(b'ListedGuest', 81, welcome=WELCOME, share=1024)

        ordinary = self.peer(hub, cert)
        self.assertIn(b'ISTA 211 ', self.identify(ordinary, b'OwnerADC', 16))

        refused = self.peer(hub, cert)
        challenge = self.identify(refused, b'PingerADC', 19)
        self.assertTrue(challenge.startswith(b'IGPA '))
        refused.send(b'HPAS ' + response(challenge[5:], b'Wrong fixture password!'))
        self.failed(refused)

        pinger = self.peer(hub, cert)
        challenge = self.identify(pinger, b'PingerADC', 19)
        self.assertTrue(challenge.startswith(b'IGPA '))
        pinger.send(b'HPAS ' + response(challenge[5:]))
        info = pinger.line()
        self.assertTrue(info.startswith(b'IINF '), info)
        for field in (rb'NIPinger\sHub', b'HHadcs://hub.example.test:1512', rb'OWTest\sOwner',
                      b'UC1', b'MC1', b'SS1024', b'MS1024', b'APdc24h.eu'):
            self.assertIn(field, info.split())
        self.assertEqual(pinger.peer.recv(1), b'')
        self.assertIn(rb'Users:\s1\s/\s1', self.command(member, '!hubinfo'))
        hub.stop()

    def test_roster_roles_come_from_password_verified_accounts(self):
        hub, _, cert = self.hub()
        guest = self.peer(hub, cert)
        guest_frames = guest.login(b'RosterGuest', 81, welcome=WELCOME)
        guest_inf = guest_frames[-2].split(b' ')[2:]
        self.assertFalse(any(field.startswith(b'CT') for field in guest_inf))
        self.assertIn(b'DEHello\\sworld', guest_inf)

        lock = '🔒'.encode()
        peers = [guest]
        roster_types = {}
        for nick, seed, flags in ((b'RegisteredADC', 7, b'2'), (b'VipADC', 14, b'2'),
                                  (b'ModeratorADC', 12, b'6'), (b'OperatorADC', 15, b'6'),
                                  (b'AdministratorADC', 13, b'14'), (b'OwnerADC', 16, b'22')):
            peer = self.peer(hub, cert)
            challenge = self.identify(peer, nick, seed)
            self.assertTrue(challenge.startswith(b'IGPA '))
            peer.send(b'HPAS ' + response(challenge[5:]))
            own = self.finish(peer)
            fields = own.split(b' ')[2:]
            self.assertIn(b'NI' + nick, fields)
            self.assertEqual([field for field in fields if field.startswith(b'CT')], [b'CT' + flags])
            description = (lock + b'\\s' if flags == b'2' else b'') + b'Hello\\sworld'
            self.assertIn(b'DE' + description, fields)
            for existing in peers:
                self.assertEqual(existing.line(), own)
            peers.append(peer)
            roster_types[peer.sid] = b'CT' + flags

        registered = peers[1]
        for update, published in ((b'CT1 DENew\\sdescription', b'CT3 DE' + lock + b'\\sNew\\sdescription'),
                                  (b'CT DE', b'CT2 DE' + lock)):
            prefix = b'BINF ' + registered.sid + b' '
            registered.send(prefix + update)
            for peer in peers:
                self.assertEqual(peer.line(), prefix + published)

        newcomer = self.peer(hub, cert)
        frames = newcomer.login(b'RosterNewcomer', 82, welcome=WELCOME)
        profiles = [frame.split(b' ') for frame in frames if frame.startswith(b'BINF ')]
        by_sid = {fields[1]: fields[2:] for fields in profiles}
        for sid, client_type in roster_types.items():
            self.assertIn(client_type, by_sid[sid])
        self.assertIn(b'DE' + lock, by_sid[registered.sid])
        hub.stop()

    def test_vip_operator_owner_logins_and_public_policy(self):
        root, ini, cert = self.config(False, policy='[roles]\nvip_permissions=users.kick,audit.read\n')
        endpoint, token = enable_api(ini, root)
        hub = Hub(self, '--config', str(ini), '--log-connections', 'on')
        for index, (nick, seed) in enumerate(((b'VipADC',14),(b'OperatorADC',15),(b'OwnerADC',16))):
            peer = self.peer(hub, cert, index != 0)
            challenge = self.identify(peer, nick, seed)
            self.assertTrue(challenge.startswith(b'IGPA '))
            peer.send(b'HPAS ' + response(challenge[5:])); self.finish(peer)
            # Avoid pending presence updates when exercising the next identity.
            peer.peer.close()
        roles = fetch_status(endpoint, token)['configuration']['roles']
        self.assertEqual([r['key'] for r in roles['catalog']], ['guest','registered','vip','moderator','operator','administrator','owner'])
        by_role = {r['key']:r['permissions'] for r in roles['catalog']}
        self.assertIn('users.kick', by_role['vip'])
        self.assertNotIn('accounts.manage', by_role['operator'])
        self.assertIn('roles.manage', by_role['owner'])
        implemented = {p['key']:p['implemented'] for p in roles['operations']}
        self.assertTrue(implemented['roles.manage'])
        self.assertTrue(implemented['users.ban'])
        self.assertTrue(implemented['users.mute'])
        self.assertTrue(implemented['audit.read'])
        self.assertTrue(implemented['configuration.manage'])
        self.assertTrue(all(implemented.values()))
        self.assertTrue(implemented['hub.manage'])
        hub.stop()


    def test_webadmin_owner_edits_live_settings_privately_and_persists_them(self):
        # Give the full command sequence enough burst credit at any runner speed.
        root, ini, cert = self.config(policy='message_burst=64\n')
        profile = root / 'profile.ini'
        hublist = root / 'hublist.ini'
        profile.write_text('name=Polska\ndescription=Direct Connect Polska\ntopic=\n', encoding='utf-8')
        hublist.write_text('[hublist]\nenabled=off\n', encoding='utf-8')
        for path in (profile, hublist):
            path.chmod(0o600)
        with ini.open('a', encoding='utf-8') as config:
            config.write('\n[hub]\nprofile_file=profile.ini\n[hublist]\nsettings_file=hublist.ini\n')
        endpoint, token = enable_api(ini, root)
        account_socket = root / 'account.sock'
        with patch.dict(os.environ, DC24H_WEBADMIN_AUTH_SOCKET=str(account_socket),
                        DC24H_WEBADMIN_AUTH_TOKEN_FILE=str(root / 'admin.token')):
            hub = Hub(self, '--config', str(ini))
        guest = self.peer(hub, cert)
        guest.login(b'WebAdminGuest', 81, welcome=WELCOME)
        administrator = self.peer(hub, cert)
        owner = self.peer(hub, cert)
        for peer, nick, seed, observers in ((administrator, b'AdministratorADC', 13, [guest]),
                                             (owner, b'OwnerADC', 16, [guest, administrator])):
            challenge = self.identify(peer, nick, seed)
            self.assertTrue(challenge.startswith(b'IGPA '))
            peer.send(b'HPAS ' + response(challenge[5:]))
            own_info = self.finish(peer)
            for observer in observers:
                self.assertEqual(observer.line(), own_info)

        # Audited settings changes perform SQL and durable file writes off the reactor.
        owner.peer.settimeout(8)

        def send(peer, command):
            peer.send(b'BMSG ' + peer.sid + b' ' + command.encode().replace(b' ', rb'\s'))

        def direct(peer, command, wire=b'EMSG', flags=None):
            peer.send(wire + b' ' + peer.sid + b' ' + peer.bot_sid + b' ' +
                      command.encode().replace(b' ', rb'\s') + (flags or b' PM' + peer.sid))

        direct(guest, '!hubinfo')
        self.assertIn(rb'Hub:\sPolska', guest.bot_reply())
        for message in ('Plain chat', '+kick WebAdminGuest', '!unknown'):
            direct(owner, message)
            self.assertIn(rb'The\sbot\saccepts\sonly\shub\scommands', owner.bot_reply())
        direct(administrator, '!webadmin get config', wire=b'DMSG')
        self.assertEqual(rb'WebAdmin\srequires\san\sauthenticated\sOwner', administrator.bot_reply())

        for peer in (guest, administrator):
            for command in ('!webadmin get config', '!webadmin set hublist.registration_interval 42'):
                send(peer, command)
                self.assertEqual(rb'WebAdmin\srequires\san\sauthenticated\sOwner', peer.bot_reply())
            send(peer, '!hublist add 1')
            self.assertEqual(rb'This\scommand\srequires\san\sauthenticated\sOwner', peer.bot_reply())

        direct(owner, '!webadmin get config', flags=b' PM' + owner.bot_sid + b' ME0')
        listed = owner.bot_reply()
        self.assertTrue(listed.startswith(rb'\nhub.name='))
        self.assertIn(rb'!webadmin\sset\s<key>\s<value>', listed)
        fields = listed.split(rb'\n')[1:-2]
        self.assertEqual(fields[:3], [b'hub.name=Polska', rb'hub.description=Direct\sConnect\sPolska', b'hub.topic='])
        keys = {line.split(b'=', 1)[0] for line in fields}
        self.assertIn(b'bot.nickname=dc24h.eu', fields)
        self.assertIn(rb'bot.description=Hub\scommand\sbot', fields)
        share_keys = {bound + suffix for bound in (b'users.min_share', b'users.max_share')
                      for suffix in (b'', b'.guest', b'.registered', b'.vip', b'.moderator', b'.operator',
                                     b'.administrator', b'.owner')}
        user_limit_keys = {b'users.max_users', *(f'users.max_users_{rank}'.encode() for rank in range(7))}
        self.assertEqual(keys, {b'hub.name', b'hub.description', b'hub.topic', b'hub.language', b'hub.send_user_info',
                                b'bot.nickname', b'bot.description',
                                b'hublist.enabled', b'hublist.ping_enabled',
                                b'hublist.register_on_startup', b'hublist.registration_interval', b'hublist.max_entries', b'hublist.address',
                                b'hublist.website', b'hublist.network', b'hublist.owner', b'hublist.targets', b'hublist.published'} |
                         share_keys | user_limit_keys)
        self.assertEqual(self.command(owner, '!webadmin'), listed)
        self.assertIn(rb'Use\s!webadmin', self.command(owner, '!webadmin get config extra'))
        self.assertEqual(self.command(owner, '!webadmin get hub.send_user_info'), b'hub.send_user_info=0')
        self.assertEqual(self.command(owner, '!webadmin set hub.send_user_info 2'), rb'Invalid\sWebAdmin\svalue')
        for value in (1, 0):
            self.assertEqual(self.command(owner, f'!webadmin set hub.send_user_info {value}'), rb'Saved\shub.send_user_info')
            self.assertEqual(fetch_status(endpoint, token, '/api/v1/hub/profile')['send_user_info'], value)

        path = '/api/v1/hublist'
        self.assertEqual(fetch_status(endpoint, token, path)['registration_interval'], 21600)
        for command, expected in (
            ('set hublist.registration_interval 31536001', rb'Invalid\sWebAdmin\svalue'),
            ('set hublist.registration_interval 3600', rb'Saved\shublist.registration_interval'),
            ('get hublist.registration_interval', b'hublist.registration_interval=3600'),
            ('set hublist.published website network', rb'Saved\shublist.published'),
            ('set hublist.published', rb'Saved\shublist.published'),
        ):
            send(owner, '!webadmin ' + command)
            self.assertEqual(owner.bot_reply(), expected)
        saved = fetch_status(endpoint, token, path)
        self.assertEqual(saved['registration_interval'], 3600)
        self.assertEqual(saved['published'], [])
        self.assertFalse(saved['enabled'])
        host_values = ['certificates.hub=custom', 'certificates.webadmin=letsencrypt /etc/letsencrypt/live/hub.example.test',
                       'tls.renewal=off', 'webadmin.session_idle_timeout=1800']
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as upstream:
            upstream.bind(str(account_socket))
            upstream.listen(1)
            upstream.settimeout(3)
            send(owner, '!webadmin get config')
            with upstream.accept()[0] as peer, peer.makefile('rb') as request:
                peer.settimeout(3)
                self.assertEqual(request.readline(), b'POST /api/v1/internal/webadmin HTTP/1.1\r\n')
                headers = parse_headers(request)
                self.assertTrue(headers.get('Authorization') == f'Bearer {token}')
                form = parse_qs(request.read(int(headers['Content-Length'])).decode('ascii'), keep_blank_values=True)
                self.assertEqual(form.get('operation'), ['get'])
                self.assertEqual(form.get('key'), [''])
                body = json.dumps({'settings': host_values}, separators=(',', ':')).encode('ascii')
                peer.sendall(f'HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\n\r\n'.encode() + body)
            updated = owner.bot_reply().split(rb'\n')[1:-2]
            direct(owner, '!webadmin set webadmin.session_idle_timeout 900')
            with upstream.accept()[0] as peer, peer.makefile('rb') as request:
                peer.settimeout(3)
                self.assertEqual(request.readline(), b'POST /api/v1/internal/webadmin HTTP/1.1\r\n')
                headers = parse_headers(request)
                form = parse_qs(request.read(int(headers['Content-Length'])).decode('ascii'), keep_blank_values=True)
                self.assertEqual(form['operation'], ['set'])
                self.assertEqual(form['key'], ['webadmin.session_idle_timeout'])
                self.assertEqual(form['value'], ['900'])
                peer.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 14\r\n\r\n{"saved":true}')
            self.assertEqual(owner.bot_reply(), rb'Saved\swebadmin.session_idle_timeout')
        self.assertIn(b'hublist.registration_interval=3600', updated)
        self.assertIn(b'hublist.published=', updated)
        self.assertEqual(updated[-len(host_values):], [value.encode('ascii').replace(b' ', rb'\s') for value in host_values])

        help_listing = self.command(owner, '!help api')
        for key in (*keys, b'certificates.hub', b'certificates.webadmin', b'tls.renewal', b'hublist.entries',
                    b'webadmin.session_idle_timeout'):
            self.assertIn(key + b'=', help_listing)
        self.assertIn(rb'hublist.network=\sPublic\snetwork\sname', self.command(owner, '!help hublist.network='))
        self.assertIn(rb'hublist.website=\sPublic\swebsite\sURL', self.command(owner, '!help api hublist.website='))
        self.assertIn(rb'!hublist\s[list', self.command(owner, '!help hublist'))

        for command in ('!hublist add 1', '!hublist add 1 address hublist.example.test', '!hublist add 1 port 2501'):
            self.assertEqual(self.command(owner, command), rb'Saved\shublist\sentry\s1')
        self.assertIn(rb'1:\saddress=hublist.example.test\sport=2501', self.command(owner, '!hublist'))
        self.assertEqual(fetch_status(endpoint, token, path)['targets'], ['adc://hublist.example.test:2501'])
        self.assertIn(rb'entry\sdiffers', self.command(owner, '!hublist del 1 port 2502'))
        self.assertEqual(self.command(owner, '!hublist del 1 address hublist.example.test'), rb'Saved\shublist\sentry\s1')
        self.assertEqual(fetch_status(endpoint, token, path)['entries'][0],
                         {'address': '', 'port': 2501, 'target': None})
        self.assertEqual(self.command(owner, '!hublist del 1 port 2501'), rb'Saved\shublist\sentry\s1')
        self.assertEqual(self.command(owner, '!hublist del 1'), rb'Deleted\shublist\sentry\s1')
        self.assertEqual(self.command(owner, '!hublist add 5 address adcs://registry.example.test'),
                         rb'Saved\shublist\sentry\s5')
        self.assertIn(rb'Invalid\shublist\sentry', self.command(owner, '!hublist add 6'))
        self.assertIn(rb'hublist.max_entries=\sMaximum', self.command(owner, '!help api hublist.max_entries='))
        self.assertEqual(self.command(owner, '!hublist set max_entries 12'), rb'Saved\shublist.max_entries=12')
        self.assertIn(rb'12:\sempty', self.command(owner, '!hublist list'))
        self.assertEqual(self.command(owner, '!hublist add 12'), rb'Saved\shublist\sentry\s12')
        self.assertIn(rb'Remove\shublist\sentries', self.command(owner, '!hublist set max_entries 7'))
        self.assertEqual(fetch_status(endpoint, token, path)['max_entries'], 12)
        self.assertEqual(self.command(owner, '!hublist del 12'), rb'Deleted\shublist\sentry\s12')
        self.assertEqual(self.command(owner, '!hublist set max_entries 7'), rb'Saved\shublist.max_entries=7')
        self.assertEqual(self.command(owner, '!webadmin get hublist.max_entries'), b'hublist.max_entries=7')

        chat = b'BMSG ' + owner.sid + b' !webadministrator'
        owner.send(chat)
        for peer in (guest, administrator, owner):
            self.assertEqual(peer.line(), chat)

        for key, value, inf in (('bot.nickname', 'PanelBot', b'NIPanelBot'),
                                ('bot.description', 'Pomoc huba', rb'DEPomoc\shuba')):
            send(owner, f'!webadmin set {key} {value}')
            update = b'BINF ' + owner.bot_sid + b' ' + inf
            reply = [owner.line(), owner.line()]
            self.assertIn(update, reply)
            self.assertEqual(owner.bot_reply(next(line for line in reply if line != update)), rb'Saved\s' + key.encode())
            self.assertEqual(guest.line(), update)
            self.assertEqual(administrator.line(), update)
        self.assertEqual(self.command(owner, '!webadmin get bot.nickname'), b'bot.nickname=PanelBot')

        send(owner, '!webadmin set hub.name Polska Północ')
        profile_update = ' NIPolska\\sPółnoc '.encode()
        replies = [owner.line(), owner.line()]
        self.assertEqual(owner.bot_reply(next(line for line in replies if line.startswith(b'DMSG '))), rb'Saved\shub.name')
        self.assertTrue(any(line.startswith(b'IINF ') and profile_update in line for line in replies), replies)
        for peer in (guest, administrator):
            self.assertIn(profile_update, peer.line())
        hub.stop()

        restarted = Hub(self, '--config', str(ini))
        self.assertEqual(fetch_status(endpoint, token, path)['registration_interval'], 3600)
        self.assertEqual(fetch_status(endpoint, token, path)['entries'],
                         [None] * 4 + [{'address': 'adcs://registry.example.test', 'port': None, 'target': None}] + [None] * 2)
        self.assertEqual(fetch_status(endpoint, token, path)['max_entries'], 7)
        self.assertEqual(fetch_status(endpoint, token, '/api/v1/hub/profile'),
                         {'name': 'Polska Północ', 'description': 'Direct Connect Polska', 'topic': '',
                          'bot_nickname': 'PanelBot', 'bot_description': 'Pomoc huba',
                          'send_user_info': 0, 'editable': True})
        restarted.stop()

    def test_hub_language_is_shared_by_chat_and_webadmin(self):
        root, ini, cert = self.config()
        profile = root / 'profile.ini'
        profile.write_text('name=Language Hub\ndescription=Direct Connect\ntopic=\n', encoding='utf-8')
        profile.chmod(0o600)
        with ini.open('a', encoding='utf-8') as config:
            config.write('\n[hub]\nprofile_file=profile.ini\nlanguage_directory=catalogs\n')
        endpoint, token = enable_api(ini, root)

        def start():
            hub = Hub(self, '--config', str(ini))
            owner = self.peer(hub, cert)
            challenge = self.identify(owner, b'OwnerADC', 16)
            self.assertTrue(challenge.startswith(b'IGPA '))
            owner.send(b'HPAS ' + response(challenge[5:]))
            self.finish(owner)
            return hub, owner

        def web(operation, status=200, session='a', **values):
            body = urlencode({'operation': 'hub.language.' + operation, 'session_digest': session * 64, **values}).encode()
            headers = ('POST /api/v1/stage4/hub/language HTTP/1.1\r\nHost: local\r\n'
                       f'Authorization: Bearer {token}\r\nContent-Type: application/x-www-form-urlencoded\r\n'
                       f'Content-Length: {len(body)}\r\n\r\n').encode()
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as peer:
                peer.settimeout(4)
                peer.connect(str(endpoint))
                peer.sendall(headers + body)
                with HTTPResponse(peer) as reply:
                    reply.begin()
                    self.assertEqual(reply.status, status)
                    return json.loads(reply.read())

        hub, owner = start()
        self.assertIn(rb'Description:\sDirect\sConnect', self.command(owner, '!hubinfo'))
        self.assertEqual(self.command(owner, '!webadmin get język'), b'hub.language=us')
        self.assertEqual(web('get'), {'code': 'us', 'available': ['us'], 'editable': True})
        web('set', 403, session='b', code='pl')
        web('set', 400, code='pl')
        web('set', 400, code='../pl')

        catalogs = root / 'catalogs'
        shutil.copytree(Path(__file__).resolve().parents[1] / 'languages' / 'pl', catalogs / 'pl')
        (catalogs / 'de').mkdir()
        (catalogs / 'de' / 'messages.tsv').write_text('Description\tBeschreibung\n', encoding='utf-8')
        self.assertEqual(web('get')['available'], ['us', 'de', 'pl'])
        self.assertEqual(self.command(owner, '!webadmin set język us pl'), rb'Zapisano\shub.language=pl')
        self.assertIn(rb'Opis:\sDirect\sConnect', self.command(owner, '!hubinfo'))
        self.assertIn('polecenia'.encode(), self.command(owner, '!help'))
        self.assertIn(b'language=pl\n', profile.read_bytes())
        self.assertEqual(web('get')['code'], 'pl')
        self.assertIn('zmieniło'.encode(), self.command(owner, '!webadmin set język us de'))
        hub.stop()

        restarted, owner = start()
        self.assertIn(rb'Opis:\sDirect\sConnect', self.command(owner, '!hubinfo'))
        self.assertEqual(web('set', code='de')['code'], 'de')
        self.assertIn(rb'Beschreibung:\sDirect\sConnect', self.command(owner, '!hubinfo'))
        self.assertEqual(self.command(owner, '!webadmin get język'), b'hub.language=de')
        self.assertEqual(self.command(owner, '!webadmin set język us'), rb'Saved\shub.language=us')
        self.assertIn(b'language=us\n', profile.read_bytes())
        restarted.stop()

    def test_share_limits_apply_global_and_role_limits_to_login_and_inf_updates(self):
        root, ini, cert = self.config()
        profile = root / 'profile.ini'
        profile.write_text('name=Share Hub\ndescription=Direct Connect\ntopic=\n', encoding='utf-8')
        profile.chmod(0o600)
        with ini.open('a', encoding='utf-8') as config:
            config.write('\n[hub]\nprofile_file=profile.ini\n')
        hub = Hub(self, '--config', str(ini))

        def connect(nick, seed, share, account=False):
            peer = self.peer(hub, cert, secure=account)
            peer.handshake()
            reported = b'' if share is None else b' SS' + str(share).encode()
            peer.send(peer.identity(nick, seed) + reported)
            if account:
                challenge = peer.line()
                self.assertTrue(challenge.startswith(b'IGPA '))
                peer.send(b'HPAS ' + response(challenge[5:]))
            return peer

        def refused(peer, reason):
            self.assertEqual(peer.line(), b'ISTA 225 Share\\ssize\\s' + reason + b'\\sbytes FCBINF')
            self.assertTrue(peer.line().startswith(b'IQUI ' + peer.sid + b' '))

        owner = connect(b'OwnerADC', 16, 0, account=True)
        self.finish(owner)
        for key, value in (
            ('users.min_share', '1 KiB'), ('users.max_share', '8KiB'),
            ('users.min_share.guest', '512'), ('users.max_share.guest', '4KiB'),
            ('users.min_share.administrator', '3KiB'), ('users.max_share.administrator', '16KiB'),
            ('users.max_share.owner', '6KiB'),
        ):
            self.assertEqual(self.command(owner, f'!webadmin set {key} {value}'), rb'Saved\s' + key.encode())
        self.assertEqual(self.command(owner, '!webadmin set users.min_share 10KiB'), rb'Invalid\sWebAdmin\svalue')
        self.assertEqual(self.command(owner, '!webadmin set users.max_share 8EiB'), rb'Invalid\sWebAdmin\svalue')
        self.assertEqual(self.command(owner, '!webadmin get users.min_share'), b'users.min_share=1024')

        refused(connect(b'NoShare', 81, None), rb'is\sbelow\sthe\sminimum\sof\s1024')
        refused(connect(b'LowShare', 82, 1023), rb'is\sbelow\sthe\sminimum\sof\s1024')
        refused(connect(b'HighShare', 83, 4097), rb'exceeds\sthe\smaximum\sof\s4096')
        refused(connect(b'AdministratorADC', 13, 3071, account=True), rb'is\sbelow\sthe\sminimum\sof\s3072')
        refused(connect(b'AdministratorADC', 13, 8193, account=True), rb'exceeds\sthe\smaximum\sof\s8192')
        guest = connect(b'AllowedShare', 84, 4096)
        self.assertEqual(owner.line(), self.finish(guest))
        guest.send(b'BINF ' + guest.sid + b' SS')
        refused(guest, rb'is\sbelow\sthe\sminimum\sof\s1024')
        self.assertEqual(owner.line(), b'IQUI ' + guest.sid)

        administrator = connect(b'AdministratorADC', 13, 8192, account=True)
        self.assertEqual(owner.line(), self.finish(administrator))
        owner.send(b'BINF ' + owner.sid + b' SS6144')
        for peer in (owner, administrator):
            self.assertEqual(peer.line(), b'BINF ' + owner.sid + b' SS6144')
        owner.send(b'BINF ' + owner.sid + b' SS6145')
        refused(owner, rb'exceeds\sthe\smaximum\sof\s6144')
        self.assertEqual(administrator.line(), b'IQUI ' + owner.sid)
        hub.stop()

    def test_hub_help_information_and_owner_configuration_reload(self):
        root, ini, cert = self.config()
        profile = root / 'profile.ini'
        hublist = root / 'hublist.ini'
        motd = root / 'motd.txt'
        profile.write_text('name=Original\ndescription=Direct Connect\ntopic=\n', encoding='utf-8')
        hublist.write_text('[hublist]\nenabled=off\n', encoding='utf-8')
        for path in (profile, hublist):
            path.chmod(0o600)
        with ini.open('a', encoding='utf-8') as config:
            config.write('\n[hub]\nprofile_file=profile.ini\n[hublist]\nsettings_file=hublist.ini\n')
        endpoint, token = enable_api(ini, root)
        hub = Hub(self, '--config', str(ini))
        guest = self.peer(hub, cert)
        guest.login(b'CommandsGuest', 81, welcome=WELCOME)
        hello = self.command(guest, '!help')
        self.assertIn(rb'!help\s[command]', hello)
        self.assertIn(b'!hubinfo', hello)
        for hidden in (b'!webadmin', b'!restart', b'!reload', b'!sysinfo', b'+kick'):
            self.assertNotIn(hidden, hello)
        self.assertIn(rb'Hub:\sOriginal', self.command(guest, '!hubinfo'))
        denied = rb'This\scommand\srequires\san\sauthenticated\sOwner'
        for command in ('!restart', '!reload', '!sysinfo'):
            self.assertIn(denied, self.command(guest, command))

        administrator = self.peer(hub, cert)
        challenge = self.identify(administrator, b'AdministratorADC', 13)
        self.assertTrue(challenge.startswith(b'IGPA '))
        administrator.send(b'HPAS ' + response(challenge[5:]))
        self.assertEqual(guest.line(), self.finish(administrator))
        self.assertIn(denied, self.command(administrator, '!restart'))
        self.assertNotIn(b'!webadmin', self.command(administrator, '!help'))

        owner = self.peer(hub, cert)
        challenge = self.identify(owner, b'OwnerADC', 16)
        self.assertTrue(challenge.startswith(b'IGPA '))
        owner.send(b'HPAS ' + response(challenge[5:]))
        own_info = self.finish(owner)
        for observer in (guest, administrator):
            self.assertEqual(observer.line(), own_info)
        owner_help = self.command(owner, '!help')
        for command in (b'!hubinfo', b'!restart', b'!reload', b'!sysinfo', b'!webadmin', b'!banlist',
                        b'+kick', b'+mute', b'+unmute', b'+ban', b'+tempban', b'+unban'):
            self.assertIn(command, owner_help)
        details = self.command(owner, '!help webadmin')
        self.assertIn(rb"hub's\smain\schat", details)
        self.assertIn(rb'!webadmin\sget\sconfig', details)
        self.assertIn(rb'!webadmin\sset\shublist.registration_interval\s3600', details)
        host = self.command(owner, '!sysinfo')
        self.assertIn(rb'System:\sLinux', host)
        self.assertIn(rb'Architecture:\s', host)

        profile.write_text('name=Reloaded\ndescription=Direct Connect\ntopic=\n', encoding='utf-8')
        hublist.write_text('[hublist]\nregistration_interval=31536001\n', encoding='utf-8')
        refused = self.command(owner, '!reload')
        self.assertIn(rb'Configuration\sreload\srefused', refused)
        self.assertEqual(fetch_status(endpoint, token)['server']['hub_name'], 'Original')

        hublist.write_text('[hublist]\nregistration_interval=3600\n', encoding='utf-8')
        motd.write_text('Reloaded MOTD\n', encoding='utf-8')
        ini.write_text(ini.read_text().replace('welcome_message=Authentication ready.',
            'welcome_message=New welcome.\nmotd_file=motd.txt\npublic_enabled=off'), encoding='utf-8')
        owner.send(b'BMSG ' + owner.sid + b' !reload')
        reply = [owner.line(), owner.line()]
        self.assertEqual(owner.bot_reply(next(line for line in reply if line.startswith(b'DMSG '))), rb'Hub\sconfiguration\sreloaded')
        self.assertTrue(any(line.startswith(b'IINF ') and b'NIReloaded' in line for line in reply), reply)
        for observer in (guest, administrator):
            self.assertIn(b'NIReloaded', observer.line())
        self.assertEqual(fetch_status(endpoint, token, '/api/v1/hublist')['registration_interval'], 3600)
        self.assertIn(rb'ISTA 125 Chat\soperation\sis\sdisabled', self.command(guest, 'Regular chat'))
        self.assertIn(rb'Hub:\sReloaded', self.command(guest, '!hubinfo'))
        newcomer = self.peer(hub, cert)
        newcomer.login(b'ReloadNewcomer', 82, welcome=rb'IMSG New\swelcome.')
        self.assertTrue(newcomer.line().startswith(rb'IMSG Reloaded\sMOTD'))
        hub.stop()

    def test_owner_restarts_hub_and_recovers_from_a_listener_conflict(self):
        _, ini, cert = self.config()
        original = ini.read_text()
        hub = Hub(self, '--config', str(ini))
        pid = hub.process.pid

        def sign_in(seed):
            peer = self.peer(hub, cert)
            challenge = self.identify(peer, b'OwnerADC', seed)
            self.assertTrue(challenge.startswith(b'IGPA '))
            peer.send(b'HPAS ' + response(challenge[5:]))
            self.finish(peer)
            return peer

        def restart(peer):
            hub.log.clear()
            self.assertEqual(self.command(peer, '!restart'), rb'Hub\srestarting.\sReconnect\sin\sa\smoment.')
            self.assertEqual(peer.peer.recv(1), b'')
            tls_endpoint(hub)
            self.assertEqual(hub.process.pid, pid)

        owner = sign_in(16)
        with socket.socket() as occupied:
            occupied.bind(('127.0.0.1', 0))
            occupied.listen()
            ini.write_text(original.replace('adcs_listen=127.0.0.1:0',
                f'adcs_listen=127.0.0.1:{occupied.getsockname()[1]}'), encoding='utf-8')
            restart(owner)
            self.assertIn(b'Hub restart failed. Restoring previous startup settings.', hub.log)

        owner = sign_in(168)
        ini.write_text(original + '\n[users]\nmax_users=23\n', encoding='utf-8')
        restart(owner)
        owner = sign_in(169)
        self.assertIn(rb'Users:\s1\s/\s23', self.command(owner, '!hubinfo'))
        hub.log.clear()
        hub.stop()

    def test_sigterm_during_restart_socket_cleanup_prevents_next_generation(self):
        fixture = os.environ.get('DC24H_CORE_TEST_HUB')
        if not fixture:
            self.skipTest('Core restart fixture unavailable')
        root, ini, cert = self.config()
        endpoint, _ = enable_api(ini, root)
        with patch('network_process_tests.BINARY', fixture), patch.dict(os.environ, {'DC24H_TEST_PAUSE': 'restart'}):
            hub = Hub(self, '--config', str(ini), stdin=subprocess.PIPE)
        owner = self.peer(hub, cert)
        challenge = self.identify(owner, b'OwnerADC', 16)
        self.assertTrue(challenge.startswith(b'IGPA '))
        owner.send(b'HPAS ' + response(challenge[5:]))
        self.finish(owner)
        self.assertEqual(self.command(owner, '!restart'), rb'Hub\srestarting.\sReconnect\sin\sa\smoment.')
        self.assertTrue(select.select([hub.process.stdout], [], [], 5)[0])
        self.assertEqual(hub.process.stdout.readline(), b'restart\n')
        hub.process.send_signal(signal.SIGTERM)
        hub.wait_for(lambda: b'Received SIGTERM' in hub.log)
        _, tail = hub.process.communicate(input=b'x', timeout=5)
        hub.log.extend(tail)
        self.assertEqual(hub.process.returncode, 0, hub.log)
        self.assertEqual(hub.log.count(b'Starting dc24h.eu'), 1, hub.log)
        self.assertFalse(endpoint.exists())

    def test_live_mute_public_private_scope_and_restore(self):
        for secure in (False, True):
            with self.subTest(secure=secure):
                root, ini, cert = self.config(False)
                endpoint, token = enable_api(ini, root)
                hub = Hub(self, '--config', str(ini), '--log-connections', 'on')
                target = self.peer(hub, cert, secure)
                challenge = self.identify(target)
                target.send(b'HPAS ' + response(challenge[5:])); self.finish(target)
                witness = self.peer(hub, cert, not secure)
                witness.login(b'MuteWitness', 98, welcome=WELCOME)
                self.assertTrue(target.line().startswith(b'BINF ' + witness.sid))
                actor = self.peer(hub, cert, secure)
                challenge = self.identify(actor, b'ModeratorADC', 12)
                actor.send(b'HPAS ' + response(challenge[5:])); self.finish(actor)
                for peer in (target,witness):
                    self.assertTrue(peer.line().startswith(b'BINF ' + actor.sid))
                def change(command, notice):
                    actor.send(b'BMSG ' + actor.sid + b' ' + command)
                    self.assertEqual(target.line(), b'ISTA 000 ' + notice)
                    self.assertTrue(actor.line().startswith(b'ISTA 000 User\\s'))
                change(b'+mute\\sRegisteredADC\\spublic', b'Public\\schat\\smuted')
                target.send(b'BMSG ' + target.sid + b' SuppressedPublic ME1')
                self.assertEqual(target.line(), b'ISTA 125 Public\\schat\\sis\\smuted FCBMSG')
                wire=b'EMSG ' + target.sid + b' ' + witness.sid + b' AllowedPrivate PM' + target.sid
                target.send(wire);self.assertEqual(witness.line(),wire);self.assertEqual(target.line(),wire)
                change(b'+mute\\sRegisteredADC\\sprivate', b'Private\\schat\\smuted')
                target.send(b'EMSG ' + target.sid + b' ' + witness.sid + b' SuppressedPrivate PM' + target.sid + b' ME1')
                self.assertEqual(target.line(), b'ISTA 125 Private\\schat\\sis\\smuted FCEMSG')
                witness.send(b'BMSG ' + witness.sid + b' IncomingAllowed')
                for peer in (target,actor,witness):self.assertEqual(peer.line(),b'BMSG ' + witness.sid + b' IncomingAllowed')
                change(b'+unmute\\sRegisteredADC\\spublic', b'Public\\schat\\sunmuted')
                target.send(b'BMSG ' + target.sid + b' RestoredPublic')
                for peer in (target,actor,witness):self.assertEqual(peer.line(),b'BMSG ' + target.sid + b' RestoredPublic')
                target.send(b'DMSG ' + target.sid + b' ' + witness.sid + b' StillPrivateBlocked')
                self.assertEqual(target.line(), b'ISTA 125 Private\\schat\\sis\\smuted FCDMSG')
                change(b'+unmute\\sRegisteredADC', b'Public\\sand\\sprivate\\schat\\sunmuted')
                target.send(b'DMSG ' + target.sid + b' ' + witness.sid + b' RestoredPrivate')
                self.assertEqual(witness.line(),b'DMSG ' + target.sid + b' ' + witness.sid + b' RestoredPrivate')
                stats=fetch_status(endpoint,token)['mute']
                self.assertEqual(stats,dict(attempts='4',applied='2',cleared='2',refused='0',errors='0',notice_failures='0',public_blocked='1',private_blocked='2'))
                hub.stop()
                for secret in (b'+mute',b'+unmute',b'SuppressedPublic',b'SuppressedPrivate',PASSWORD,b'HPAS',b'IGPA'):
                    self.assertNotIn(secret,hub.log)

    def test_live_kick_private_command_notice_cleanup_and_fresh_login(self):
        for secure in (False, True):
            with self.subTest(secure=secure):
                root, ini, cert = self.config(False)
                endpoint, token = enable_api(ini, root)
                hub = Hub(self, '--config', str(ini), '--log-connections', 'on')
                target = self.peer(hub, cert, secure)
                challenge = self.identify(target)
                target.send(b'HPAS ' + response(challenge[5:])); self.finish(target)
                witness = self.peer(hub, cert, not secure)
                witness.login(b'KickWitness', 98, welcome=WELCOME)
                self.assertTrue(target.line().startswith(b'BINF ' + witness.sid))
                actor = self.peer(hub, cert, secure)
                challenge = self.identify(actor, b'ModeratorADC', 12)
                actor.send(b'HPAS ' + response(challenge[5:])); self.finish(actor)
                for peer in (target,witness):
                    self.assertTrue(peer.line().startswith(b'BINF ' + actor.sid))
                target.send(b'BMSG ' + target.sid + b' +kick\\sModeratorADC')
                self.assertTrue(target.line().startswith(b'ISTA 125 Kick\\sdenied'))
                target.send(b'DSCH ' + target.sid + b' ' + witness.sid + b' ANKickQuery TOKickToken')
                self.assertTrue(witness.line().startswith(b'DSCH '))
                self.assertEqual(fetch_status(endpoint,token)['search']['statistics']['tracked_searches'],1)
                actor.send(b'BMSG ' + actor.sid + b' +kick\\sRegisteredADC\\sPrivateKickReason')
                self.assertEqual(target.line(),b'ISTA 230 PrivateKickReason')
                self.assertEqual(target.line(),b'IQUI ' + target.sid + b' ID' + actor.sid + b' TL0 MSPrivateKickReason')
                self.assertEqual(target.peer.recv(1),b'')
                self.assertEqual(witness.line(),b'IQUI ' + target.sid)
                messages = {actor.line(), actor.line(), actor.line()}
                self.assertEqual(messages,{b'ISTA 000 Kick\\squeued;\\sawaiting\\saudit FCBMSG',
                    b'ISTA 000 User\\skicked;\\saudit\\ssaved FCBMSG',b'IQUI ' + target.sid})
                status=fetch_status(endpoint,token)
                self.assertEqual(status['kick']['succeeded'],'1')
                self.assertEqual(status['kick']['refused'],'1')
                self.assertEqual(status['search']['statistics']['tracked_searches'],0)
                again=self.peer(hub,cert,secure)
                challenge=self.identify(again)
                again.send(b'HPAS ' + response(challenge[5:]));self.finish(again)
                self.assertTrue(witness.line().startswith(b'BINF ' + again.sid))
                hub.stop()
                self.assertIn(b'event=kicked',hub.log)
                for secret in (b'PrivateKickReason',b'+kick',PASSWORD,b'HPAS',b'IGPA'):
                    self.assertNotIn(secret,hub.log)

    def test_live_ban_commands(self):
        for secure in (False, True):
            with self.subTest(secure=secure):
                hub, root, cert = self.hub(False)
                actor = self.peer(hub, cert, secure)
                challenge = self.identify(actor, b'OperatorADC', 15)
                actor.send(b'HPAS ' + response(challenge[5:])); self.finish(actor)
                for command, nick, seed in ((b'+ban', b'CommandGuest', 101), (b'+tempban', b'CommandTemp', 102)):
                    target = self.peer(hub, cert, secure)
                    target.peer.settimeout(8); actor.peer.settimeout(8)
                    target.login(nick, seed, welcome=WELCOME)
                    self.assertTrue(actor.line().startswith(b'BINF ' + target.sid))
                    target.send(b'BMSG ' + target.sid + b' +ban\\sOperatorADC')
                    self.assertTrue(target.line().startswith(b'ISTA 125 Ban\\sdenied'))
                    suffix = b'\\s60' if command == b'+tempban' else b''
                    actor.send(b'BMSG ' + actor.sid + b' ' + command + b'\\s' + nick + suffix + b'\\sCommandBanTest')
                    self.assertTrue(actor.line().startswith(b'ISTA 000 Moderation\\squeued'))
                    self.assertTrue(target.line().startswith(b'ISTA 232 ' if suffix else b'ISTA 231 '))
                    self.assertTrue(target.line().startswith(b'IQUI ' + target.sid))
                    self.assertEqual(target.peer.recv(1), b'')
                    lines = [actor.line(), actor.line()]
                    saved = next(line for line in lines if line.startswith(b'ISTA 000 Ban\\ssaved;\\sID\\s'))
                    self.assertIn(b'IQUI ' + target.sid, lines)
                    ban_id = saved.split(b'\\s')[-1].split(b' ')[0]
                    self.assertTrue(ban_id.isdigit())
                    actor.send(b'BMSG ' + actor.sid + b' +unban\\s' + ban_id)
                    self.assertTrue(actor.line().startswith(b'ISTA 000 Moderation\\squeued'))
                    self.assertTrue(actor.line().startswith(b'ISTA 000 Ban\\srevoked;\\sID\\s' + ban_id))
                    # The policy refresh is independent of the SQL acknowledgement.
                    time.sleep(2.5)
                hub.stop()
                self.assertNotIn(b'CommandBanTest', hub.log)

    def test_banlist_returns_all_pages_only_to_authorized_session(self):
        source = configparser.ConfigParser(interpolation=None)
        self.assertTrue(source.read(BASE))
        db_socket = source['database']['socket']
        self.assertTrue(Path(db_socket).is_socket())

        def sql(statement):
            result = subprocess.run(
                ['mariadb', '--no-defaults', '--skip-ssl', '--protocol=socket',
                 '--socket=' + db_socket, '--user=root', '--batch', 'dc24h'],
                input=statement, text=True, capture_output=True, timeout=8)
            self.assertEqual(result.returncode, 0, 'Disposable ban fixture update failed')

        reason = 'PagedBanListTest'
        self.addCleanup(sql, f"DELETE FROM dc24h_bans WHERE reason='{reason}';")
        owner = "(SELECT account_id FROM dc24h_account_identities WHERE nickname='OwnerADC')"
        subjects = [f'198.51.100.{number}' for number in range(1, 21)]
        records = []
        for i, subject in enumerate(subjects):
            expiry = ('NULL', 'UNIX_TIMESTAMP()+3600', '2', 'NULL')[i % 4]
            revoked_at, revoked_by, revision = ('3', owner, '2') if i % 4 == 3 else ('NULL', 'NULL', '1')
            records.append(f"('ip','{subject}','{reason}',1,{expiry},{owner},{revoked_at},{revoked_by},{revision})")
        sql('INSERT INTO dc24h_bans(kind,subject,reason,created_at,expires_at,created_by,revoked_at,revoked_by,revision) VALUES ' +
            ','.join(records))

        hub, _, cert = self.hub()
        guest = self.peer(hub, cert)
        guest.login(b'BanListGuest', 171, welcome=WELCOME)
        actor = self.peer(hub, cert)
        challenge = self.identify(actor, b'OperatorADC', 15)
        actor.send(b'HPAS ' + response(challenge[5:]))
        self.assertEqual(guest.line(), self.finish(actor))
        self.assertEqual(self.command(guest, '!banlist'), rb'Ban\slist\srequires\sthe\susers.ban\spermission')
        page = self.command(actor, '!banlist')
        pages = [page]
        while rb'End\sof\sban\slist.' not in page:
            self.assertLess(len(pages), 10)
            page = actor.bot_reply()
            pages.append(page)
        self.assertGreater(len(pages), 1)
        listing = rb'\n'.join(pages).split(rb'\n')
        states = ('permanent', 'temporary', 'expired', 'revoked')
        for i, subject in enumerate(subjects):
            fields = f'ip:{subject}\\s({states[i % 4]}'.encode()
            self.assertEqual(sum(fields in row and reason.encode() in row for row in listing), 1, subject)
        self.assertEqual(guest.pending, b'')
        guest.peer.settimeout(0.2)
        with self.assertRaises(TimeoutError):
            guest.peer.recv(1)
        hub.stop()
        self.assertNotIn(reason.encode(), hub.log)

    def test_role_grants_guest_policy_and_global_switches(self):
        for secure in (False, True):
            with self.subTest(secure=secure):
                hub, _, cert = self.hub(False, '[search]\nguest_queries=off\nguest_results=off\n'
                    '[transfers]\nguest_initiate=off\nguest_receive=off\n')
                observer = self.peer(hub, cert, secure)
                observer.login(b'RoleGuest', 99, welcome=WELCOME)
                registered = self.peer(hub, cert, secure)
                first = self.identify(registered)
                registered.send(b'HPAS ' + response(first[5:])); self.finish(registered)
                self.assertTrue(observer.line().startswith(b'BINF ' + registered.sid + b' '))
                moderator = self.peer(hub, cert, secure)
                first = self.identify(moderator, b'ModeratorADC', 12)
                moderator.send(b'HPAS ' + response(first[5:])); self.finish(moderator)
                for peer in (observer, registered):
                    self.assertTrue(peer.line().startswith(b'BINF ' + moderator.sid + b' '))
                for source in (observer, registered, moderator):
                    update = b'BINF ' + source.sid + b' SUTCP4'
                    source.send(update)
                    for peer in (observer, registered, moderator): self.assertEqual(peer.line(), update)
                observer.send(b'HSUP ADOPER')
                observer.send(b'DSCH ' + observer.sid + b' ' + moderator.sid + b' ANRoleGuest')
                self.assertTrue(observer.line().startswith(b'ISTA 125 Search\\soperation\\snot\\spermitted'))
                query = b'DSCH ' + registered.sid + b' ' + moderator.sid + b' ANRolePrivate TORoleToken'
                registered.send(query); self.assertEqual(moderator.line(), query)
                result = b'DRES ' + moderator.sid + b' ' + registered.sid + b' FN/file SI0 TR' + b'A'*39 + b' TORoleToken'
                moderator.send(result); self.assertEqual(registered.line(), result)
                transfer = b'DCTM ' + registered.sid + b' ' + moderator.sid + b' ADC/1.0 1511 RolePrivateTransfer'
                registered.send(transfer); self.assertEqual(moderator.line(), transfer)
                observer.send(b'DCTM ' + observer.sid + b' ' + moderator.sid + b' ADC/1.0 1511 RolePrivateDenied')
                self.assertTrue(observer.line().startswith(b'ISTA 125 Connection\\soperation\\snot\\spermitted'))
                # A public role claim is rejected instead of becoming authority.
                observer.send(b'BINF ' + observer.sid + b' CT4')
                self.assertTrue(observer.line().startswith(b'ISTA 2'))
                hub.stop()
                for value in (PASSWORD, b'HPAS', b'IGPA', b'RolePrivate'):
                    self.assertNotIn(value, hub.log)
                blocked, _, blocked_cert = self.hub(False, '[search]\nqueries_enabled=off\n[transfers]\nctm_enabled=off\n')
                peers = []
                for nickname, seed in ((b'AdministratorADC', 13), (b'RegisteredADC', 7)):
                    peer = self.peer(blocked, blocked_cert, secure)
                    challenge = self.identify(peer, nickname, seed)
                    peer.send(b'HPAS ' + response(challenge[5:])); self.finish(peer)
                    for earlier in peers: self.assertTrue(earlier.line().startswith(b'BINF ' + peer.sid + b' '))
                    peers.append(peer)
                admin, target = peers
                for source in peers:
                    update = b'BINF ' + source.sid + b' SUTCP4'
                    source.send(update)
                    for peer in peers: self.assertEqual(peer.line(), update)
                admin.send(b'DSCH ' + admin.sid + b' ' + target.sid + b' ANDisabled')
                self.assertTrue(admin.line().startswith(b'ISTA 125 Search\\soperation\\sis\\sdisabled'))
                admin.send(b'DCTM ' + admin.sid + b' ' + target.sid + b' ADC/1.0 1511 Disabled')
                self.assertTrue(admin.line().startswith(b'ISTA 125 Connection\\soperation\\sis\\sdisabled'))
                blocked.stop()

    def test_attempt_limits_shared_ip_account_and_recovery(self):
        policies = (
            ('attempts_per_ip=2\nattempts_per_account=100\n', ('127.0.0.1', '127.0.0.1', '127.0.0.1'), b'RegisteredADC', 7, '127.0.0.2'),
            ('attempts_per_ip=100\nattempts_per_account=2\n', ('127.0.0.1', '127.0.0.2', '127.0.0.3'), b'ModeratorADC', 12, '127.0.0.3'),
        )
        for policy, sources, allowed_nick, allowed_seed, allowed_source in policies:
            with self.subTest(policy=policy):
                root, ini, cert = self.config(False, policy='[authentication]\n' + policy +
                    'attempt_window_seconds=60\nattempts_per_second=100000\n')
                endpoint, token = enable_api(ini, root)
                hub = Hub(self, '--config', str(ini), '--log-connections', 'on')
                configured = fetch_status(endpoint, token)['configuration']
                self.assertTrue(configured['authentication']['enabled'])
                self.assertFalse(configured['authentication']['require_tls'])
                self.assertTrue(configured['database']['enabled'])
                self.assertEqual(configured['authentication']['attempt_window_seconds'], 60)
                for item in policy.strip().splitlines():
                    name, value = item.split('=')
                    self.assertEqual(configured['authentication'][name], int(value))
                self.assertNotIn(str(KEY), json.dumps(configured))
                for index, source in enumerate(sources):
                    peer = self.source_peer(hub, cert, source, index != 0)
                    first = self.identify(peer)
                    if index < 2:
                        self.assertTrue(first.startswith(b'IGPA '))
                        peer.send(b'HPAS ' + response(first[5:], b'Wrong ADC password!'))
                        self.failed(peer)
                    else:
                        # Throttled clients never receive a challenge or user list.
                        self.assertTrue(first.startswith(b'ISTA 223 '))
                        self.failed(peer, first)
                allowed = self.source_peer(hub, cert, allowed_source, True)
                first = self.identify(allowed, allowed_nick, allowed_seed)
                self.assertTrue(first.startswith(b'IGPA '))
                allowed.send(b'HPAS ' + response(first[5:])); self.finish(allowed)
                self.assertEqual(fetch_status(endpoint, token)['network']['security_closed'], 1)
                hub.stop()
                self.assertIn(b'event=authentication_limit', hub.log)
                self.assertEqual(hub.log.count(b'event=login_ready'), 1)
                for value in (PASSWORD, b'HPAS', b'IGPA', b'RegisteredADC', b'ModeratorADC', b'127.0.0.2', b'127.0.0.3'):
                    self.assertNotIn(value, hub.log)
        hub, _, cert = self.hub(False, '[authentication]\nattempts_per_ip=1\nattempts_per_account=1\n'
            'attempt_window_seconds=1\nattempts_per_second=100000\n')
        wrong = self.source_peer(hub, cert, '127.0.0.1', False)
        challenge = self.identify(wrong); self.assertTrue(challenge.startswith(b'IGPA '))
        wrong.send(b'HPAS ' + response(challenge[5:], b'Wrong ADC password!')); self.failed(wrong)
        time.sleep(1.1)
        recovered = self.source_peer(hub, cert, '127.0.0.1', True)
        fresh = self.identify(recovered); self.assertTrue(fresh.startswith(b'IGPA '))
        self.assertNotEqual(fresh, challenge)
        recovered.send(b'HPAS ' + response(fresh[5:])); self.finish(recovered)
        hub.stop()

    def test_attempt_limit_configuration_bounds(self):
        invalid = ('attempts_per_ip=0', 'attempts_per_ip=100001', 'attempts_per_account=0',
            'attempts_per_account=100001', 'attempts_per_second=0', 'attempts_per_second=100001',
            'attempt_window_seconds=0', 'attempt_window_seconds=3601', 'max_tracked_attempt_ips=0',
            'max_tracked_attempt_ips=65537', 'max_tracked_attempt_accounts=0', 'max_tracked_attempt_accounts=65537',
            'attempts_per_ip=-1', 'attempts_per_account=no', 'attempts_per_ip=2\nattempts_per_ip=3')
        with tempfile.TemporaryDirectory(prefix='dc24h-auth-limits-') as temp:
            ini = Path(temp) / 'hub.ini'
            for setting in invalid:
                ini.write_text('[authentication]\n' + setting + '\n')
                result = subprocess.run([BINARY, '--config', str(ini), '--check-config'], capture_output=True, timeout=3)
                self.assertEqual(result.returncode, 2, setting)
            ini.write_text('[authentication]\nattempts_per_ip=100000\nattempts_per_account=100000\n'
                'attempts_per_second=100000\nattempt_window_seconds=3600\n'
                'max_tracked_attempt_ips=65536\nmax_tracked_attempt_accounts=65536\n')
            result = subprocess.run([BINARY, '--config', str(ini), '--check-config'], capture_output=True, timeout=3)
            self.assertEqual(result.returncode, 0)

    def test_authenticated_disconnect_requires_fresh_login(self):
        hub, _, cert = self.hub(False)
        observer = self.peer(hub, cert, False)
        observer.login(b'SessionObserver', 110, welcome=WELCOME)
        previous = None
        for secure in (False, True):
            for _ in range(2):
                peer = self.peer(hub, cert, secure)
                first = self.identify(peer)
                self.assertTrue(first.startswith(b'IGPA '))
                challenge = first[5:]
                self.assertNotEqual(challenge, previous)
                # No new public session is published before its own fresh PAS.
                observer.peer.settimeout(0.05)
                with self.assertRaises(socket.timeout):
                    observer.peer.recv(1)
                observer.peer.settimeout(3)
                peer.send(b'HPAS ' + response(challenge))
                self.finish(peer)
                self.assertTrue(observer.line().startswith(b'BINF ' + peer.sid + b' '))
                peer.send(b'BMSG ' + peer.sid + b' FreshSession')
                self.assertEqual(peer.line(), b'BMSG ' + peer.sid + b' FreshSession')
                self.assertEqual(observer.line(), b'BMSG ' + peer.sid + b' FreshSession')
                peer.peer.close()
                self.assertEqual(observer.line(), b'IQUI ' + peer.sid)
                previous = challenge
        hub.stop()
        self.assertEqual(hub.log.count(b'event=login_ready'), 5)
        for value in (PASSWORD, b'HPAS', b'IGPA', b'FreshSession'):
            self.assertNotIn(value, hub.log)

    def test_beta08_revocation_is_enforced_after_controlled_hub_restart(self):
        """The account directory is a startup snapshot, not live-revocation authority.

        This test's BASE points exclusively at the parent process's disposable
        MariaDB instance. Only its seeded RegisteredADC row is altered, and it
        is restored before the parent runs its remaining integration tests.
        """
        source = configparser.ConfigParser(interpolation=None)
        self.assertTrue(source.read(BASE))
        db_socket = source['database']['socket']
        self.assertTrue(Path(db_socket).is_socket())

        def set_status(status, *, allow_already=False):
            self.assertIn(status, ('active', 'disabled'))
            # RegisteredADC is the ADC nickname, *not* the account row name
            # (the disposable credential fixture calls it AuthAccountOne).
            # Bind the revocation to its stored nickname/account relationship,
            # and refuse a no-op so the test cannot go falsely green again.
            sql = ("UPDATE dc24h.dc24h_accounts AS a "
                   "JOIN dc24h.dc24h_account_identities AS i ON i.account_id=a.id "
                   "SET a.status='" + status + "', a.revision=a.revision+1 "
                   "WHERE i.nickname='RegisteredADC' AND a.status<>'" + status + "'; "
                   "SELECT ROW_COUNT(); "
                   "SELECT a.status FROM dc24h.dc24h_accounts AS a "
                   "JOIN dc24h.dc24h_account_identities AS i ON i.account_id=a.id "
                   "WHERE i.nickname='RegisteredADC';")
            changed = subprocess.run(
                ['mariadb', '--no-defaults', '--skip-ssl', '--protocol=socket',
                 '--socket=' + db_socket, '--user=root', '--batch', '--skip-column-names'],
                input=sql, text=True, capture_output=True, timeout=8)
            self.assertEqual(changed.returncode, 0, 'Disposable account update failed')
            results = changed.stdout.splitlines()
            self.assertEqual(len(results), 2, 'Expected one mapped ADC account and one row-count proof')
            # No-op updates may occur only in best-effort cleanup, never in
            # the actual revoke/re-enable verification path.
            if allow_already:
                self.assertIn(results[0], ('0', '1'))
            else:
                self.assertEqual(results[0], '1', 'Revocation SQL affected no mapped account')
            self.assertEqual(results[1], status, 'Wrong disposable account state after update')

        _, ini, cert = self.config(False)
        try:
            hub = Hub(self, '--config', str(ini), '--log-connections', 'on')
            authenticated = self.peer(hub, cert, True)
            first = self.identify(authenticated)
            self.assertTrue(first.startswith(b'IGPA '))
            authenticated.send(b'HPAS ' + response(first[5:]))
            self.finish(authenticated)

            # beta-0.9.2: a partially applied/rolled-back owner transaction
            # must never be mistaken for a committed revocation generation.
            # The fixture uses its own disposable MariaDB socket and closes
            # the SQL connection before any subsequent hub transition.
            rollback_sql = (
                "START TRANSACTION; "
                "UPDATE dc24h.dc24h_accounts AS a "
                "JOIN dc24h.dc24h_account_identities AS i ON i.account_id=a.id "
                "SET a.status='disabled', a.revision=a.revision+1 "
                "WHERE i.nickname='RegisteredADC' AND a.status='active'; "
                "SELECT ROW_COUNT(); ROLLBACK; "
                "SELECT a.status FROM dc24h.dc24h_accounts AS a "
                "JOIN dc24h.dc24h_account_identities AS i ON i.account_id=a.id "
                "WHERE i.nickname='RegisteredADC';")
            rolled_back = subprocess.run(
                ['mariadb', '--no-defaults', '--skip-ssl', '--protocol=socket',
                 '--socket=' + db_socket, '--user=root', '--batch', '--skip-column-names'],
                input=rollback_sql, text=True, capture_output=True, timeout=8)
            self.assertEqual(rolled_back.returncode, 0, 'Disposable rollback failed')
            self.assertEqual(rolled_back.stdout.splitlines(), ['1', 'active'],
                             'Uncommitted revoke changed the durable snapshot')
            # The first registered nickname is deliberately still online.
            # A second login with the same nickname must be rejected by the
            # duplicate-nickname rule, regardless of the SQL rollback. Prove
            # that the original authenticated session itself still operates.
            marker = b'BMSG ' + authenticated.sid + b' RollbackStillActive'
            authenticated.send(marker)
            self.assertEqual(authenticated.line(), marker)

            set_status('disabled')
            # The running reactor is explicitly NOT claimed to hot-reload SQL.
            # The operator must stop it, which disconnects existing sessions.
            hub.stop()
            try:
                self.assertEqual(authenticated.peer.recv(1), b'')
            except ssl.SSLEOFError:
                pass  # A TLS endpoint may omit close_notify on termination.

            revoked_hub = Hub(self, '--config', str(ini), '--log-connections', 'on')
            for tls in (False, True):
                revoked = self.peer(revoked_hub, cert, tls)
                self.failed(revoked, self.identify(revoked))
            revoked_hub.stop()

            # The next controlled restart loads the newly enabled snapshot.
            set_status('active')
            recovered_hub = Hub(self, '--config', str(ini), '--log-connections', 'on')
            recovered = self.peer(recovered_hub, cert, True)
            fresh = self.identify(recovered)
            self.assertTrue(fresh.startswith(b'IGPA '))
            self.assertNotEqual(fresh, first)
            recovered.send(b'HPAS ' + response(fresh[5:]))
            self.finish(recovered)
            recovered_hub.stop()
            for server in (hub, revoked_hub, recovered_hub):
                for secret in (PASSWORD, b'HPAS', b'IGPA'):
                    self.assertNotIn(secret, server.log)
        finally:
            set_status('active', allow_already=True)

    def test_wrong_key_refuses_startup_and_config_aliases(self):
        root, ini, _ = self.config(key=Path(str(KEY) + '.wrong'))
        result = subprocess.run([BINARY, '--config', str(ini)], capture_output=True, timeout=5)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(b'Network listening on', result.stderr)
        self.assertNotIn(str(KEY).encode(), result.stderr)
        root, ini, _ = self.config()
        original = ini.read_text()
        check = subprocess.run([BINARY, '--config', str(ini), '--check-config'], capture_output=True, timeout=3)
        self.assertEqual(check.returncode, 0, check.stderr)
        for replacement in (root / 'missing.key', BASE, Path(str(KEY) + '.malformed')):
            if replacement.name.endswith('.malformed'):
                replacement.write_text('z' * 64)
                replacement.chmod(0o600)
            ini.write_text(original.replace(str(KEY), str(replacement)))
            check = subprocess.run([BINARY, '--config', str(ini), '--check-config'], capture_output=True, timeout=3)
            self.assertEqual(check.returncode, 2)
            self.assertNotIn(str(replacement).encode(), check.stderr)
        ini.write_text(original)
        for line in ('[authentication]\nenabled=on\n', '[authentication]\nenabled=on\nkey_file=missing.key\nrequire_tls=off\n'):
            invalid = root / 'invalid.ini'
            invalid.write_text('[network]\nlisten=127.0.0.1:0\n' + line)
            check = subprocess.run([BINARY, '--config', str(invalid), '--check-config'], capture_output=True, timeout=3)
            self.assertEqual(check.returncode, 2)

    def test_real_ncdc_kick_adc_and_adcs(self):
        self.test_real_ncdc_password_rejection_then_normal_adc_and_adcs(kick=True)

    def test_real_ncdc_mute_adc_and_adcs(self):
        self.test_real_ncdc_password_rejection_then_normal_adc_and_adcs(mute=True)

    def test_real_ncdc_password_rejection_then_normal_adc_and_adcs(self, kick=False, mute=False):
        for secure in (True, False):
            hub, root, cert = self.hub(require_tls=secure)
            session = root / 'ncdc'
            initialized = Client(self, session)
            initialized.command(b'/quit')
            initialized.process.wait(timeout=3)
            initialized.close()
            # Deterministic private client identity matches the enrolled fixture.
            pid, cid = pair(7)
            with sqlite3.connect(session / 'db.sqlite3') as db:
                for name, value in (('pid', pid.decode()), ('cid', cid.decode()), ('nick', 'RegisteredADC')):
                    db.execute('UPDATE vars SET value=? WHERE name=? AND hub=0', (value, name))
            client = Client(self, session)
            observer = self.peer(hub, cert, False)
            observer.login(b'NcdcObserver', 101, welcome=WELCOME)
            if secure:
                # Both listeners exist; use the explicitly selected TLS endpoint.
                import re
                hub.wait_for(lambda: b'ADCS listening on' in hub.log)
                port = int(re.search(rb'ADCS listening on 127\.0\.0\.1:(\d+)', hub.log)[1])
            else:
                port = hub.endpoints[0][1]
            scheme = b'adcs' if secure else b'adc'
            start = len(client.screen)
            client.command(b'/open authenticated ' + scheme + b'://127.0.0.1:' + str(port).encode() + b'/')
            client.wait_screen(b'password', start, hub)
            start = len(client.screen)
            client.command(b'/password Wrong ADC password!')
            client.wait_screen(b'authentication failed', start, hub)
            start = len(client.screen)
            client.command(b'/reconnect')
            client.wait_screen(b'password', start, hub)
            client.command(b'/password ' + PASSWORD)
            client.wait(lambda: hub.log.count(b'event=login_ready') == 2, hub)
            client.wait_screen(b'authentication ready.', hub=hub)
            self.assertTrue(observer.line().startswith(b'BINF '))
            client.command(b'NcdcAuthenticatedChat')
            expected = b'NcdcAuthenticatedChat'
            observer.peer.settimeout(0.05)
            received = bytearray()
            deadline = time.monotonic() + 5
            while expected not in received:
                self.assertLess(time.monotonic(), deadline, 'Authenticated ncdc chat missing')
                client.poll(hub)
                try:
                    received.extend(observer.peer.recv(4096))
                except socket.timeout:
                    pass
            if kick:
                moderator = self.peer(hub, cert, secure)
                challenge = self.identify(moderator, b'ModeratorADC', 12)
                moderator.send(b'HPAS ' + response(challenge[5:])); self.finish(moderator)
                start = len(client.screen)
                moderator.send(b'BMSG ' + moderator.sid + b' +kick\\sRegisteredADC\\sNcdcKickNotice')
                client.wait_screen(b'ncdckicknotice', start, hub)
                client.wait(lambda: b'event=kicked' in hub.log, hub)
            if mute:
                moderator = self.peer(hub, cert, secure)
                challenge = self.identify(moderator, b'ModeratorADC', 12)
                moderator.send(b'HPAS ' + response(challenge[5:])); self.finish(moderator)
                start = len(client.screen)
                moderator.send(b'BMSG ' + moderator.sid + b' +mute\\sRegisteredADC')
                self.assertTrue(moderator.line().startswith(b'ISTA 000 User\\smuted'))
                client.command(b'NcdcMutedMessage')
                client.wait_screen(b'chat is muted', start, hub)
                start = len(client.screen)
                moderator.send(b'BMSG ' + moderator.sid + b' +unmute\\sRegisteredADC')
                self.assertTrue(moderator.line().startswith(b'ISTA 000 User\\sunmuted'))
                client.command(b'NcdcUnmutedMessage')
                client.wait_screen(b'ncdcunmutedmessage', start, hub)
                observed=bytearray(observer.pending);observer.pending=b''
                deadline=time.monotonic()+5
                while b'NcdcUnmutedMessage' not in observed:
                    self.assertLess(time.monotonic(),deadline,'Unmuted ncdc message missing')
                    client.poll(hub)
                    try:observed.extend(observer.peer.recv(4096))
                    except socket.timeout:pass
                self.assertNotIn(b'NcdcMutedMessage',observed)
            client.command(b'/quit')
            client.process.wait(timeout=3)
            client.close()
            hub.stop()
            for value in (PASSWORD, b'HPAS', b'IGPA', b'NcdcAuthenticatedChat'):
                self.assertNotIn(value, hub.log)


if __name__ == '__main__':
    unittest.main()
