"""Real private Unix HTTP API: framing, auth, limits, privacy and lifecycle."""
import json
import os
import platform
import re
from pathlib import Path
import secrets
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlencode

from network_process_tests import Hub, BINARY, drain_until_eof
from api_support import enable_api, fetch_status
from adc_login_process_tests import Peer, pair
from tls_support import connect_tls, credentials


class Fixture:
    def __init__(self, case, extra=''):
        self.case = case
        self.temp = tempfile.TemporaryDirectory(prefix='dc24h-api-')
        case.addCleanup(self.temp.cleanup)
        self.folder = Path(self.temp.name)
        self.ini = self.folder / 'hub.ini'
        self.ini.write_text('[network]\nlisten=127.0.0.1:0\n')
        self.endpoint, self.token = enable_api(self.ini, self.folder)
        with self.ini.open('a') as stream:
            stream.write(extra)
        self.hub = None

    def start(self, *args):
        pattern = re.compile('Sieć nasłuchuje na '.encode() + rb'(\[[^\]]+\]|[^ :]+):([0-9]+)') if 'pl' in args else None
        self.hub = Hub(self.case, '--config', str(self.ini), *args, **({'ready_pattern': pattern} if pattern else {}))
        return self.hub

    def connect(self):
        peer = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        peer.settimeout(3)
        peer.connect(str(self.endpoint))
        self.case.addCleanup(peer.close)
        return peer

    def request(self, method='GET', target='/api/v1/status', auth=True, headers='', body='', fragments=False, raw=None,
                response_limit=12 * 1024):
        data = raw if raw is not None else (method + ' ' + target + ' HTTP/1.1\r\nHost: local\r\n' +
            ('Authorization: Bearer ' + self.token + '\r\n' if auth else '') + headers + '\r\n' + body).encode()
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as peer:
            peer.settimeout(3); peer.connect(str(self.endpoint))
            if fragments:
                for value in data:
                    peer.sendall(bytes([value]))
            else:
                peer.sendall(data)
            response = bytearray()
            while True:
                try:
                    part = peer.recv(16384)
                except ConnectionResetError:
                    break
                if not part:
                    break
                response.extend(part)
                self.case.assertLess(len(response), response_limit)
        return bytes(response)

    def decode(self, raw, expected=200, head=False):
        headers, body = raw.split(b'\r\n\r\n', 1)
        status_line, *lines = headers.decode('ascii').split('\r\n')
        self.case.assertEqual(int(status_line.split()[1]), expected, raw)
        fields = dict(line.lower().split(': ', 1) for line in lines)
        self.case.assertEqual(fields['connection'], 'close')
        self.case.assertEqual(fields['cache-control'], 'no-store')
        self.case.assertEqual(fields['content-type'], 'application/json; charset=utf-8')
        self.case.assertEqual(fields['x-content-type-options'], 'nosniff')
        self.case.assertEqual(len(body), 0 if head else int(fields['content-length']))
        return fields, None if head else json.loads(body)


class ApiProcessTests(unittest.TestCase):
    def test_hub_name_is_public_live_and_persistent(self):
        fx = Fixture(self, '\n[hub]\nname_file=hub-name.txt\n[network]\nadcs_listen=127.0.0.1:0\n'
                           '[tls]\ncertificate=certificate.pem\nprivate_key=private.pem\n')
        certificate, _ = credentials(fx.folder)
        name_file = fx.folder / 'hub-name.txt'
        name_file.write_text('Polska\n', encoding='utf-8')
        name_file.chmod(0o600)
        hub = fx.start()
        peer = Peer(self, hub.connect())
        frames = peer.login(b'HubNameTester', 42, hub_name=b'Polska')
        self.assertIn(b' NIPolska ', frames[0])
        secure_peer = Peer(self, connect_tls(self, hub, certificate))
        self.assertIn(b' NIPolska ', secure_peer.login(b'SecureNameTester', 43, hub_name=b'Polska')[0])
        self.assertTrue(peer.line().startswith(b'BINF ' + secure_peer.sid + b' '))

        route = '/api/v1/hub/name'
        _, initial = fx.decode(fx.request(target=route))
        self.assertEqual(initial, {'name': 'Polska', 'editable': True})

        def update(name, *, auth=True, status=200):
            body = urlencode({'name': name})
            headers = f'Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {len(body)}\r\n'
            return fx.decode(fx.request('POST', route, auth=auth, headers=headers, body=body), status)[1]

        update('Europe', auth=False, status=401)
        update('Europe\nNowa linia', status=400)
        self.assertEqual(name_file.read_text(), 'Polska\n')
        updated = 'Europe Północ'
        expected_inf = ' NIEurope\\sPółnoc '.encode()
        self.assertEqual(update(updated), {'name': updated, 'editable': True})
        self.assertIn(expected_inf, peer.line())
        self.assertIn(expected_inf, secure_peer.line())
        snapshot = fetch_status(fx.endpoint, fx.token)['server']
        self.assertEqual(snapshot['hub_name'], updated)
        self.assertEqual(snapshot['name'], 'dc24h.eu')
        self.assertEqual(snapshot['version'], '0.9.20-rc.2+build.58')
        self.assertEqual(name_file.read_text(), updated + '\n')
        hub.stop()

        restarted = Peer(self, fx.start().connect())
        self.assertIn(expected_inf, restarted.login(b'NewNameTester', 44, hub_name=updated.encode())[0])

    def test_hub_description_and_topic_are_published_and_persisted(self):
        fx = Fixture(self, '\n[hub]\nprofile_file=hub-profile.ini\n')
        profile_file = fx.folder / 'hub-profile.ini'
        profile_file.write_text('name=Polska\ndescription=Direct Connect Polska\ntopic=Rozmowy\n', encoding='utf-8')
        profile_file.chmod(0o600)
        hub = fx.start()
        peer = Peer(self, hub.connect())
        info, bot, *_ = peer.login(b'ProfileTester', 45, hub_name=b'Polska')
        self.assertIn(rb'DEDirect\sConnect\sPolska', info)
        self.assertIn(b'NIdc24h.eu', bot)
        self.assertEqual(peer.line(), rb'IMSG Topic:\sRozmowy')

        route = '/api/v1/hub/profile'
        defaults = {'bot_nickname': 'dc24h.eu', 'bot_description': 'Hub command bot', 'send_user_info': 0}
        initial = {'name': 'Polska', 'description': 'Direct Connect Polska', 'topic': 'Rozmowy', **defaults, 'editable': True}
        self.assertEqual(fx.decode(fx.request(target=route))[1], initial)

        def update(target=route, expected=200, **values):
            body = urlencode(values)
            headers = f'Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {len(body)}\r\n'
            return fx.decode(fx.request('POST', target, headers=headers, body=body), expected)[1]

        update(expected=400, name='Polska', description='Zażółć\ntest', topic='Środa')
        update(expected=400, name='Polska', description='Opis', topic='ę' * 129)
        self.assertEqual(fx.decode(fx.request(target=route))[1], initial)
        saved = {'name': 'Polska', 'description': 'Polska Północ', 'topic': 'Środowe rozmowy'}
        self.assertEqual(update(**saved), {**saved, **defaults, 'editable': True})
        self.assertIn(' DEPolska\\sPółnoc'.encode(), peer.line())
        self.assertEqual(peer.line(), 'IMSG Topic:\\sŚrodowe\\srozmowy'.encode())
        update(expected=400, **saved, bot_nickname='ProfileTester')
        update(expected=400, **saved, bot_nickname='Invalid Bot', bot_description='Help')
        bot_profile = {'bot_nickname': 'ProfileTester', 'bot_description': 'Pomoc huba'}
        self.assertEqual(update(**saved, **bot_profile), {**saved, **bot_profile, 'send_user_info': 0, 'editable': True})
        bot_prefix = b'BINF ' + peer.bot_sid + b' '
        self.assertEqual(peer.line(), bot_prefix + rb'DEPomoc\shuba')
        # A live user's nickname is reserved for the bot after the user releases it.
        peer.send(b'BINF ' + peer.sid + b' NIProfileRenamed')
        self.assertEqual(peer.line(), b'BINF ' + peer.sid + b' NIProfileRenamed')
        self.assertEqual(peer.line(), bot_prefix + b'NIProfileTester')
        peer.send(b'BMSG ' + peer.sid + b' !help')
        self.assertIn(rb'!help\s[command]', peer.bot_reply())

        snapshot = fetch_status(fx.endpoint, fx.token)['server']
        self.assertEqual(snapshot['hub_description'], saved['description'])
        self.assertEqual(snapshot['hub_topic'], saved['topic'])
        self.assertEqual(snapshot['bot_nickname'], bot_profile['bot_nickname'])
        self.assertEqual(snapshot['bot_description'], bot_profile['bot_description'])
        self.assertTrue(snapshot['hub_profile_editable'])

        self.assertEqual(update('/api/v1/hub/name', name='Europe'), {'name': 'Europe', 'editable': True})
        self.assertIn(b' NIEurope ', peer.line())
        hub.stop()
        restarted = Peer(self, fx.start().connect())
        restart_info, restart_bot, *_ = restarted.login(b'ProfileReload', 46, hub_name=b'Europe')
        self.assertIn(' DEPolska\\sPółnoc'.encode(), restart_info)
        self.assertIn(b'NIProfileTester', restart_bot)
        self.assertEqual(restarted.line(), 'IMSG Topic:\\sŚrodowe\\srozmowy'.encode())
        self.assertEqual(update(**{**saved, 'name': 'Europe', 'topic': ''})['topic'], '')
        self.assertEqual(restarted.line(), rb'IMSG Topic\scleared.')
        contents = profile_file.read_text(encoding='utf-8')
        self.assertIn('\ntopic=\nbot_nickname=ProfileTester\nbot_description=Pomoc huba\n', contents)
        self.assertNotIn('send_user_info=', contents)

    def test_static_hub_profile_is_available_through_api(self):
        fx = Fixture(self, '\n[hub]\nname=Europe\ndescription=European hub\ntopic=Music\nsend_user_info=1\n')
        fx.start()
        self.assertEqual(fx.decode(fx.request(target='/api/v1/hub/profile'))[1],
                         {'name': 'Europe', 'description': 'European hub', 'topic': 'Music',
                          'bot_nickname': 'dc24h.eu', 'bot_description': 'Hub command bot',
                          'send_user_info': 1, 'editable': False})

    def test_login_user_info_is_private_live_and_persistent(self):
        fx = Fixture(self, '\n[hub]\nprofile_file=hub-profile.ini\n[network]\nadcs_listen=127.0.0.1:0\n'
                           '[tls]\ncertificate=certificate.pem\nprivate_key=private.pem\n')
        cert, _ = credentials(fx.folder)
        name, description = 'Notice Hub', 'Direct Connect'
        profile = fx.folder / 'hub-profile.ini'
        profile.write_text(f'name={name}\ndescription={description}\ntopic=\n')
        profile.chmod(0o600)
        hub = fx.start()
        route = '/api/v1/hub/profile'

        def save(expected=200, **values):
            body = urlencode({'name': name, 'description': description, 'topic': '', **values})
            headers = f'Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {len(body)}\r\n'
            return fx.decode(fx.request('POST', route, headers=headers, body=body), expected)[1]

        def expect_help(peer):
            peer.send(b'BMSG ' + peer.sid + b' !help')
            self.assertIn(rb'!help\s[command]', peer.bot_reply())

        def expect_notice(peer, nickname, hub_tls, client_tls, client_nat):
            notice = peer.bot_reply().decode().replace(r'\s', ' ').replace(r'\n', '\n')
            self.assertEqual(notice, f'Your connection details:\n\n[~] Username: {nickname}\n[~] IP: 127.0.0.1'
                             '\n[~] Country: No data\n[~] City: No data'
                             f'\n[~] Hub TLS: {hub_tls}\n[~] Client TLS: {client_tls}\n[~] Client NAT: {client_nat}')

        watcher = Peer(self, hub.connect())
        watcher.login(b'Watcher', 47, hub_name=name.encode())
        expect_help(watcher)
        self.assertEqual(fetch_status(fx.endpoint, fx.token)['server']['hub_send_user_info'], 0)
        save(expected=400, send_user_info='2')
        self.assertEqual(save(send_user_info='1')['send_user_info'], 1)
        self.assertEqual(save()['send_user_info'], 1)

        plain = Peer(self, hub.connect())
        plain.handshake()
        plain.send(plain.identity(b'NoticeADC', 48) + b' SUADCS,NATT')
        plain.read_roster()
        plain.read_welcome(b'NoticeADC', name.encode())
        expect_notice(plain, 'NoticeADC', 'No', 'Yes', 'Yes')
        expect_help(plain)
        self.assertTrue(watcher.line().startswith(b'BINF ' + plain.sid))
        expect_help(watcher)

        hub.stop()
        hub = fx.start()
        secure = Peer(self, connect_tls(self, hub, cert, ssl.TLSVersion.TLSv1_3))
        secure.login(b'NoticeADCS', 49, hub_name=name.encode())
        expect_notice(secure, 'NoticeADCS', '1.3', 'No', 'No')
        self.assertEqual(save(send_user_info='0')['send_user_info'], 0)
        disabled = Peer(self, hub.connect())
        disabled.login(b'NoticeDisabled', 50, hub_name=name.encode())
        expect_help(disabled)

    def test_share_limits_api_persists_global_and_role_settings(self):
        fx = Fixture(self, '\n[hub]\nprofile_file=hub-profile.ini\n[users]\nmin_share=512MiB\n')
        profile = fx.folder / 'hub-profile.ini'
        profile.write_text('name=Share Hub\ndescription=Direct Connect\ntopic=\n', encoding='utf-8')
        profile.chmod(0o600)
        hub = fx.start()
        route = '/api/v1/hub/share-limits'

        def save(path=route, auth=True, status=200, **values):
            body = urlencode(values)
            headers = f'Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {len(body)}\r\n'
            return fx.decode(fx.request('POST', path, headers=headers, body=body, auth=auth), status)[1]

        initial = fx.decode(fx.request(target=route))[1]
        self.assertTrue(initial['editable'])
        self.assertEqual(initial['limits']['global'], {'min_share': str(512 << 20), 'max_share': '0'})
        save(auth=False, status=401, scope='global', min_share='0', max_share='1GiB')
        save(scope='global', min_share='0', max_share='64GiB')
        roles = save(scope='administrator', min_share='2 GiB', max_share='128GiB')['limits']
        self.assertEqual(roles['global'], {'min_share': '0', 'max_share': str(64 << 30)})
        self.assertEqual(roles['administrator'], {'min_share': str(2 << 30), 'max_share': str(128 << 30)})
        self.assertEqual(roles['guest'], {'min_share': '0', 'max_share': '0'})
        self.assertEqual(save(status=400, scope='guest', min_share='65GiB', max_share='0')['error'], 'invalid_share_limits')
        save(status=400, scope='unknown', min_share='0', max_share='0')
        save('/api/v1/hub/profile', name='Saved Hub', description='', topic='',
             bot_nickname='ShareBot', bot_description='Help')
        self.assertEqual(fetch_status(fx.endpoint, fx.token)['server']['share_limits'], roles)
        hub.stop()
        fx.start()
        self.assertEqual(fx.decode(fx.request(target=route))[1], {'limits': roles, 'editable': True})

    def test_user_limits_api_keeps_unedited_ini_defaults_and_persists_overrides(self):
        fx = Fixture(self, '\n[hub]\nprofile_file=hub-profile.ini\n[users]\nmax_users=4\nmax_users_0=1\n')
        profile = fx.folder / 'hub-profile.ini'
        profile.write_text('name=Limits Hub\ndescription=Direct Connect\ntopic=\n', encoding='utf-8')
        profile.chmod(0o600)
        hub = fx.start()
        route = '/api/v1/hub/user-limits'

        def limits():
            return fx.decode(fx.request(target=route))[1]['limits']

        def save(scope, max_users, *, auth=True, status=200):
            body = urlencode(dict(scope=scope, max_users=max_users))
            headers = f'Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {len(body)}\r\n'
            return fx.decode(fx.request('POST', route, headers=headers, body=body, auth=auth), status)[1]

        self.assertEqual((limits()['global'], limits()['guest']), (4, 1))
        save('global', '5', auth=False, status=401)
        save('global', '0', status=400)
        save('owner', '65536', status=400)
        saved = save('guest', '3')['limits']
        self.assertEqual((saved['global'], saved['guest']), (4, 3))
        self.assertEqual(fetch_status(fx.endpoint, fx.token)['server']['user_limits'], saved)
        hub.stop()

        fx.ini.write_text(fx.ini.read_text().replace('max_users=4', 'max_users=6'))
        hub = fx.start()
        self.assertEqual((limits()['global'], limits()['guest']), (6, 3))
        save('global', '7')
        save('guest', '0')
        hub.stop()
        fx.start()
        self.assertEqual((limits()['global'], limits()['guest']), (7, 0))

    def test_hublist_settings_pinger_and_local_registration_destination(self):
        fx = Fixture(self, '\n[hub]\nname=Europe\ndescription=Direct Connect Europa\n'
                           '[hublist]\nsettings_file=hublist.ini\n[users]\nmax_users=32\nmin_share=1024\nmax_share=2048\n'
                           '[network]\nadcs_listen=127.0.0.1:0\n'
                           '[tls]\ncertificate=certificate.pem\nprivate_key=private.pem\n')
        cert, _ = credentials(fx.folder)
        settings = fx.folder / 'hublist.ini'
        settings.write_text('[hublist]\nenabled=off\n', encoding='utf-8')
        settings.chmod(0o600)
        hub = fx.start()
        peer = Peer(self, hub.connect())
        peer.login(b'PublicShare', 54, hub_name=b'Europe', share=1024)
        peer.send(b'BINF ' + peer.sid + b' SF27')
        self.assertEqual(peer.line(), b'BINF ' + peer.sid + b' SF27')
        path = '/api/v1/hublist'
        initial = fx.decode(fx.request(target=path))[1]
        self.assertFalse(initial['enabled'])
        self.assertTrue(initial['editable'])
        fx.decode(fx.request(target=path, auth=False), 401)

        with socket.socket() as destination:
            destination.bind(('127.0.0.1', 0))
            destination.listen()
            destination.settimeout(.2)
            target = f'http://127.0.0.1:{destination.getsockname()[1]}/register'
            values = {'enabled': 'on', 'ping_enabled': 'on', 'register_on_startup': 'on',
                      'registration_interval': '0', 'targets': target, 'address': 'adcs://hub.example.test:1512',
                      'website': 'https://hub.example.test', 'network': 'Europe Network', 'owner': 'Public Owner',
                      'published': 'website network software users total_share total_files minimum_share maximum_share maximum_users uptime minimum_slots'}

            def save(expected=200, **changes):
                body = urlencode({**values, **changes})
                head = f'Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {len(body)}\r\n'
                return fx.decode(fx.request('POST', path, body=body, headers=head), expected)[1]

            save(400, targets='https://owner:secret@hub.example.test/register')
            self.assertEqual(settings.read_text(), '[hublist]\nenabled=off\n')
            self.assertIsNone(save()['registration'])
            with self.assertRaises(TimeoutError):
                destination.accept()

            for encrypted in (False, True):
                probe = Peer(self, connect_tls(self, hub, cert) if encrypted else hub.connect())
                probe.send(b'HSUP ADBASE ADTIGR ADPING')
                self.assertEqual(probe.line(), b'ISUP ADBASE ADTIGR ADPING')
                sid = probe.line()
                self.assertRegex(sid, rb'^ISID [A-Z2-7]{4}$')
                probe.sid = sid[5:]
                info = probe.line()
                self.assertTrue(info.startswith(b'IINF '))
                fields = {part[:2]: part[2:] for part in info.split()[1:]}
                for key, value in {
                    b'NI': b'Europe', b'DE': rb'Direct\sConnect\sEuropa', b'AP': b'dc24h.eu',
                    b'HH': b'adcs://hub.example.test:1512', b'WS': b'https://hub.example.test',
                    b'NE': rb'Europe\sNetwork', b'UC': b'1', b'SS': b'1024', b'SF': b'27', b'MC': b'32',
                    b'MS': b'1024', b'XS': b'2048',
                }.items():
                    self.assertEqual(fields[key], value)
                self.assertTrue(fields[b'UP'].isdigit())
                self.assertTrue({b'VE', b'OW', b'ML'}.isdisjoint(fields))
                self.assertEqual(fetch_status(fx.endpoint, fx.token)['users']['online'], 1)
                if encrypted:
                    # The normal login continues directly with the roster.
                    probe.send(probe.identity(b'ListingGuest', 55) + b' SS1024')
                    self.assertTrue(probe.line().startswith(b'BINF ' + peer.sid + b' '))
                    self.assertTrue(probe.line().startswith(b'BINF ' + peer.bot_sid + b' '))
                    self.assertTrue(probe.line().startswith(b'BINF ' + probe.sid + b' '))
                    probe.read_welcome(b'ListingGuest', b'Europe')
                    self.assertTrue(peer.line().startswith(b'BINF ' + probe.sid + b' '))
                probe.peer.close()

            save(registration_interval='60')
            for _ in range(40):
                current = fx.decode(fx.request(target=path))[1]['registration']
                if current is not None:
                    break
                time.sleep(.05)
            self.assertIsNotNone(current)
            self.assertEqual(current['attempts'], [{'target': target, 'outcome': 'unavailable'}])
            with self.assertRaises(TimeoutError):
                destination.accept()
            save(registration_interval='0', ping_enabled='off')
            hub.stop()

        fx.start()
        persisted = fx.decode(fx.request(target=path))[1]
        self.assertEqual((persisted['registration_interval'], persisted['ping_enabled']), (0, False))
        normal = Peer(self, fx.hub.connect())
        normal.login(b'NormalGuest', 56, hub_name=b'Europe', share=1024)

    def test_numbered_hublist_entries_preserve_indices_across_restart(self):
        fx = Fixture(self, '\n[hublist]\nsettings_file=hublist.ini\n')
        settings = fx.folder / 'hublist.ini'
        original = 'https://registry.example.test/register'
        settings.write_text(f'[hublist]\nenabled=off\ntargets={original}\n', encoding='utf-8')
        settings.chmod(0o600)
        hub = fx.start()
        path = '/api/v1/hublist'

        def edit(slot, action='add', field='entry', value='', expected=200, auth=True):
            body = urlencode(dict(action=action, slot=slot, field=field, value=value))
            headers = f'Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {len(body)}\r\n'
            return fx.decode(fx.request('POST', path + '/entry', body=body, headers=headers, auth=auth), expected)[1]

        def resize(limit, expected=200, auth=True):
            body = urlencode(dict(max_entries=limit))
            headers = f'Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {len(body)}\r\n'
            return fx.decode(fx.request('POST', path + '/limit', body=body, headers=headers, auth=auth), expected)[1]

        initial = fx.decode(fx.request(target=path))[1]
        self.assertEqual(initial['max_entries'], 5)
        self.assertEqual(initial['entries'], [{'address': original, 'port': 443, 'target': original}] + [None] * 4)
        self.assertEqual(initial['targets'], [original])
        edit(1, auth=False, expected=401)
        edit(6, expected=400)
        edit(2, field='port', value='65536', expected=400)
        edit(2, field='address', value='https://registry.example.test:443', expected=400)

        for slot in range(2, 6):
            created = edit(slot)
            self.assertEqual(created['entries'][slot - 1], {'address': '', 'port': None, 'target': None})
            edit(slot, field='port', value=str(2500 + slot))
            saved = edit(slot, field='address', value=f'list{slot}.example.test')
            self.assertEqual(len(saved['targets']), slot)
        self.assertEqual(saved['targets'][-1], 'adc://list5.example.test:2505')

        edit(5, 'del', 'address', 'other.example.test', expected=409)
        self.assertEqual(fx.decode(fx.request(target=path))[1]['entries'], saved['entries'])
        edit(1, 'del')
        incomplete = edit(5, 'del', 'port', '2505')
        self.assertIsNone(incomplete['entries'][0])
        self.assertEqual(incomplete['entries'][4], {'address': 'list5.example.test', 'port': None, 'target': None})
        self.assertEqual(incomplete['targets'], saved['targets'][1:4])

        hub.stop()
        fx.start()
        restarted = fx.decode(fx.request(target=path))[1]
        self.assertEqual(restarted['entries'], incomplete['entries'])
        self.assertEqual(restarted['targets'], incomplete['targets'])

        resize(12, expected=401, auth=False)
        resize(0, expected=400)
        resize(51, expected=400)
        expanded = resize(15)
        self.assertEqual(expanded['max_entries'], 15)
        self.assertEqual(expanded['entries'], incomplete['entries'] + [None] * 10)
        for slot in range(10, 16):
            edit(slot, field='port', value='2501')
            long_address = f'https://registry{slot}.example.test/' + 'a' * 180
            expanded = edit(slot, field='address', value=long_address)
            self.assertEqual(expanded['entries'][slot - 1]['port'], 2501)
        self.assertGreater(len(' '.join(expanded['targets'])), 1024)
        self.assertEqual(resize(7, expected=409), {'error': 'hublist_limit_in_use'})
        self.assertEqual(fx.decode(fx.request(target=path))[1]['entries'], expanded['entries'])

        fx.hub.stop()
        fx.start()
        self.assertEqual(fx.decode(fx.request(target=path))[1]['entries'], expanded['entries'])
        for slot in range(10, 16):
            edit(slot, 'del')
        reduced = resize(7)
        self.assertEqual(reduced['max_entries'], 7)
        self.assertEqual(reduced['entries'], incomplete['entries'] + [None] * 2)
        edit(8, expected=400)
        self.assertEqual(edit(7)['entries'][6], {'address': '', 'port': None, 'target': None})

    def test_full_hublist_fits_the_webadmin_response_limit(self):
        fx = Fixture(self, '\n[hublist]\nsettings_file=hublist.ini\n')
        settings = fx.folder / 'hublist.ini'
        lines = ['[hublist]', 'enabled=off', 'max_entries=50', '[hublist.entries]']
        for slot in range(1, 51):
            prefix = f'https://registry{slot}.example.test/'
            suffix = 'x' * (256 - len(prefix) - len(':2501'))
            lines.append(f'{slot} = {prefix}{suffix} 2501')
        settings.write_text('\n'.join(lines) + '\n', encoding='utf-8')
        settings.chmod(0o600)
        fx.start()

        snapshot = fx.decode(fx.request(target='/api/v1/hublist', response_limit=65536))[1]
        self.assertEqual(len(snapshot['entries']), 50)
        self.assertEqual(len(snapshot['targets']), 50)
        self.assertTrue(all(len(target) == 256 for target in snapshot['targets']))
        snapshot['registration'] = {'attempted_at': 1, 'attempts': [
            {'target': target, 'outcome': 'protocol_error'} for target in snapshot['targets']
        ]}
        self.assertLess(len(json.dumps(snapshot, separators=(',', ':')).encode('utf-8')), 65536)

    def test_authentication_routes_and_real_counters(self):
        fx = Fixture(self); hub = fx.start('--log-connections', 'on')
        self.assertEqual(stat.S_IMODE(fx.endpoint.stat().st_mode), 0o600)
        fields, body = fx.decode(fx.request(auth=False), 401)
        self.assertIn('www-authenticate', fields)
        self.assertEqual(body, {'error': 'unauthorized'})
        fx.decode(fx.request(auth=False, headers='Authorization: Bearer ' + '0' * 64 + '\r\n'), 401)
        fx.decode(fx.request(method='POST', target='/private-route', auth=False), 401)
        fx.decode(fx.request(target='/private-route'), 404)
        fields, _ = fx.decode(fx.request(method='POST'), 405)
        self.assertEqual(fields['allow'], 'get')
        fx.decode(fx.request(method='HEAD'), 405, head=True)
        _, health = fx.decode(fx.request(target='/api/v1/health', fragments=True))
        self.assertEqual(health, {'status': 'ok'})
        # The process harness waits for the listener's log line; the logger
        # flushes asynchronously, so probe until the reactor signals readiness.
        deadline = time.monotonic() + 3
        while True:
            ready_response = fx.request(target='/api/v1/ready')
            if b' 503 ' not in ready_response.split(b'\r\n', 1)[0] or time.monotonic() >= deadline:
                break
            time.sleep(0.01)
        _, ready = fx.decode(ready_response)
        self.assertEqual(ready, {'status': 'ready'})
        fx.decode(fx.request(target='/api/v1/ready', auth=False), 401)
        fx.decode(fx.request(target='/api/v1/ready', method='POST'), 405)
        peer = hub.connect(); peer.sendall(b'HSUP ADBASE ADTIGR\n'); peer.shutdown(socket.SHUT_WR)
        drain_until_eof(peer)
        _, directory = fx.decode(fx.request(target='/api/v1/users'))
        self.assertEqual(directory, {'schema': 1, 'truncated': False, 'users': []})
        snapshot = fetch_status(fx.endpoint, fx.token)
        self.assertEqual(snapshot['api_version'], 'v1')
        self.assertEqual(snapshot['observation']['schema'], 1)
        self.assertIsInstance(snapshot['observation']['observed_unix_ms'], int)
        self.assertLess(abs(snapshot['observation']['observed_unix_ms'] - int(time.time() * 1000)), 10_000)
        self.assertEqual(snapshot['server']['name'], 'dc24h.eu')
        self.assertEqual(snapshot['server']['product_id'], 'dc24h')
        self.assertEqual(snapshot['server']['version'], '0.9.20-rc.2+build.58')
        self.assertTrue(snapshot['server']['core_running'])
        board = snapshot['dashboard']
        self.assertEqual(board['schema'], 1)
        self.assertEqual(board['core_running'], True)
        self.assertEqual(board['database_enabled'], False)
        self.assertEqual(board['uptime_seconds'], str(snapshot['server']['uptime_seconds']))
        self.assertEqual(board['adc_frames'], '1')
        self.assertEqual(board['connections_accepted'], str(snapshot['network']['accepted_connections']))
        self.assertEqual(board['connections_active'], str(snapshot['network']['active_connections']))
        self.assertEqual(board['bytes_received'], str(snapshot['network']['received_bytes']))
        self.assertEqual(board['bytes_sent'], str(snapshot['network']['sent_bytes']))
        self.assertEqual(board['users_online'], str(snapshot['users']['online']))
        self.assertEqual(board['chat_received'], str(snapshot['chat']['received']))
        self.assertEqual(board['search_queries'], str(snapshot['search']['statistics']['queries_received']))
        self.assertEqual(board['search_tracked'], str(snapshot['search']['statistics']['tracked_searches']))
        self.assertEqual(board['transfers_ctm'], str(snapshot['transfers']['statistics']['ctm_received']))
        self.assertEqual(board['transfers_rcm'], str(snapshot['transfers']['statistics']['rcm_received']))
        self.assertEqual(board['transfers_peer_unsupported'], str(snapshot['transfers']['statistics']['peer_protocol_unsupported']))
        self.assertEqual(board['transfers_peer_failed'], str(snapshot['transfers']['statistics']['peer_connection_failed']))
        self.assertEqual(board['kicks_succeeded'], snapshot['kick']['succeeded'])
        self.assertEqual(board['kicks_refused'], snapshot['kick']['refused'])
        self.assertEqual(board['mutes_applied'], snapshot['mute']['applied'])
        self.assertEqual(board['mutes_public_blocked'], snapshot['mute']['public_blocked'])
        self.assertEqual(board['mutes_private_blocked'], snapshot['mute']['private_blocked'])
        self.assertEqual(set(board), {
            'schema', 'core_running', 'database_enabled', 'uptime_seconds', 'users_online', 'users_peak',
            'users_logins', 'connections_active', 'connections_peak', 'connections_accepted', 'connections_rejected',
            'connections_closed', 'security_rejected', 'security_closed', 'adc_frames', 'adcs_handshakes',
            'bytes_received', 'bytes_sent', 'chat_received', 'chat_public', 'chat_private', 'chat_rejected',
            'chat_flood_limited', 'search_queries', 'search_routed', 'search_rejected', 'search_results',
            'search_tracked', 'transfers_ctm', 'transfers_rcm', 'transfers_peer_unsupported', 'transfers_peer_failed',
            'kicks_succeeded', 'kicks_refused', 'mutes_applied', 'mutes_public_blocked', 'mutes_private_blocked'})
        self.assertGreaterEqual(snapshot['network']['accepted_connections'], 1)
        self.assertEqual(snapshot['network']['adc_frames'], 1)
        self.assertEqual(snapshot['database'], {'enabled': False})
        self.assertEqual(snapshot['mute'],dict(attempts='0',applied='0',cleared='0',refused='0',errors='0',notice_failures='0',public_blocked='0',private_blocked='0'))
        public = snapshot['configuration']
        self.assertEqual(public['mode'], 'hub')
        self.assertTrue(public['restart_required'])
        self.assertEqual(public['database']['transport'], 'unix')
        self.assertEqual(public['database']['connect_timeout_seconds'], 5)
        self.assertEqual(public['authentication']['login_timeout_seconds'], 30)
        self.assertFalse(public['authentication']['enabled'])
        self.assertNotIn(str(fx.folder), json.dumps(snapshot))
        sample = snapshot['monitoring']
        self.assertEqual(set(sample), {
            'available', 'cpu_user_ms', 'cpu_system_ms', 'cpu_window_ms', 'cpu_delta_ms', 'rss_bytes',
            'sessions_accepted', 'sessions_negotiating', 'sessions_identified', 'sessions_ready',
            'sessions_closing', 'sessions_closed', 'sessions_created', 'sessions_completed',
            'login_samples', 'login_last_ms', 'login_max_ms',
            'reactor_samples', 'reactor_last_ms', 'reactor_max_ms',
            'tracked_ips', 'tracked_ipv6_64', 'tracked_ipv6_48', 'history_rejected',
            'accept_rate_pauses', 'tls_rate_rejected', 'input_rate_closed', 'parser_work_closed'})
        self.assertIs(sample['available'], True)
        self.assertGreater(int(sample['rss_bytes']), 0)
        # Earlier API status/readiness requests may already have opened the
        # CPU sampling window. Its elapsed time is not deterministically zero.
        self.assertGreaterEqual(int(sample['cpu_window_ms']), 0)
        self.assertEqual(sample['login_samples'], '0')
        self.assertGreater(int(sample['reactor_samples']), 0)
        self.assertGreaterEqual(int(sample['reactor_max_ms']), int(sample['reactor_last_ms']))
        self.assertIn(sample['tracked_ips'], ('0', '1'))
        for field in ('tracked_ipv6_64', 'tracked_ipv6_48', 'history_rejected', 'accept_rate_pauses',
                      'tls_rate_rejected', 'input_rate_closed', 'parser_work_closed'):
            self.assertEqual(sample[field], '0', field)
        self.assertNotIn('/proc', json.dumps(snapshot))
        time.sleep(0.05)
        _, again = fx.decode(fx.request())
        self.assertGreaterEqual(int(again['monitoring']['cpu_window_ms']), 1)
        self.assertGreaterEqual(int(again['monitoring']['cpu_user_ms']), int(sample['cpu_user_ms']))
        self.assertGreaterEqual(int(again['monitoring']['cpu_system_ms']), int(sample['cpu_system_ms']))
        hub.stop(); self.assertFalse(fx.endpoint.exists())
        self.assertIn(b'Local API listening', hub.log)
        self.assertNotIn(fx.token.encode(), hub.log)
        self.assertNotIn(b'private-route', hub.log)
        self.assertNotIn(str(fx.folder).encode(), hub.log)
        fx.start().stop(signal.SIGINT)
        self.assertFalse(fx.endpoint.exists())

    def test_ready_user_directory_hides_identity_secrets(self):
        fx = Fixture(self)
        hub = fx.start()
        peer = Peer(self, hub.connect())
        peer.login(b'WebUser', 7)
        body = None
        deadline = time.time() + 2
        while time.time() < deadline:
            _, body = fx.decode(fx.request(target='/api/v1/users'))
            if body['users']:
                break
            time.sleep(0.05)
        self.assertEqual(body['schema'], 1)
        self.assertFalse(body['truncated'])
        self.assertEqual(len(body['users']), 1)
        row = body['users'][0]
        self.assertEqual(row['nickname'], 'WebUser')
        self.assertEqual(row['sid'], peer.sid.decode())
        self.assertEqual(row['transport'], 'adc')
        self.assertEqual(row['role'], 'guest')
        self.assertFalse(row['public_muted'])
        self.assertFalse(row['private_muted'])
        self.assertRegex(row['session'], r'^[1-9]\d{0,19}$')
        self.assertEqual(set(row), {'session', 'sid', 'nickname', 'transport', 'role', 'public_muted', 'private_muted'})
        encoded = json.dumps(body)
        self.assertNotIn(pair(7)[1].decode(), encoded)
        self.assertNotIn('password', encoded)
        self.assertNotIn('email', encoded)
        status = fetch_status(fx.endpoint, fx.token)
        self.assertNotIn('WebUser', json.dumps(status))
        fx.decode(fx.request(method='POST', target='/api/v1/users'), 405)
        hub.stop()

    def test_strict_framing_limits_and_recovery(self):
        fx = Fixture(self); fx.start()
        for headers, body in [
            ('Content-Length: 1\r\n', 'x'), ('Content-Length: 0\r\n', 'x'),
            ('Content-Length: 0\r\ncontent-length: 0\r\n', ''),
            ('Transfer-Encoding: chunked\r\nContent-Length: 0\r\n', ''),
            ('Authorization: Bearer ' + fx.token + '\r\n', ''), ('HOST: other\r\n', ''),
            ('Expect: 100-continue\r\n', ''), ('Upgrade: websocket\r\n', ''),
            (' Folded: bad\r\n', ''), ('Content-Length : 0\r\n', ''),
        ]:
            with self.subTest(headers=headers):
                fx.decode(fx.request(headers=headers, body=body), 400)
        for raw in [b'GET / HTTP/1.1\nHost: local\n\n', b'GET / HTTP/1.1\r\n\r\n',
                    b'GET / HTTP/1.1\r\nHost: local\r\nX: \x00\r\n\r\n',
                    b'GET / HTTP/1.1\r\nHost: local\r\nX: \xff\r\n\r\n']:
            fx.decode(fx.request(raw=raw), 400)
        prefix = ('GET /api/v1/health HTTP/1.1\r\nHost: local\r\nAuthorization: Bearer ' + fx.token + '\r\nX-Pad: ').encode()
        exact = prefix + b'a' * (8192 - len(prefix) - 4) + b'\r\n\r\n'
        fx.decode(fx.request(raw=exact))
        fx.decode(fx.request(raw=prefix + b'a' * 8192), 431)
        # Two requests in one received buffer never execute a second request.
        good = ('GET /api/v1/health HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer ' + fx.token + '\r\n\r\n').encode()
        fx.decode(fx.request(raw=good + good), 400)
        fx.decode(fx.request(headers='Content-Length: 0\r\n'))
        self.assertEqual(fetch_status(fx.endpoint, fx.token)['network']['adc_frames'], 0)

    def test_multiple_clients_absolute_timeout_and_slot_recovery(self):
        fx = Fixture(self, 'max_connections=2\nrequest_timeout=1\n'); fx.start()
        first = fx.connect()
        first.sendall(b'GET ')
        status = fetch_status(fx.endpoint, fx.token)
        self.assertEqual(status['api_security']['pre_auth_evicted'], 1)
        self.assertEqual(drain_until_eof(first), b'')
        idle = fx.connect()
        idle.sendall(b'GET ')
        time.sleep(0.15)
        idle.sendall(b'/')
        self.assertEqual(drain_until_eof(idle), b'')
        status = fetch_status(fx.endpoint, fx.token)
        self.assertEqual(status['api_security']['pre_auth_timeouts'], 1)
        fx.hub.stop()
        self.assertFalse(fx.endpoint.exists())
        # Many completed connections remain independent of ADC transport.
        parallel = Fixture(self); parallel.start()
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda _: parallel.request(), range(32)))
        for response in results:
            parallel.decode(response)
        held = parallel.connect(); held.sendall(b'GET ')
        parallel.hub.stop()
        # Shutdown can close before reading the prefix; EOF/reset both mean closed.
        try:
            self.assertEqual(held.recv(1), b'')
        except ConnectionResetError:
            pass

    def test_api_admission_refills_and_releases_descriptors(self):
        fx = Fixture(self)
        hub = fx.start()
        descriptors = Path(f'/proc/{hub.process.pid}/fd')
        baseline = len(list(descriptors.iterdir()))
        # Use complete ordinary requests, with at most one client at a time.
        started = time.monotonic()
        for _ in range(192):
            fx.decode(fx.request(target='/api/v1/health'))
        self.assertGreaterEqual(time.monotonic() - started, 0.9)
        status = fetch_status(fx.endpoint, fx.token)
        self.assertGreater(status['api_security']['accept_rate_pauses'], 0)
        self.assertLessEqual(len(list(descriptors.iterdir())), baseline + 1)
        hub.stop()

    def test_token_rotation_revokes_old_and_unverifiable_files(self):
        fx = Fixture(self, 'request_timeout=5\n[hub]\nname_file=hub-name.txt\n')
        name_file = fx.folder / 'hub-name.txt'
        name_file.write_text('Original\n', encoding='ascii')
        fx.start()
        token_file = fx.folder / 'admin.token'
        next_token = secrets.token_hex(32)

        def publish(token, mode=0o600):
            staged = fx.folder / 'rotation.tmp'
            staged.write_text(token + '\n', encoding='ascii')
            staged.chmod(mode)
            os.replace(staged, token_file)

        def request(token):
            return fx.request(raw=(f'GET /api/v1/health HTTP/1.1\r\nHost: local\r\n'
                                   f'Authorization: Bearer {token}\r\n\r\n').encode())

        def wait_for(token, expected):
            marker = f'HTTP/1.1 {expected} '.encode()
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline:
                reply = request(token)
                if reply.startswith(marker):
                    return
                time.sleep(0.05)
            self.fail(f'No HTTP {expected} after token file replacement')

        with fx.connect() as pending:
            body = b'name=Changed'
            pending.sendall((f'POST /api/v1/hub/name HTTP/1.1\r\nHost: local\r\n'
                             f'Authorization: Bearer {fx.token}\r\n'
                             f'Content-Type: application/x-www-form-urlencoded\r\n'
                             f'Content-Length: {len(body)}\r\n\r\n').encode())
            # A normal probe leaves the worker time to authenticate the pending headers.
            fx.decode(request(fx.token))
            publish(next_token)
            wait_for(next_token, 200)
            pending.sendall(body)
            fx.decode(drain_until_eof(pending), 401)
        self.assertEqual(name_file.read_text(encoding='ascii'), 'Original\n')
        fx.decode(request(fx.token), 401)
        publish(next_token, 0o644)
        wait_for(next_token, 401)
        publish(next_token)
        wait_for(next_token, 200)
        metrics = fetch_status(fx.endpoint, next_token)['api_security']
        self.assertEqual(metrics['token_reloads'], 2)
        self.assertGreaterEqual(metrics['token_reload_failures'], 1)
        fx.hub.stop()

    def test_restart_recovers_only_a_previous_owned_socket(self):
        fx = Fixture(self)
        first = fx.start()
        first.process.kill()
        self.assertEqual(first.process.wait(timeout=4), -signal.SIGKILL)
        self.assertTrue(fx.endpoint.is_socket())
        fx.start()
        self.assertEqual(stat.S_IMODE(fx.endpoint.stat().st_mode), 0o600)
        fx.decode(fx.request())
        fx.hub.stop()
        self.assertFalse(fx.endpoint.exists())

    def test_private_files_startup_checks_and_collision_protection(self):
        fx = Fixture(self)
        token_file = fx.folder / 'admin.token'
        def cli(*args):
            return subprocess.run([BINARY, '--config', str(fx.ini), *args], capture_output=True, timeout=5)
        def rejected():
            result = cli()
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertNotIn(fx.token.encode(), result.stderr)
            self.assertNotIn(str(fx.folder).encode(), result.stderr)
            self.assertNotIn(b'Network listening on', result.stderr)
            self.assertFalse(fx.endpoint.exists())
        token_file.chmod(0o644)
        self.assertEqual(cli('--check-config').returncode, 0)  # No credential read or socket creation.
        rejected(); token_file.chmod(0o600)
        original = token_file.read_bytes()
        for data in [b'', b'a' * 63, b'g' * 64, b'a' * 65, b'a' * 4097, b'a' * 32 + b'\x00' + b'a' * 31]:
            token_file.write_bytes(data); rejected()
        token_file.write_bytes(original)
        for destination in [token_file, fx.ini, fx.endpoint]:
            result = cli('--log-file', str(destination), '--check-config')
            self.assertEqual(result.returncode, 2, result.stderr)
        alias = fx.folder / 'alias.token'; os.link(token_file, alias)
        self.assertEqual(cli('--log-file', str(alias), '--check-config').returncode, 2)
        rejected(); alias.unlink()
        # Existing regular files, symlinks and stale sockets must never be replaced/unlinked.
        fx.endpoint.write_text('KEEP')
        self.assertEqual(cli().returncode, 1); self.assertEqual(fx.endpoint.read_text(), 'KEEP')
        fx.endpoint.unlink(); fx.endpoint.symlink_to(token_file)
        self.assertEqual(cli().returncode, 2); self.assertTrue(fx.endpoint.is_symlink())
        fx.endpoint.unlink()
        with socket.socket(socket.AF_UNIX) as stale:
            stale.bind(str(fx.endpoint))
        self.assertEqual(cli().returncode, 1); self.assertTrue(fx.endpoint.exists())
        fx.endpoint.unlink()
        fx.folder.chmod(0o755); rejected(); fx.folder.chmod(0o700)
        token_file.write_text('invalid')
        result = cli('--language', 'pl')
        self.assertEqual(result.returncode, 1)
        self.assertIn('Token API musi'.encode(), result.stderr)
        token_file.write_bytes(original)
        # Failed Network startup rolls back an already bound API socket.
        with socket.socket() as occupied:
            occupied.bind(('127.0.0.1', 0)); occupied.listen()
            result = cli('--listen', '127.0.0.1:' + str(occupied.getsockname()[1]))
            self.assertEqual(result.returncode, 1)
            self.assertFalse(fx.endpoint.exists())

    def test_peer_uid_even_if_permissions_are_relaxed_after_start(self):
        hosted = (os.environ.get('GITHUB_ACTIONS') == 'true' and
                  os.environ.get('RUNNER_ENVIRONMENT') == 'github-hosted' and
                  platform.freedesktop_os_release().get('ID') == 'ubuntu')
        if os.geteuid() != 0 and not hosted:
            self.skipTest('Cross-UID fixture requires disposable GitHub Ubuntu or a root test harness')
        fx = Fixture(self); fx.start()
        fx.folder.chmod(0o755); fx.endpoint.chmod(0o666)
        script = """import socket,sys
peer=socket.socket(socket.AF_UNIX); peer.settimeout(2); peer.connect(sys.argv[1])
try:
    peer.sendall(sys.stdin.buffer.read())
    data=peer.recv(4096)
except (BrokenPipeError,ConnectionResetError):
    data=b''
peer.close()
assert b'HTTP/1.1 200' not in data
"""
        def demote():
            os.setgroups([]); os.setgid(65534); os.setuid(65534)
        request = ('GET /api/v1/health HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer ' + fx.token + '\r\n\r\n').encode()
        command = [sys.executable, '-c', script, str(fx.endpoint)]
        options = {}
        if os.geteuid() == 0:
            options['preexec_fn'] = demote
        else:
            # Start only the synthetic peer as nobody. The test harness and
            # hub stay under the ordinary runner account.
            command[:0] = ['sudo', '-n', '-u', 'nobody', '--']
        child = subprocess.run(command, input=request, capture_output=True, timeout=10, **options)
        self.assertEqual(child.returncode, 0, child.stderr)
        fx.folder.chmod(0o700); fx.endpoint.chmod(0o600)
        fx.decode(fx.request())

    def test_configuration_and_disabled_defaults(self):
        fx = Fixture(self)
        base = fx.ini.read_text()
        for text in [base + 'port=1234\n', base + 'max_connections=0\n', base + 'request_timeout=31\n',
                     base.replace('enabled=on', 'enabled=wrong'), base.replace('socket=', 'unknown='),
                     base.replace('token_file=', 'token='), base + 'enabled=on\n']:
            fx.ini.write_text(text)
            result = subprocess.run([BINARY, '--config', str(fx.ini), '--check-config'], capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 2, result.stderr)
        fx.ini.write_text('[network]\nlisten=127.0.0.1:0\n[api]\nenabled=off\ntoken_file=missing.token\n')
        hub = fx.start(); self.assertFalse(fx.endpoint.exists()); hub.stop()
        self.assertNotIn(b'Local API listening', hub.log)
        fx.ini.write_text(base.replace(str(fx.endpoint), 'admin.sock').replace(str(fx.folder / 'admin.token'), 'admin.token'))
        hub = fx.start('--language', 'pl')
        fx.decode(fx.request())
        hub.process.send_signal(signal.SIGTERM)
        out, err = hub.process.communicate(timeout=3)
        hub.log.extend(err)
        self.assertEqual(hub.process.returncode, 0, hub.log)
        self.assertIn('Lokalne API nasłuchuje'.encode(), hub.log)
        self.assertFalse(fx.endpoint.exists())


if __name__ == '__main__':
    unittest.main()
