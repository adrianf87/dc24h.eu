"""Shared ADC client fixture for the remaining process tests."""
import base64
import ctypes
import re

HUB_WELCOME = b'IMSG Welcome\\s<user-login>\\sto\\s<hub-name>'
HUB_SOFTWARE = b'IMSG Software:\\sdc24h.eu\\s0.9.20-rc.2+build.67'
ADC_COUNTERS = re.compile(
    rb"ADC stopped; frames=(\d+) unknown_commands=(\d+) invalid_frames=(\d+) keepalives=(\d+)"
)


def counters(case, hub):
    match = ADC_COUNTERS.search(hub.log)
    case.assertIsNotNone(match, hub.log.decode(errors="replace"))
    return tuple(map(int, match.groups()))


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
