"""Shared fixture for the remaining Python process suites."""
import os
import re
import selectors
import signal
import socket
import subprocess
import sys
import time


BINARY = os.path.abspath(sys.argv.pop(1))
READY = re.compile(rb"Network listening on (\[[^\]]+\]|[^ :]+):([0-9]+)")


def drain_until_eof(peer):
    """Consume bounded protocol replies while waiting for transport cleanup."""
    data = bytearray()
    try:
        while True:
            chunk = peer.recv(4096)
            if not chunk:
                return bytes(data)
            data.extend(chunk)
            if len(data) > 1024 * 1024:
                raise AssertionError('Unexpectedly large shutdown response')
    except ConnectionResetError:
        return bytes(data)


class Hub:
    def __init__(self, case, *options, listeners=1, ready_pattern=READY, stdin=None):
        self.case = case
        self.log = bytearray()
        self.sockets = []
        self.process = subprocess.Popen(
            [BINARY, *options], stdin=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0
        )
        case.addCleanup(self.cleanup)
        self.selector = selectors.DefaultSelector()
        self.selector.register(self.process.stderr, selectors.EVENT_READ)
        self.wait_for(lambda: len(ready_pattern.findall(self.log)) == listeners)
        self.endpoints = [
            (host.decode().strip("[]"), int(port)) for host, port in ready_pattern.findall(self.log)
        ]

    def wait_for(self, condition, timeout=5):
        deadline = time.monotonic() + timeout
        while not condition():
            remaining = deadline - time.monotonic()
            self.case.assertGreater(remaining, 0, self.log.decode(errors="replace"))
            self.case.assertTrue(self.selector.select(remaining), "Timed out: " + repr(self.log))
            chunk = os.read(self.process.stderr.fileno(), 8192)
            self.case.assertTrue(chunk, "Server exited: " + repr(self.log))
            self.log.extend(chunk)

    def connect(self, index=0):
        peer = socket.create_connection(self.endpoints[index], timeout=3)
        self.sockets.append(peer)
        return peer

    def stop(self, sig=signal.SIGTERM):
        start = time.monotonic()
        self.process.send_signal(sig)
        stdout, stderr = self.process.communicate(timeout=3)
        self.log.extend(stderr)
        self.case.assertEqual(self.process.returncode, 0, self.log.decode(errors="replace"))
        self.case.assertEqual(stdout, b"")
        self.case.assertLess(time.monotonic() - start, 2)
        self.case.assertEqual(self.log.count(b"Core stopped"), 1)
        self.case.assertIn(b"Network stopped; all TCP sockets closed", self.log)

    def cleanup(self):
        for peer in self.sockets:
            peer.close()
        if self.process.poll() is None:
            self.process.kill()
        self.process.communicate()
        if hasattr(self, "selector"):
            self.selector.close()
