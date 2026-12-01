"""Temporary browser setup UI served behind Apache on a private Unix socket."""

import hmac
import json
import queue
import socketserver
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from threading import Event, Thread

from dc24h_upgrade import UpgradeError


ASSETS = Path(__file__).with_name("web-installer")
LIMIT = 16 * 1024


def json_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Repeated form field")
    return result


class SetupHandler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(5)
        super().setup()

    def log_message(self, _format, *args):
        pass

    def reply(self, status, content, format="application/json; charset=utf-8"):
        if not isinstance(content, bytes):
            content = json.dumps(content, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", format)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
                         "base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(content)

    def authorized(self):
        supplied = self.headers.get("X-DC24H-Setup-Token", "").encode("utf-8")
        return hmac.compare_digest(supplied, self.server.token)

    def do_GET(self):
        if self.path in self.server.assets:
            data, format = self.server.assets[self.path]
            self.reply(200, data, format)
        elif self.path == "/options":
            self.reply(200, self.server.options)
        elif self.path == "/status":
            if not self.authorized():
                self.reply(403, {"error": "Sprawdź kod instalatora z terminala."})
                return
            status = self.server.status
            self.reply(200, status)
            if status["state"] in {"done", "failed"}:
                self.server.result_read.set()
        else:
            self.reply(404, {"error": "Nie znaleziono strony."})

    def do_POST(self):
        if self.path != "/install":
            self.reply(404, {"error": "Nie znaleziono strony."})
            return
        if self.headers.get("Origin") != self.server.origin or not self.authorized():
            self.reply(403, {"error": "Sprawdź adres i kod instalatora z terminala."})
            return
        if self.server.status["state"] != "ready":
            self.reply(409, {"error": "Instalator przyjął już formularz."})
            return
        lengths = self.headers.get_all("Content-Length", [])
        if (self.headers.get("Transfer-Encoding") or self.headers.get("Content-Type") != "application/json" or
                len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdigit() or
                len(lengths[0]) > 5 or not 1 <= int(lengths[0]) <= LIMIT):
            self.reply(400, {"error": "Nieprawidłowy rozmiar lub format formularza."})
            return
        try:
            posted = json.loads(self.rfile.read(int(lengths[0])), object_pairs_hook=json_object)
            request = self.server.validate(posted)
        except UpgradeError as error:
            self.reply(400, {"error": str(error)})
            return
        except (ValueError, UnicodeError, RecursionError, TimeoutError):
            self.reply(400, {"error": "Nieprawidłowy formularz."})
            return
        self.server.status = {"state": "running", "message": "Sprawdzanie ustawień instalacji"}
        self.server.jobs.put_nowait(request)
        self.reply(202, self.server.status)


class SetupServer(socketserver.UnixStreamServer):
    request_queue_size = 8

    def __init__(self, path, token, options, validate):
        self.token = token.encode("ascii")
        self.options = options
        self.validate = validate
        self.jobs = queue.Queue(maxsize=1)
        self.status = {"state": "ready"}
        self.result_read = Event()
        self.origin = None
        self.assets = {
            public: ((ASSETS / file).read_bytes(), format)
            for public, file, format in (
                ("/", "index.html", "text/html; charset=utf-8"),
                ("/setup.css", "setup.css", "text/css; charset=utf-8"),
                ("/setup.js", "setup.js", "text/javascript; charset=utf-8"),
            )
        }
        super().__init__(str(path), SetupHandler)

    def update(self, message):
        self.status = {"state": "running", "message": message}

    def run(self):
        self.thread = Thread(target=self.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        self.thread.start()

    def __exit__(self, *exception):
        if hasattr(self, "thread"):
            self.shutdown()
            self.thread.join()
        return super().__exit__(*exception)

    def finish(self, result):
        self.status = result
        self.result_read.wait(15)
