"""Regression tests for localsend.py.

Run from the plugin folder:  python3 -m unittest discover -s tests
"""

import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
HELPER = os.path.join(ROOT, "localsend.py")
STATE = tempfile.mkdtemp(prefix="send-to-device-test-")
os.environ["XDG_STATE_HOME"] = STATE
sys.path.insert(0, ROOT)

import localsend  # noqa: E402


class CleanDevice(unittest.TestCase):
    def base(self, **kw):
        d = {"alias": "Phone", "deviceModel": "iPhone", "deviceType": "mobile",
             "fingerprint": "ABC", "port": 53317, "protocol": "https"}
        d.update(kw)
        return d

    def test_valid(self):
        dev = localsend.clean_device(self.base(), "192.168.1.20")
        self.assertEqual(dev["alias"], "Phone")
        self.assertEqual(dev["type"], "mobile")

    def test_markup_alias_stays_bounded_text(self):
        alias = '<img src="https://example.invalid/t">' * 10
        dev = localsend.clean_device(self.base(alias=alias), "192.168.1.20")
        self.assertLessEqual(len(dev["alias"]), localsend.MAX_ALIAS)

    def test_control_characters_dropped(self):
        dev = localsend.clean_device(self.base(alias="a\nb\x00c\x1b[31m"), "192.168.1.20")
        self.assertEqual(dev["alias"], "abc[31m")

    def test_rejects_bad_fields(self):
        for bad in ({"protocol": "file"}, {"port": -1}, {"port": 70000}, {"port": "x"}, {"fingerprint": ""}):
            self.assertIsNone(localsend.clean_device(self.base(**bad), "192.168.1.20"), bad)
        self.assertIsNone(localsend.clean_device(self.base(), "not-an-ip"))
        self.assertIsNone(localsend.clean_device("nope", "192.168.1.20"))

    def test_unknown_device_type_blanked(self):
        self.assertEqual(localsend.clean_device(self.base(deviceType="<b>"), "192.168.1.20")["type"], "")

    def test_ignores_itself(self):
        self.assertIsNone(localsend.clean_device(self.base(fingerprint=localsend.fingerprint()), "192.168.1.20"))


class Target(unittest.TestCase):
    def test_rejects_injection(self):
        for args in (("1.2.3.4; rm -rf ~", "53317", "https"), ("1.2.3.4", "53317", "ftp"),
                     ("1.2.3.4", "99999", "https"), ("--help", "1", "http")):
            with self.assertRaises(ValueError):
                localsend.validate_target(*args)


class Fingerprint(unittest.TestCase):
    def test_is_sha256_of_certificate(self):
        fp = localsend.fingerprint()
        self.assertRegex(fp, r"^[0-9A-F]{64}$")
        self.assertEqual(oct(os.stat(localsend.KEY_FILE).st_mode & 0o777), "0o600")


class FakeReceiver(BaseHTTPRequestHandler):
    log = []

    def log_message(self, *a):
        pass

    def do_GET(self):
        body = json.dumps({"alias": "Fake <b>Phone</b>", "deviceModel": "Test", "deviceType": "mobile",
                           "fingerprint": "FAKE", "port": self.server.server_port, "protocol": "http"}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if "prepare-upload" in self.path:
            files = json.loads(data)["files"]
            FakeReceiver.log.append(("prepare", files))
            if all(f["fileType"] == "text/plain" and "preview" in f for f in files.values()):
                self.send_response(204)
                self.end_headers()
                return
            body = json.dumps({"sessionId": "s1", "files": {k: "t" + k for k in files}}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            FakeReceiver.log.append(("upload", self.path, len(data)))
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()


class EndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), FakeReceiver)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.port = str(cls.server.server_port)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def run_helper(self, *args):
        res = subprocess.run([sys.executable, "-I", HELPER, *args], capture_output=True, text=True,
                             env={**os.environ, "XDG_STATE_HOME": STATE}, timeout=30)
        return [json.loads(line) for line in res.stdout.splitlines()]

    def test_send_text(self):
        events = self.run_helper("send-text", "127.0.0.1", self.port, "http", "https://example.com/?a=1&b=2")
        self.assertEqual(events[-1]["event"], "done")
        files = FakeReceiver.log[-1][1]
        self.assertEqual(list(files.values())[0]["preview"], "https://example.com/?a=1&b=2")

    def test_send_files(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "photo.jpg")
            with open(path, "wb") as f:
                f.write(os.urandom(700_000))
            FakeReceiver.log.clear()
            events = self.run_helper("send-files", "127.0.0.1", self.port, "http", path)
        self.assertEqual(events[-1]["event"], "done")
        uploads = [e for e in FakeReceiver.log if e[0] == "upload"]
        self.assertEqual(len(uploads), 1)
        self.assertEqual(uploads[0][2], 700_000)

    def test_missing_file_is_an_error(self):
        events = self.run_helper("send-files", "127.0.0.1", self.port, "http", "/nonexistent/file")
        self.assertEqual(events[-1]["event"], "error")

    def test_last_device_remembered(self):
        self.run_helper("send-text", "127.0.0.1", self.port, "http", "hi")
        events = self.run_helper("last")
        self.assertEqual(events[-1]["device"]["fingerprint"], "FAKE")


if __name__ == "__main__":
    unittest.main()
