"""Regression tests for localsend.py.

Run from the plugin folder:  python3 -m unittest discover -s tests
"""

import hashlib
import http.client
import ipaddress
import json
import os
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
HELPER = os.path.join(ROOT, "localsend.py")
STATE = tempfile.mkdtemp(prefix="send-to-device-test-")
os.environ["XDG_STATE_HOME"] = STATE
sys.path.insert(0, ROOT)

import localsend  # noqa: E402

FP_A = "A" * 64


def make_cert(directory):
    cert, key = os.path.join(directory, "cert.pem"), os.path.join(directory, "key.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert,
                    "-days", "2", "-subj", "/CN=Fake Device"], check=True, capture_output=True)
    with open(cert) as f:
        fp = hashlib.sha256(ssl.PEM_cert_to_DER_cert(f.read())).hexdigest().upper()
    return cert, key, fp


class CleanDevice(unittest.TestCase):
    def base(self, **kw):
        d = {"alias": "Phone", "deviceModel": "iPhone", "deviceType": "mobile",
             "fingerprint": FP_A, "port": 53317, "protocol": "https"}
        d.update(kw)
        return d

    def test_valid(self):
        dev = localsend.clean_device(self.base(), "192.168.1.20")
        self.assertEqual(dev["alias"], "Phone")
        self.assertEqual(dev["fingerprint"], FP_A)

    def test_markup_alias_stays_bounded_text(self):
        alias = '<img src="https://example.invalid/t">' * 10
        dev = localsend.clean_device(self.base(alias=alias), "192.168.1.20")
        self.assertLessEqual(len(dev["alias"]), localsend.MAX_ALIAS)

    def test_control_characters_dropped(self):
        dev = localsend.clean_device(self.base(alias="a\nb\x00c\x1b[31m"), "192.168.1.20")
        self.assertEqual(dev["alias"], "abc[31m")

    def test_rejects_bad_fields(self):
        for bad in ({"port": -1}, {"port": 70000}, {"port": "x"}, {"fingerprint": ""},
                    {"fingerprint": "not-a-certificate-hash"}):
            self.assertIsNone(localsend.clean_device(self.base(**bad), "192.168.1.20"), bad)
        self.assertIsNone(localsend.clean_device(self.base(), "not-an-ip"))
        self.assertIsNone(localsend.clean_device("nope", "192.168.1.20"))

    def test_plain_http_devices_rejected(self):
        self.assertIsNone(localsend.clean_device(self.base(protocol="http"), "192.168.1.20"))

    def test_ignores_itself(self):
        self.assertIsNone(localsend.clean_device(self.base(fingerprint=localsend.fingerprint()), "192.168.1.20"))


class Targets(unittest.TestCase):
    def test_rejects_bad_targets(self):
        for args in ([FP_A, "1.2.3.4; rm -rf ~", "53317", "x"], [FP_A, "1.2.3.4", "99999", "x"],
                     ["short", "1.2.3.4", "53317", "x"], [FP_A, "--help", "1", "x"], [FP_A, "1.2.3.4"]):
            with self.assertRaises(ValueError):
                localsend.parse_target(args)

    def test_trust_flag(self):
        allow, target, rest = localsend.parse_target(["--trust", FP_A.lower(), "10.0.0.2", "53317", "hi"])
        self.assertTrue(allow)
        self.assertEqual(target, (FP_A, "10.0.0.2", 53317))
        self.assertEqual(rest, ["hi"])


class Fingerprint(unittest.TestCase):
    def test_is_sha256_of_certificate(self):
        self.assertRegex(localsend.fingerprint(), r"^[0-9A-F]{64}$")
        self.assertEqual(oct(os.stat(localsend.KEY_FILE).st_mode & 0o777), "0o600")


class OpenedFiles(unittest.TestCase):
    def write(self, data):
        f = tempfile.NamedTemporaryFile(delete=False)
        f.write(data)
        f.close()
        self.addCleanup(os.unlink, f.name)
        return f.name

    def test_reads_exactly_announced_size(self):
        path = self.write(os.urandom(600_000))
        opened = localsend.OpenedFile(path)
        self.assertEqual(sum(len(c) for c in opened.chunks()), 600_000)
        opened.close()

    def test_growth_after_selection_is_an_error(self):
        path = self.write(b"x" * 1000)
        opened = localsend.OpenedFile(path)
        time.sleep(0.01)
        with open(path, "ab") as f:
            f.write(b"more")
        with self.assertRaises(localsend.FileChangedError):
            list(opened.chunks())
        opened.close()

    def test_truncation_is_an_error(self):
        path = self.write(b"x" * 1_000_000)
        opened = localsend.OpenedFile(path)
        os.truncate(path, 10)
        with self.assertRaises(localsend.FileChangedError):
            list(opened.chunks())
        opened.close()

    def test_non_regular_file_rejected(self):
        with self.assertRaises(ValueError):
            localsend.OpenedFile("/dev/null")


class FakeDevice(BaseHTTPRequestHandler):
    log = []
    fp = ""

    def log_message(self, *a):
        pass

    def do_GET(self):
        body = json.dumps({"alias": "Fake <b>Phone</b>", "deviceModel": "Test", "deviceType": "mobile",
                           "fingerprint": FakeDevice.fp}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if "prepare-upload" in self.path:
            files = json.loads(data)["files"]
            FakeDevice.log.append(("prepare", files))
            if all(f["fileType"] == "text/plain" and "preview" in f for f in files.values()):
                self.send_response(204)
                self.end_headers()
                return
            body = json.dumps({"sessionId": "s1", "files": {k: "t" + k for k in files}}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif "upload" in self.path:
            FakeDevice.log.append(("upload", self.path, len(data)))
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()
        else:
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()


class QuietServer(HTTPServer):
    def handle_error(self, request, client_address):
        pass  # the client hangs up on purpose when a fingerprint doesn't match


class EndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.certdir = tempfile.mkdtemp()
        cert, key, FakeDevice.fp = make_cert(cls.certdir)
        cls.server = QuietServer(("127.0.0.1", 0), FakeDevice)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        cls.server.socket = ctx.wrap_socket(cls.server.socket, server_side=True)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.port = str(cls.server.server_port)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def setUp(self):
        FakeDevice.log.clear()
        for name in ("trusted-devices.json", "last-device.json"):
            try:
                os.unlink(os.path.join(STATE, "send-to-device", name))
            except FileNotFoundError:
                pass

    def run_helper(self, *args):
        res = subprocess.run([sys.executable, "-I", HELPER, *args], capture_output=True, text=True,
                             env={**os.environ, "XDG_STATE_HOME": STATE}, timeout=30)
        return [json.loads(line) for line in res.stdout.splitlines()]

    def prepares(self):
        return [e for e in FakeDevice.log if e[0] == "prepare"]

    def test_untrusted_device_needs_confirmation(self):
        events = self.run_helper("send-text", FakeDevice.fp, "127.0.0.1", self.port, "hi")
        self.assertEqual(events[-1]["event"], "untrusted")
        self.assertEqual(self.prepares(), [])

    def test_wrong_fingerprint_gets_nothing(self):
        events = self.run_helper("send-text", "--trust", FP_A, "127.0.0.1", self.port, "secret")
        self.assertEqual(events[-1]["event"], "error")
        self.assertEqual(self.prepares(), [])
        state = self.run_helper("state")[-1]
        self.assertNotIn(FP_A, state["trusted"])

    def test_trust_then_send(self):
        events = self.run_helper("send-text", "--trust", FakeDevice.fp, "127.0.0.1", self.port, "https://example.com/?a=1&b=2")
        self.assertEqual(events[-1]["event"], "done")
        self.assertEqual(list(self.prepares()[0][1].values())[0]["preview"], "https://example.com/?a=1&b=2")
        state = self.run_helper("state")[-1]
        self.assertIn(FakeDevice.fp, state["trusted"])
        self.assertEqual(state["lastFingerprint"], FakeDevice.fp)
        # Trusted now: no --trust needed.
        self.assertEqual(self.run_helper("send-text", FakeDevice.fp, "127.0.0.1", self.port, "again")[-1]["event"], "done")

    def test_send_files_exact_bytes(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "photo.jpg")
            with open(path, "wb") as f:
                f.write(os.urandom(700_000))
            events = self.run_helper("send-files", "--trust", FakeDevice.fp, "127.0.0.1", self.port, path)
        self.assertEqual(events[-1]["event"], "done")
        uploads = [e for e in FakeDevice.log if e[0] == "upload"]
        self.assertEqual([u[2] for u in uploads], [700_000])

    def test_missing_or_special_file_is_an_error(self):
        for path in ("/nonexistent/file", "/dev/null"):
            events = self.run_helper("send-files", "--trust", FakeDevice.fp, "127.0.0.1", self.port, path)
            self.assertEqual(events[-1]["event"], "error", path)
        self.assertEqual(self.prepares(), [])


class Discovery(unittest.TestCase):
    def run_helper(self, *args, timeout=20):
        start = time.monotonic()
        res = subprocess.run([sys.executable, "-I", HELPER, *args], capture_output=True, text=True,
                             env={**os.environ, "XDG_STATE_HOME": STATE}, timeout=timeout)
        return [json.loads(line) for line in res.stdout.splitlines()], time.monotonic() - start

    def test_bounded_runtime(self):
        events, elapsed = self.run_helper("discover", "--timeout", "1")
        self.assertEqual(events[-1]["event"], "devices")
        self.assertLess(elapsed, 1 + 3 + 1)

    def test_unknown_interface_rejected(self):
        events, _ = self.run_helper("discover", "--timeout", "1", "--interface", "nope0", "--probe")
        self.assertEqual(events[-1]["event"], "error")

    def test_interfaces_listed_as_24(self):
        events, _ = self.run_helper("interfaces")
        for iface in events[-1]["interfaces"]:
            self.assertGreaterEqual(int(iface["network"].split("/")[1]), 24)
            self.assertIn(ipaddress.IPv4Address(iface["ip"]), ipaddress.IPv4Network(iface["subnet"]))

    def test_limits(self):
        self.assertLessEqual(localsend.MAX_PROBE_HOSTS, 254)
        self.assertLessEqual(localsend.PROBE_WORKERS, 32)
        self.assertLessEqual(localsend.MAX_PEERS, 32)


class Registration(unittest.TestCase):
    """Discovery only listens on the default-route interface's address and only
    accepts peers inside its subnet; a registered device is listed only after a
    pinned connection proves the fingerprint it claims."""

    @classmethod
    def setUpClass(cls):
        ifaces = localsend.local_interfaces()
        if not ifaces:
            raise unittest.SkipTest("no network interface with a global IPv4 address")
        cls.iface = ifaces[0]
        cls.certdir = tempfile.mkdtemp()
        cert, key, cls.fp = make_cert(cls.certdir)
        FakeDevice.fp = cls.fp
        # The fake device lives on the interface address, inside the subnet.
        cls.server = QuietServer((cls.iface["ip"], 0), FakeDevice)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        cls.server.socket = ctx.wrap_socket(cls.server.socket, server_side=True)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    @staticmethod
    def client_ctx():
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx

    def post_register(self, host, port, fp):
        body = json.dumps({"alias": "Fake", "deviceType": "mobile", "fingerprint": fp,
                           "port": self.server.server_port, "protocol": "https"})
        conn = http.client.HTTPSConnection(host, port, context=self.client_ctx(), timeout=2)
        try:
            conn.request("POST", localsend.API + "/register", body=body, headers={"Content-Type": "application/json"})
            return conn.getresponse().status
        finally:
            conn.close()

    def register(self, fp, timeout=3):
        proc = subprocess.Popen([sys.executable, "-I", HELPER, "discover", "--timeout", str(timeout)],
                                stdout=subprocess.PIPE, text=True, env={**os.environ, "XDG_STATE_HOME": STATE})
        status = None
        for _ in range(20):
            time.sleep(0.1)
            try:
                status = self.post_register(self.iface["ip"], localsend.DEFAULT_PORT, fp)
                break
            except OSError:
                continue
        out, _ = proc.communicate(timeout=15)
        if status is None:
            self.skipTest("port 53317 is busy (LocalSend desktop running?)")
        self.assertEqual(status, 200)
        # Only the fake device; real devices on the LAN may answer too.
        return [d for d in json.loads(out.splitlines()[-1])["devices"] if d["port"] == self.server.server_port]

    def test_verified_registration_listed(self):
        devices = self.register(self.fp)
        self.assertEqual([d["fingerprint"] for d in devices], [self.fp])

    def test_spoofed_fingerprint_not_listed(self):
        self.assertEqual(self.register(FP_A), [])

    def test_listener_not_on_loopback(self):
        proc = subprocess.Popen([sys.executable, "-I", HELPER, "discover", "--timeout", "2"],
                                stdout=subprocess.PIPE, text=True, env={**os.environ, "XDG_STATE_HOME": STATE})
        time.sleep(0.6)
        with self.assertRaises(OSError):
            self.post_register("127.0.0.1", localsend.DEFAULT_PORT, self.fp)
        proc.communicate(timeout=15)

    def test_out_of_scope_rejected_before_handshake(self):
        seen = []
        outside = ipaddress.IPv4Network("198.51.100.0/24")  # TEST-NET-2, never ours
        server = localsend.RegisterServer(lambda data, ip: seen.append(ip), self.iface["ip"], outside, port=0)
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True).start()
        try:
            with self.assertRaises((OSError, http.client.HTTPException)):
                self.post_register(self.iface["ip"], server.server_port, self.fp)
        finally:
            server.shutdown()
        self.assertEqual(seen, [])

    def test_in_scope_helper(self):
        net = ipaddress.IPv4Network("192.168.4.0/22")
        self.assertTrue(localsend.in_scope("192.168.7.9", net))
        self.assertFalse(localsend.in_scope("10.0.0.1", net))
        self.assertFalse(localsend.in_scope("not-an-ip", net))

if __name__ == "__main__":
    unittest.main()
