#!/usr/bin/env python3
"""Minimal LocalSend v2 client used by the Send to Device Omarchy plugin.

Commands (all output is one JSON object per line on stdout):
  discover [--timeout S] [--interface IFACE] [--probe]
                                           find LocalSend devices on one interface
                                           (default: the default-route one) via
                                           multicast + /register replies; --probe
                                           also scans its /24, bounded
  interfaces                               list IPv4 interfaces that --probe accepts
  send-files [--trust] FP IP PORT FILE...  send files to the device with fingerprint FP
  send-text  [--trust] FP IP PORT TEXT     send a text / link to that device
  state                                    print the last device used and trusted devices
  pick [TITLE]                             open the desktop file chooser

Security model
  * Only HTTPS peers are supported. A LocalSend fingerprint is the SHA-256 of the
    peer's TLS certificate, so every connection pins the peer certificate to the
    expected fingerprint before any metadata or file content is sent. No redirects
    are followed and there is no fallback to plain HTTP.
  * Sending refuses devices that are not trusted yet. --trust records the device
    as trusted after its identity is verified; the widget only passes it once the
    user has confirmed a new recipient.
  * Files are opened once, checked to be regular files, and uploaded from that
    descriptor with exactly the announced number of bytes. A file that changes
    or ends early fails the transfer.

Protocol reference: https://github.com/localsend/protocol
"""

import concurrent.futures
import hashlib
import http.client
import ipaddress
import json
import mimetypes
import os
import re
import secrets
import socket
import ssl
import stat
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

MULTICAST_GROUP = "224.0.0.167"
DEFAULT_PORT = 53317
API = "/api/localsend/v2"
STATE_DIR = os.path.join(os.environ.get("XDG_STATE_HOME") or os.path.expanduser("~/.local/state"), "send-to-device")
LAST_FILE = os.path.join(STATE_DIR, "last-device.json")
TRUST_FILE = os.path.join(STATE_DIR, "trusted-devices.json")
CERT_FILE = os.path.join(STATE_DIR, "cert.pem")
KEY_FILE = os.path.join(STATE_DIR, "key.pem")

MAX_ALIAS = 64
MAX_TEXT = 64 * 1024
MAX_FILES = 100
MAX_PEERS = 32            # devices kept per scan
MAX_CANDIDATES = 64       # distinct announcements considered per scan
MAX_PROBE_HOSTS = 254     # active probe: one /24 on one interface
PROBE_WORKERS = 32
VERIFY_WORKERS = 8
MAX_TRUSTED = 200
CHUNK = 256 * 1024
FP_RE = re.compile(r"^[0-9A-F]{64}$")

_ssl_ctx = None
_fingerprint = None


class IdentityError(Exception):
    """The peer's certificate does not match the expected fingerprint."""


class FileChangedError(Exception):
    """A file changed or ended early while it was being sent."""


def emit(obj):
    sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
    sys.stdout.flush()


# ------------------------------------------------------------------ identity

def ensure_cert():
    """LocalSend 2.2+ (iOS) requires a client certificate (mTLS); our
    fingerprint is the SHA-256 of that certificate, as LocalSend does."""
    if os.path.isfile(CERT_FILE) and os.path.isfile(KEY_FILE):
        return
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    old = os.umask(0o077)
    try:
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-keyout", KEY_FILE, "-out", CERT_FILE, "-days", "36500",
                        "-subj", "/CN=LocalSend User"],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
    finally:
        os.umask(old)


def fingerprint():
    global _fingerprint
    if _fingerprint is None:
        ensure_cert()
        with open(CERT_FILE) as f:
            der = ssl.PEM_cert_to_DER_cert(f.read())
        _fingerprint = hashlib.sha256(der).hexdigest().upper()
    return _fingerprint


def ssl_ctx():
    # Peers use self-signed certificates, so there is no CA chain to verify.
    # Identity is checked by pinning the certificate hash (see pinned_request).
    global _ssl_ctx
    if _ssl_ctx is None:
        ensure_cert()
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(CERT_FILE, KEY_FILE)
        _ssl_ctx = ctx
    return _ssl_ctx


def normalize_fp(value):
    fp = str(value or "").strip().upper()
    return fp if FP_RE.match(fp) else None


def pinned_request(ip, port, method, path, expected_fp, body=None, headers=None, timeout=5.0, max_response=64 * 1024):
    """One HTTPS request whose peer certificate must hash to expected_fp.

    The certificate is checked right after the TLS handshake, before the request
    line, headers or body are sent. Returns (status, parsed_json_or_None, peer_fp).
    With expected_fp=None the certificate is not pinned, only reported (used to
    learn a peer's identity during discovery, never for sending)."""
    conn = http.client.HTTPSConnection(ip, port, context=ssl_ctx(), timeout=timeout)
    try:
        conn.connect()
        der = conn.sock.getpeercert(binary_form=True)
        peer_fp = hashlib.sha256(der).hexdigest().upper() if der else ""
        if expected_fp is not None and peer_fp != expected_fp:
            raise IdentityError("certificate does not match the device fingerprint")
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        raw = resp.read(max_response)
        data = None
        if raw:
            try:
                data = json.loads(raw)
            except ValueError:
                data = None
        return resp.status, data, peer_fp
    finally:
        conn.close()


def my_info(announce=None):
    info = {
        "alias": socket.gethostname()[:MAX_ALIAS] or "Omarchy",
        "version": "2.1",
        "deviceModel": "Omarchy",
        "deviceType": "desktop",
        "fingerprint": fingerprint(),
        "port": DEFAULT_PORT,
        "protocol": "https",
        "download": False,
    }
    if announce is not None:
        info["announce"] = announce
    return info


def clean_device(data, ip):
    """Validate an untrusted device announcement; return a safe dict or None.
    Only HTTPS devices with a certificate-hash fingerprint are accepted."""
    if not isinstance(data, dict):
        return None
    fp = normalize_fp(data.get("fingerprint"))
    if not fp or fp == fingerprint():
        return None
    try:
        port = int(data.get("port") or DEFAULT_PORT)
    except (TypeError, ValueError):
        return None
    if not 1 <= port <= 65535:
        return None
    if (data.get("protocol") or "https") != "https":
        return None
    try:
        ipaddress.IPv4Address(ip)
    except ValueError:
        return None
    alias = "".join(ch for ch in str(data.get("alias") or ip) if ch.isprintable())[:MAX_ALIAS]
    model = "".join(ch for ch in str(data.get("deviceModel") or "") if ch.isprintable())[:MAX_ALIAS]
    dtype = str(data.get("deviceType") or "")
    if dtype not in ("mobile", "desktop", "web", "headless", "server"):
        dtype = ""
    return {"alias": alias, "model": model, "type": dtype, "ip": ip, "port": port, "protocol": "https", "fingerprint": fp}


def verify_device(dev, timeout):
    """Ask the device for its info over a connection pinned to its fingerprint.
    Returns the refreshed device or None when it can't prove that identity."""
    try:
        status, data, _ = pinned_request(dev["ip"], dev["port"], "GET", f"{API}/info?fingerprint={fingerprint()}",
                                         dev["fingerprint"], timeout=timeout)
    except Exception:
        return None
    if status != 200 or not isinstance(data, dict):
        return None
    data = dict(data, port=dev["port"], protocol="https")
    fresh = clean_device(data, dev["ip"])
    if not fresh or fresh["fingerprint"] != dev["fingerprint"]:
        return None
    return fresh


# ---------------------------------------------------------------- state

def read_json(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def write_json(path, value):
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(value, f)
    os.replace(tmp, path)


def trusted():
    data = read_json(TRUST_FILE, {})
    return {fp: v for fp, v in data.items() if normalize_fp(fp)} if isinstance(data, dict) else {}


def trust(dev):
    data = trusted()
    data[dev["fingerprint"]] = {"alias": dev["alias"], "model": dev["model"], "trustedAt": int(time.time())}
    if len(data) > MAX_TRUSTED:
        data = dict(sorted(data.items(), key=lambda kv: kv[1].get("trustedAt", 0))[-MAX_TRUSTED:])
    write_json(TRUST_FILE, data)


def remember(dev):
    try:
        write_json(LAST_FILE, dev)
    except OSError:
        pass


# ---------------------------------------------------------------- network

def local_interfaces():
    """IPv4 interfaces with a global address, the default-route interface first:
    [{name, ip, subnet, network}] where subnet is the interface's own network
    (the discovery boundary) and network the /24 around us (the probe range)."""
    out = []
    try:
        res = subprocess.run(["ip", "-4", "-j", "addr", "show", "scope", "global"], capture_output=True, text=True, timeout=3)
        for iface in json.loads(res.stdout or "[]"):
            for a in iface.get("addr_info", []):
                if a.get("family") != "inet":
                    continue
                subnet = ipaddress.IPv4Interface(f"{a['local']}/{a['prefixlen']}").network
                net = subnet if subnet.num_addresses <= 256 else ipaddress.IPv4Interface(f"{a['local']}/24").network
                out.append({"name": iface["ifname"], "ip": a["local"], "subnet": str(subnet), "network": str(net)})
                break
        route = subprocess.run(["ip", "-4", "-j", "route", "show", "default"], capture_output=True, text=True, timeout=3)
        default_dev = next((r.get("dev") for r in json.loads(route.stdout or "[]")), None)
        out.sort(key=lambda i: i["name"] != default_dev)
    except Exception:
        pass
    return out


# ---------------------------------------------------------------- discover

def in_scope(ip, scope):
    try:
        return ipaddress.IPv4Address(ip) in scope
    except ValueError:
        return False


class RegisterServer(HTTPServer):
    """Short-lived HTTPS endpoint for LocalSend's /register replies.

    Peers answer a multicast announcement by POSTing their info to the
    announcer over HTTPS. Only that endpoint exists, bodies are capped, every
    connection gets a short timeout (TLS handshake included), and requests are
    handled one at a time. Registrations are only candidates: each one is
    verified by a pinned connection before it is shown.

    It listens only on the discovery interface's address, and a connection
    from outside that interface's subnet is closed right after accept(),
    before the TLS handshake, any response, or any connection back."""

    def __init__(self, on_register, bind_ip, scope, port=DEFAULT_PORT):
        self.on_register = on_register
        self.scope = scope
        self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.tls.minimum_version = ssl.TLSVersion.TLSv1_2
        self.tls.load_cert_chain(CERT_FILE, KEY_FILE)
        super().__init__((bind_ip, port), RegisterHandler)

    def server_bind(self):
        # Skip HTTPServer's reverse-DNS lookup, which can stall for seconds.
        self.socket.bind(self.server_address)
        self.server_address = self.socket.getsockname()
        self.server_name, self.server_port = "localhost", self.server_address[1]

    def get_request(self):
        sock, addr = self.socket.accept()
        if not in_scope(addr[0], self.scope):
            sock.close()
            raise OSError("registration from outside the discovery subnet")
        sock.settimeout(2.0)
        return self.tls.wrap_socket(sock, server_side=True), addr

    def handle_error(self, request, client_address):
        pass


class RegisterHandler(BaseHTTPRequestHandler):
    timeout = 2.0

    def log_message(self, *args):
        pass

    def reply(self, code, body=b""):
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if not in_scope(self.client_address[0], self.server.scope):
            return self.reply(403)
        if self.path.split("?")[0] != API + "/register":
            return self.reply(404)
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return self.reply(400)
        if not 0 < length <= 64 * 1024:
            return self.reply(413)
        try:
            self.server.on_register(json.loads(self.rfile.read(length)), self.client_address[0])
        except Exception:
            return self.reply(400)
        self.reply(200, json.dumps(my_info()).encode())

    def do_GET(self):
        self.reply(404)


def discover(timeout, iface_name=None, probe=False):
    """Look for devices on ONE interface (the default-route one unless named):
    listeners bind to its address and only peers inside its subnet are
    considered or contacted."""
    ifaces = local_interfaces()
    iface = next((i for i in ifaces if i["name"] == iface_name), None) if iface_name else (ifaces[0] if ifaces else None)
    if iface is None:
        if iface_name:
            emit({"event": "error", "message": f"Unknown network interface: {iface_name}"[:200]})
            os._exit(1)
        emit({"event": "devices", "devices": []})
        return
    scope = ipaddress.IPv4Network(iface["subnet"])

    start = time.monotonic()
    deadline = start + timeout
    # Hard ceiling: whatever is still running is abandoned and the process ends.
    hard_deadline = deadline + 3.0
    threading.Thread(target=lambda: (time.sleep(max(0.0, hard_deadline - time.monotonic())), os._exit(0)),
                     daemon=True).start()

    found = {}
    seen = set()
    pending = []
    lock = threading.Lock()
    verifier = concurrent.futures.ThreadPoolExecutor(max_workers=VERIFY_WORKERS)

    def remaining():
        return max(0.2, hard_deadline - 1.0 - time.monotonic())

    def check(dev):
        fresh = verify_device(dev, timeout=min(2.0, remaining()))
        if fresh:
            with lock:
                if len(found) < MAX_PEERS:
                    found.setdefault(fresh["fingerprint"], fresh)

    def candidate(data, ip):
        if not in_scope(ip, scope):
            return
        dev = clean_device(data, ip)
        if not dev:
            return
        key = (dev["fingerprint"], ip, dev["port"])
        with lock:
            if key in seen or len(seen) >= MAX_CANDIDATES:
                return
            seen.add(key)
            pending.append(verifier.submit(check, dev))

    # 1. Peers answer our announcement by registering over HTTPS (LocalSend's
    #    normal reply); the port can be taken by the LocalSend desktop app.
    register_server = None
    try:
        register_server = RegisterServer(candidate, iface["ip"], scope)
        threading.Thread(target=register_server.serve_forever, kwargs={"poll_interval": 0.2}, daemon=True).start()
    except OSError:
        register_server = None

    # 2. Multicast: peers announce themselves when LocalSend opens or refreshes,
    #    and some reply to our announcement over UDP.
    stop = threading.Event()
    try:
        listener = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        listener.bind((MULTICAST_GROUP, DEFAULT_PORT))  # group traffic only
        mreq = struct.pack("4s4s", socket.inet_aton(MULTICAST_GROUP), socket.inet_aton(iface["ip"]))
        listener.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
        listener.settimeout(0.3)

        def listen():
            while not stop.is_set():
                try:
                    data, addr = listener.recvfrom(8192)
                    candidate(json.loads(data), addr[0])
                except Exception:
                    continue

        threading.Thread(target=listen, daemon=True).start()
    except OSError:
        pass  # port busy without SO_REUSEPORT (e.g. the LocalSend desktop app)

    sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sender.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
    sender.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(iface["ip"]))
    announcement = json.dumps(my_info(announce=True)).encode()

    def announce():
        for _ in range(3):
            try:
                sender.sendto(announcement, (MULTICAST_GROUP, DEFAULT_PORT))
            except OSError:
                pass
            time.sleep(0.6)

    threading.Thread(target=announce, daemon=True).start()

    # 3. Optional, explicit active probe of the interface's /24.
    prober = None
    if probe:
        net = ipaddress.IPv4Network(iface["network"])
        hosts = [str(h) for h in net.hosts() if str(h) != iface["ip"]][:MAX_PROBE_HOSTS]

        def probe(ip):
            if time.monotonic() > deadline:
                return
            try:
                # Learn the certificate hash, then require the announced
                # fingerprint to be that hash.
                status, data, peer_fp = pinned_request(ip, DEFAULT_PORT, "GET", f"{API}/info?fingerprint={fingerprint()}",
                                                       None, timeout=min(1.0, remaining()))
            except Exception:
                return
            if status == 200 and isinstance(data, dict) and normalize_fp(data.get("fingerprint")) == peer_fp:
                dev = clean_device(dict(data, port=DEFAULT_PORT, protocol="https"), ip)
                if dev:
                    with lock:
                        if len(found) < MAX_PEERS:
                            found.setdefault(dev["fingerprint"], dev)

        prober = concurrent.futures.ThreadPoolExecutor(max_workers=PROBE_WORKERS)
        for ip in hosts:
            prober.submit(probe, ip)

    # 4. Collect until the deadline, give in-flight verifications a moment, report.
    time.sleep(max(0.0, deadline - time.monotonic()))
    stop.set()
    if register_server:
        threading.Thread(target=register_server.shutdown, daemon=True).start()
    if prober:
        prober.shutdown(wait=False, cancel_futures=True)
    with lock:
        waiting = list(pending)
    concurrent.futures.wait(waiting, timeout=1.5)
    verifier.shutdown(wait=False, cancel_futures=True)

    with lock:
        devices = sorted(found.values(), key=lambda d: (d["type"] != "mobile", d["alias"].lower()))[:MAX_PEERS]
    emit({"event": "devices", "devices": devices})


# -------------------------------------------------------------------- pick

def pick_portal(title):
    """Open the XDG desktop portal file chooser; return a list of paths,
    [] when cancelled, or None when the portal is unavailable."""
    try:
        import gi
        gi.require_version("Gio", "2.0")
        from gi.repository import Gio, GLib
    except Exception:
        return None
    try:
        bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
        token = "senddevice" + secrets.token_hex(6)
        sender = bus.get_unique_name()[1:].replace(".", "_")
        handle = f"/org/freedesktop/portal/desktop/request/{sender}/{token}"
        loop = GLib.MainLoop()
        result = {"paths": []}

        def on_response(_conn, _sender, _path, _iface, _signal, params):
            code, results = params.unpack()
            if code == 0:
                for uri in results.get("uris", []):
                    if uri.startswith("file://"):
                        result["paths"].append(urllib.parse.unquote(urllib.parse.urlparse(uri).path))
            loop.quit()

        sub = bus.signal_subscribe("org.freedesktop.portal.Desktop", "org.freedesktop.portal.Request", "Response",
                                   handle, None, Gio.DBusSignalFlags.NO_MATCH_RULE, on_response)
        options = {"handle_token": GLib.Variant("s", token), "multiple": GLib.Variant("b", True)}
        bus.call_sync("org.freedesktop.portal.Desktop", "/org/freedesktop/portal/desktop",
                      "org.freedesktop.portal.FileChooser", "OpenFile",
                      GLib.Variant("(ssa{sv})", ("", title, options)),
                      None, Gio.DBusCallFlags.NONE, 10000, None)
        loop.run()
        bus.signal_unsubscribe(sub)
        return result["paths"]
    except Exception:
        return None


def pick(title):
    paths = pick_portal(title)
    if paths is None:
        for cmd in (["zenity", "--file-selection", "--multiple", "--separator=\n", "--title=" + title],
                    ["kdialog", "--getopenfilename", os.path.expanduser("~"), "--multiple", "--separate-output"]):
            try:
                res = subprocess.run(cmd, capture_output=True, text=True)
                paths = [p for p in res.stdout.splitlines() if p.startswith("/")]
                break
            except FileNotFoundError:
                continue
    if paths is None:
        emit({"event": "error", "message": "No file chooser available (xdg-desktop-portal, zenity or kdialog)"})
        return 1
    emit({"event": "picked", "paths": [p for p in paths if os.path.isfile(p)][:MAX_FILES]})
    return 0


# -------------------------------------------------------------------- send

class OpenedFile:
    """A regular file opened once; uploads read exactly the size seen at open."""

    def __init__(self, path):
        self.name = os.path.basename(path)
        self.fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOCTTY | os.O_NONBLOCK)
        st = os.fstat(self.fd)
        if not stat.S_ISREG(st.st_mode):
            os.close(self.fd)
            raise ValueError(f"Not a regular file: {self.name}")
        self.size = st.st_size
        self.signature = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)

    def check_unchanged(self):
        st = os.fstat(self.fd)
        if (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns) != self.signature:
            raise FileChangedError(f"{self.name} changed while sending")

    def chunks(self, on_progress=None):
        self.check_unchanged()
        offset = 0
        while offset < self.size:
            chunk = os.pread(self.fd, min(CHUNK, self.size - offset), offset)
            if not chunk:
                raise FileChangedError(f"{self.name} ended early while sending")
            offset += len(chunk)
            if on_progress:
                on_progress(len(chunk))
            yield chunk
        self.check_unchanged()

    def close(self):
        try:
            os.close(self.fd)
        except OSError:
            pass


PREPARE_ERRORS = {
    401: "PIN required on the receiving device",
    403: "Declined on the receiving device",
    409: "The receiving device is busy with another transfer",
    429: "Too many requests, try again shortly",
}


def send(target, files_meta, sources, allow_trust):
    fp, ip, port = target
    known = trusted()
    if fp not in known and not allow_trust:
        emit({"event": "untrusted", "fingerprint": fp})
        return 3

    # Prove the device's identity before telling it anything about the files.
    dev = verify_device({"ip": ip, "port": port, "fingerprint": fp}, timeout=5)
    if not dev:
        emit({"event": "error", "message": "Could not verify the device's identity (is LocalSend open?)"})
        return 1
    if fp not in known:
        trust(dev)

    emit({"event": "waiting"})
    body = json.dumps({"info": my_info(), "files": files_meta}).encode()
    try:
        # Blocks until the person accepts or declines on the device.
        status, data, _ = pinned_request(ip, port, "POST", f"{API}/prepare-upload", fp, body=body,
                                         headers={"Content-Type": "application/json"},
                                         timeout=180, max_response=256 * 1024)
    except IdentityError:
        emit({"event": "error", "message": "Device identity changed, transfer stopped"})
        return 1
    except Exception as e:
        emit({"event": "error", "message": f"Could not reach the device: {e.__class__.__name__}"})
        return 1

    if status == 204:
        remember(dev)
        emit({"event": "done", "alias": dev["alias"]})
        return 0
    if status != 200 or not isinstance(data, dict):
        emit({"event": "error", "message": PREPARE_ERRORS.get(status, f"Unexpected response ({status})")})
        return 1

    session = str(data.get("sessionId") or "")[:256]
    tokens = data.get("files") if isinstance(data.get("files"), dict) else {}
    accepted = [fid for fid in tokens if fid in sources]
    total = sum(files_meta[fid]["size"] for fid in accepted)
    progress = {"sent": 0, "last": 0.0}

    def on_progress(n):
        progress["sent"] += n
        now = time.monotonic()
        if now - progress["last"] > 0.25:
            progress["last"] = now
            emit({"event": "progress", "sent": progress["sent"], "total": total})

    for fid in accepted:
        src = sources[fid]
        query = urllib.parse.urlencode({"sessionId": session, "fileId": fid, "token": str(tokens[fid])[:512]})
        if isinstance(src, bytes):
            payload = src
            on_progress(len(src))
        else:
            payload = src.chunks(on_progress)
        try:
            status, _, _ = pinned_request(ip, port, "POST", f"{API}/upload?{query}", fp, body=payload,
                                          headers={"Content-Type": "application/octet-stream",
                                                   "Content-Length": str(files_meta[fid]["size"])},
                                          timeout=60)
            if status != 200:
                raise RuntimeError(f"upload rejected ({status})")
        except Exception as e:
            try:
                pinned_request(ip, port, "POST", f"{API}/cancel?" + urllib.parse.urlencode({"sessionId": session}), fp, timeout=3)
            except Exception:
                pass
            if isinstance(e, FileChangedError):
                message = str(e)
            elif isinstance(e, IdentityError):
                message = "Device identity changed, transfer stopped"
            else:
                message = f"Upload failed: {e.__class__.__name__}"
            emit({"event": "error", "message": message[:200]})
            return 1

    emit({"event": "progress", "sent": total, "total": total})
    remember(dev)
    emit({"event": "done", "alias": dev["alias"]})
    return 0


def parse_target(args):
    allow_trust = bool(args) and args[0] == "--trust"
    if allow_trust:
        args = args[1:]
    if len(args) < 4:
        raise ValueError("missing arguments")
    fp = normalize_fp(args[0])
    if not fp:
        raise ValueError("bad fingerprint")
    ip = str(ipaddress.IPv4Address(args[1]))
    port = int(args[2])
    if not 1 <= port <= 65535:
        raise ValueError("bad port")
    return allow_trust, (fp, ip, port), args[3:]


def main(argv):
    if not argv:
        print(__doc__, file=sys.stderr)
        return 2
    cmd, args = argv[0], argv[1:]
    try:
        if cmd == "discover":
            timeout, iface, probe = 4.0, None, False
            i = 0
            while i < len(args):
                if args[i] == "--timeout" and i + 1 < len(args):
                    timeout = max(1.0, min(10.0, float(args[i + 1])))
                    i += 2
                elif args[i] == "--interface" and i + 1 < len(args):
                    iface = args[i + 1][:32]
                    i += 2
                elif args[i] == "--probe":
                    probe = True
                    i += 1
                else:
                    raise ValueError(f"unknown option {args[i]}")
            discover(timeout, iface, probe)
            sys.stdout.flush()
            os._exit(0)  # don't wait for abandoned probes
        if cmd == "interfaces":
            emit({"event": "interfaces", "interfaces": local_interfaces()[:8]})
            return 0
        if cmd == "state":
            last = read_json(LAST_FILE, None)
            last_fp = normalize_fp(last.get("fingerprint")) if isinstance(last, dict) else None
            emit({"event": "state", "lastFingerprint": last_fp or "", "trusted": sorted(trusted().keys())})
            return 0
        if cmd == "pick":
            return pick(" ".join(args)[:200] or "Send to Device")
        if cmd == "send-files":
            allow_trust, target, paths = parse_target(args)
            if len(paths) > MAX_FILES:
                raise ValueError(f"at most {MAX_FILES} files")
            metas, sources = {}, {}
            try:
                for p in paths:
                    try:
                        opened = OpenedFile(os.path.abspath(p))
                    except (OSError, ValueError) as e:
                        emit({"event": "error", "message": (str(e) if isinstance(e, ValueError) else f"Cannot open {os.path.basename(p)}")[:200]})
                        return 1
                    fid = secrets.token_hex(8)
                    metas[fid] = {"id": fid, "fileName": opened.name, "size": opened.size,
                                  "fileType": mimetypes.guess_type(opened.name)[0] or "application/octet-stream"}
                    sources[fid] = opened
                return send(target, metas, sources, allow_trust)
            finally:
                for src in sources.values():
                    src.close()
        if cmd == "send-text":
            allow_trust, target, rest = parse_target(args)
            if len(rest) != 1 or not rest[0].strip():
                raise ValueError("nothing to send")
            text = rest[0].strip()[:MAX_TEXT]
            data = text.encode()
            fid = secrets.token_hex(8)
            metas = {fid: {"id": fid, "fileName": fid + ".txt", "size": len(data), "fileType": "text/plain", "preview": text}}
            return send(target, metas, {fid: data}, allow_trust)
    except (ValueError, IndexError) as e:
        emit({"event": "error", "message": f"Invalid arguments: {e}"[:200]})
        return 2
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
