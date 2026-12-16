#!/usr/bin/env python3
"""Minimal LocalSend v2 client used by the Send to Device Omarchy plugin.

Commands (all output is one JSON object per line on stdout):
  discover [--timeout S]              list LocalSend devices on the LAN
  send-files IP PORT PROTO FILE...    send files to a device
  send-text  IP PORT PROTO TEXT       send a text / link to a device
  pick [TITLE]                        open the desktop file chooser
  last                                print the last device used (or nothing)

Protocol reference: https://github.com/localsend/protocol
"""

import concurrent.futures
import hashlib
import ipaddress
import json
import mimetypes
import os
import secrets
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

MULTICAST_GROUP = "224.0.0.167"
DEFAULT_PORT = 53317
API = "/api/localsend/v2"
STATE_DIR = os.path.join(os.environ.get("XDG_STATE_HOME") or os.path.expanduser("~/.local/state"), "send-to-device")
LAST_FILE = os.path.join(STATE_DIR, "last-device.json")
CERT_FILE = os.path.join(STATE_DIR, "cert.pem")
KEY_FILE = os.path.join(STATE_DIR, "key.pem")
MAX_ALIAS = 64
MAX_TEXT = 64 * 1024
CHUNK = 256 * 1024

_ssl_ctx = None
_fingerprint = None


def emit(obj):
    sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
    sys.stdout.flush()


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
    # Peers use self-signed certificates; identity is the fingerprint, not a
    # CA chain, so server verification is disabled by design.
    global _ssl_ctx
    if _ssl_ctx is None:
        ensure_cert()
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.load_cert_chain(CERT_FILE, KEY_FILE)
        _ssl_ctx = ctx
    return _ssl_ctx


def my_info(port=DEFAULT_PORT, protocol="https", announce=None):
    info = {
        "alias": socket.gethostname()[:MAX_ALIAS] or "Omarchy",
        "version": "2.1",
        "deviceModel": "Omarchy",
        "deviceType": "desktop",
        "fingerprint": fingerprint(),
        "port": port,
        "protocol": protocol,
        "download": False,
    }
    if announce is not None:
        info["announce"] = announce
    return info


def clean_device(data, ip):
    """Validate an untrusted device announcement; return a safe dict or None."""
    if not isinstance(data, dict):
        return None
    fp = str(data.get("fingerprint") or "")[:128]
    if not fp or fp == fingerprint():
        return None
    try:
        port = int(data.get("port") or DEFAULT_PORT)
    except (TypeError, ValueError):
        return None
    if not 1 <= port <= 65535:
        return None
    proto = data.get("protocol") or "https"
    if proto not in ("http", "https"):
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
    return {"alias": alias, "model": model, "type": dtype, "ip": ip, "port": port, "protocol": proto, "fingerprint": fp}


def local_ipv4_networks():
    """Return (ip, network) pairs for global IPv4 addresses on this host."""
    out = []
    try:
        res = subprocess.run(["ip", "-4", "-j", "addr", "show", "scope", "global"], capture_output=True, text=True, timeout=3)
        for iface in json.loads(res.stdout or "[]"):
            for a in iface.get("addr_info", []):
                iface_net = ipaddress.IPv4Interface(f"{a['local']}/{a['prefixlen']}")
                out.append((a["local"], iface_net.network))
    except Exception:
        pass
    return out


def known_neighbors():
    """IPv4 hosts the kernel has recently talked to (cheap, likely alive)."""
    try:
        res = subprocess.run(["ip", "-4", "-j", "neigh", "show"], capture_output=True, text=True, timeout=3)
        return [n["dst"] for n in json.loads(res.stdout or "[]")
                if n.get("dst") and not set(n.get("state", [])) & {"FAILED", "INCOMPLETE"}]
    except Exception:
        return []


def http_json(url, body=None, timeout=5.0):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method="POST" if body is not None else "GET")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, timeout=timeout, context=ssl_ctx()) as resp:
        raw = resp.read(64 * 1024)
        return resp.status, (json.loads(raw) if raw else None)


# ---------------------------------------------------------------- discover

def discover(timeout):
    found = {}
    lock = threading.Lock()

    def add(data, ip):
        dev = clean_device(data, ip)
        if dev:
            with lock:
                found.setdefault(dev["fingerprint"], dev)

    # 1. Multicast listener: peers announce themselves when LocalSend opens or
    #    refreshes, and answer our announcement over UDP.
    stop = threading.Event()
    try:
        listener = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        listener.bind(("", DEFAULT_PORT))
        mreq = struct.pack("4sl", socket.inet_aton(MULTICAST_GROUP), socket.INADDR_ANY)
        listener.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
        listener.settimeout(0.3)

        def listen():
            while not stop.is_set():
                try:
                    data, addr = listener.recvfrom(8192)
                    add(json.loads(data), addr[0])
                except Exception:
                    continue

        threading.Thread(target=listen, daemon=True).start()
    except OSError:
        pass  # port busy without SO_REUSEPORT; the direct probes still work

    # 2. Announce ourselves on the standard port (the one the firewall allows).
    #    Nothing listens there for TCP, so peers fall back to a UDP reply.
    sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sender.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
    announcement = json.dumps(my_info(announce=True)).encode()

    def announce():
        for _ in range(3):
            try:
                sender.sendto(announcement, (MULTICAST_GROUP, DEFAULT_PORT))
            except OSError:
                pass
            time.sleep(0.6)

    threading.Thread(target=announce, daemon=True).start()

    # 3. Probe hosts directly: known neighbours first, then the rest of the subnet.
    own_ips = set()
    subnet = []
    nets = []
    for own, net in local_ipv4_networks():
        own_ips.add(own)
        if net.num_addresses > 256:  # probe at most the /24 around us; multicast covers the rest
            net = ipaddress.IPv4Interface(f"{own}/24").network
        nets.append(net)
        subnet.extend(str(h) for h in net.hosts())
    neighbors = [ip for ip in known_neighbors()
                 if any(ipaddress.IPv4Address(ip) in n for n in nets)]
    hosts = [h for h in dict.fromkeys(neighbors + subnet) if h not in own_ips]

    def probe(ip):
        for proto in ("https", "http"):
            try:
                _, data = http_json(f"{proto}://{ip}:{DEFAULT_PORT}{API}/info?fingerprint={fingerprint()}", timeout=1.5)
                if isinstance(data, dict):
                    data.setdefault("port", DEFAULT_PORT)
                    data.setdefault("protocol", proto)
                    add(data, ip)
                return
            except (ConnectionRefusedError, socket.timeout, TimeoutError):
                return  # nothing listening, don't retry the other scheme
            except Exception:
                continue

    deadline = time.monotonic() + timeout
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=128)
    futures = [pool.submit(probe, ip) for ip in hosts]
    concurrent.futures.wait(futures, timeout=max(0.5, deadline - time.monotonic()))
    pool.shutdown(wait=False, cancel_futures=True)

    remaining = deadline - time.monotonic()
    if remaining > 0:
        time.sleep(remaining)
    stop.set()

    devices = sorted(found.values(), key=lambda d: (d["type"] != "mobile", d["alias"].lower()))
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
    emit({"event": "picked", "paths": [p for p in paths if os.path.isfile(p)]})
    return 0


# -------------------------------------------------------------------- send

def remember(device):
    try:
        os.makedirs(STATE_DIR, exist_ok=True)
        with open(LAST_FILE, "w") as f:
            json.dump(device, f)
    except OSError:
        pass


def device_alias(ip, port, proto):
    try:
        _, data = http_json(f"{proto}://{ip}:{port}{API}/info", timeout=2)
        dev = clean_device(data, ip)
        if dev:
            return dev
    except Exception:
        pass
    return {"alias": ip, "model": "", "type": "", "ip": ip, "port": port, "protocol": proto, "fingerprint": ""}


def prepare(base, files_meta):
    body = {"info": my_info(), "files": files_meta}
    req = urllib.request.Request(base + "/prepare-upload", data=json.dumps(body).encode(), method="POST")
    req.add_header("Content-Type", "application/json")
    try:
        # Blocks until the person accepts or declines on the phone.
        with urllib.request.urlopen(req, timeout=180, context=ssl_ctx()) as resp:
            raw = resp.read(256 * 1024)
            return resp.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        return e.code, None


PREPARE_ERRORS = {
    401: "PIN required on the receiving device",
    403: "Declined on the receiving device",
    409: "The receiving device is busy with another transfer",
    429: "Too many requests, try again shortly",
}


def send(ip, port, proto, files_meta, sources):
    base = f"{proto}://{ip}:{port}{API}"
    emit({"event": "waiting"})
    try:
        status, data = prepare(base, files_meta)
    except Exception as e:
        emit({"event": "error", "message": f"Could not reach {ip}: {e.__class__.__name__}"})
        return 1

    dev = device_alias(ip, port, proto)
    if status == 204:
        remember(dev)
        emit({"event": "done", "alias": dev["alias"]})
        return 0
    if status != 200 or not isinstance(data, dict):
        emit({"event": "error", "message": PREPARE_ERRORS.get(status, f"Unexpected response ({status})")})
        return 1

    session = str(data.get("sessionId") or "")
    tokens = data.get("files") or {}
    total = sum(m["size"] for fid, m in files_meta.items() if fid in tokens)
    sent = 0
    last_emit = 0.0
    for fid, token in tokens.items():
        if fid not in sources:
            continue
        query = urllib.parse.urlencode({"sessionId": session, "fileId": fid, "token": str(token)})
        src = sources[fid]
        size = files_meta[fid]["size"]

        def body():
            nonlocal sent, last_emit
            if isinstance(src, bytes):
                sent += len(src)
                yield src
                return
            with open(src, "rb") as f:
                while True:
                    chunk = f.read(CHUNK)
                    if not chunk:
                        break
                    sent += len(chunk)
                    now = time.monotonic()
                    if now - last_emit > 0.25:
                        last_emit = now
                        emit({"event": "progress", "sent": sent, "total": total})
                    yield chunk

        req = urllib.request.Request(base + "/upload?" + query, data=body(), method="POST")
        req.add_header("Content-Length", str(size))
        req.add_header("Content-Type", "application/octet-stream")
        try:
            with urllib.request.urlopen(req, timeout=60, context=ssl_ctx()) as resp:
                resp.read(1024)
        except Exception as e:
            try:
                urllib.request.urlopen(urllib.request.Request(base + "/cancel?sessionId=" + urllib.parse.quote(session), method="POST"),
                                       timeout=3, context=ssl_ctx())
            except Exception:
                pass
            emit({"event": "error", "message": f"Upload failed: {e.__class__.__name__}"})
            return 1

    emit({"event": "progress", "sent": total, "total": total})
    remember(dev)
    emit({"event": "done", "alias": dev["alias"]})
    return 0


def file_meta(path):
    st = os.stat(path)
    name = os.path.basename(path)
    return {"id": secrets.token_hex(8), "fileName": name, "size": st.st_size,
            "fileType": mimetypes.guess_type(name)[0] or "application/octet-stream"}


def validate_target(ip, port, proto):
    ipaddress.IPv4Address(ip)
    port = int(port)
    if not 1 <= port <= 65535 or proto not in ("http", "https"):
        raise ValueError("bad target")
    return ip, port, proto


def main(argv):
    if not argv:
        print(__doc__, file=sys.stderr)
        return 2
    cmd, args = argv[0], argv[1:]
    try:
        if cmd == "discover":
            timeout = 4.0
            if args[:1] == ["--timeout"] and len(args) > 1:
                timeout = max(1.0, min(15.0, float(args[1])))
            discover(timeout)
            sys.stdout.flush()
            os._exit(0)  # don't wait for in-flight subnet probes to time out
        if cmd == "pick":
            return pick(" ".join(args)[:200] or "Send to Device")
        if cmd == "last":
            try:
                with open(LAST_FILE) as f:
                    d = json.load(f)
                dev = clean_device({"alias": d.get("alias"), "deviceModel": d.get("model"), "deviceType": d.get("type"),
                                   "port": d.get("port"), "protocol": d.get("protocol"),
                                   "fingerprint": d.get("fingerprint") or "last"}, str(d.get("ip", "")))
                if dev:
                    emit({"event": "last", "device": dev})
            except (OSError, ValueError):
                pass
            return 0
        if cmd == "send-files" and len(args) >= 4:
            ip, port, proto = validate_target(*args[:3])
            metas, sources = {}, {}
            for p in args[3:]:
                p = os.path.abspath(p)
                if not os.path.isfile(p):
                    emit({"event": "error", "message": f"Not a file: {os.path.basename(p)}"})
                    return 1
                m = file_meta(p)
                metas[m["id"]] = m
                sources[m["id"]] = p
            return send(ip, port, proto, metas, sources)
        if cmd == "send-text" and len(args) == 4:
            ip, port, proto = validate_target(*args[:3])
            text = args[3].strip()
            if not text:
                emit({"event": "error", "message": "Nothing to send"})
                return 1
            data = text[:MAX_TEXT].encode()
            fid = secrets.token_hex(8)
            metas = {fid: {"id": fid, "fileName": fid + ".txt", "size": len(data), "fileType": "text/plain", "preview": text[:MAX_TEXT]}}
            return send(ip, port, proto, metas, {fid: data})
    except (ValueError, IndexError) as e:
        emit({"event": "error", "message": f"Invalid arguments: {e}"})
        return 2
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
