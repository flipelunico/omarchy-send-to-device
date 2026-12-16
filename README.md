# Send to Device

AirDrop-style sharing for the [Omarchy](https://omarchy.org) bar. Send files and links from your desktop to any phone or computer on your network running [LocalSend](https://localsend.org): iPhone, iPad, Android, Mac, Windows, or Linux.

![Send to Device](preview.png)

- **One click from the bar.** A popup lists nearby LocalSend devices, ready to pick.
- **Links and text.** Paste a link (the popup pre-fills it from your clipboard) and it arrives on the phone as a message you can open or copy.
- **Files.** Choose them with your desktop's file chooser, or drag files from your file manager onto the bar icon.
- **Progress in the bar.** The icon changes while sending, and a notification confirms delivery.
- **Only to the device you confirmed.** The first transfer to a device asks you to confirm it; after that, every connection checks the device's certificate, so nothing goes to an impostor on the network.
- **No cloud.** Everything travels directly over your local network, encrypted with TLS.

Follows your Omarchy theme and language (English and Spanish included; other languages fall back to English).

## Requirements

- Omarchy with the shell plugin system (`omarchy plugin` command).
- The **LocalSend app on the receiving device** ([App Store](https://apps.apple.com/app/localsend/id1661733229), [Google Play](https://play.google.com/store/apps/details?id=org.localsend.localsend_app), [other platforms](https://localsend.org/download)), on the same Wi-Fi/LAN as your computer.

Everything the plugin uses on the computer ships with Omarchy: `python3` (standard library plus PyGObject for the file chooser), `openssl`, `iproute2` (`ip`), `wl-clipboard` (`wl-paste`), and `xdg-desktop-portal`. `zenity` or `kdialog` are used as a file-chooser fallback if the portal is unavailable. The LocalSend desktop app is **not** required.

Omarchy's firewall already allows LocalSend's port (53317 TCP/UDP). If you use another firewall, allow that port.

## Install

```bash
omarchy plugin add https://github.com/flipelunico/omarchy-send-to-device --enable
```

Or put it on the bar yourself afterwards:

```bash
omarchy plugin enable io.github.flipelunico.send-to-device
omarchy bar put io.github.flipelunico.send-to-device --section right
```

## Usage

1. Open LocalSend on the other device. **On iPhone and iPad, keep the app in the foreground**: iOS suspends it in the background, and then it can't be found.
2. Click the bar icon. The popup looks for devices (about 4 seconds). Devices you haven't sent to before are marked **new**; a device you trusted is selected automatically (the last one used first).
3. Pick the device, paste a link and press **Send link** (or Enter), or press **Choose files…**. You can also drop files onto the bar icon.
4. **The first time** you send to a device, the popup asks you to confirm it, showing its address and the start of its fingerprint. Confirm only if it is your device. It is remembered from then on.
5. Accept the transfer on the other device. Enable *Quick Save* in LocalSend to skip that prompt for trusted senders.

Devices only appear while they answer on the network and prove their identity. Each time the popup opens it looks again, so devices that left disappear from the list. If nothing shows up, a **Scan network** button probes your local network directly (see below).

## How it works

`localsend.py` is a small client for the [LocalSend v2 protocol](https://github.com/localsend/protocol), written with the Python standard library and run on demand by the widget. Nothing runs in the background while the popup is closed.

- **Discovery (default)** is LocalSend's own, on **one interface** (the one with your default route): it multicasts an announcement (224.0.0.167:53317) through that interface, listens for announcements, and for those 4 seconds accepts devices' HTTPS `/register` replies on port 53317 of that interface's address only. Peers outside that interface's subnet are dropped before any handshake, reply or connection back (so VPN, container or other networks are never involved). Nothing else is scanned.
- **Scan network (on request only)** probes LocalSend's port on the /24 of the interface you pick, with hard limits: at most 254 hosts, 32 connections at a time, 32 devices kept, and the helper exits within a few seconds no matter what.
- **Identity.** A LocalSend fingerprint is the SHA-256 of the device's TLS certificate. Every connection checks the certificate against the expected fingerprint right after the TLS handshake, before any request is sent; a device that can't prove its fingerprint is never listed. Only HTTPS devices are supported (no plain HTTP, no redirects).
- **Trust.** Sending to a device you haven't confirmed is refused by the helper; the widget asks first and then records the device in `~/.local/state/send-to-device/trusted-devices.json`. To forget a device, remove its entry (or the file).
- **Your certificate.** On first use the plugin creates its own self-signed certificate in `~/.local/state/send-to-device/` (private key readable only by you). Its hash is the fingerprint other devices see; current LocalSend versions require this client certificate.
- **Sending** uses LocalSend's `prepare-upload` / `upload` endpoints. Text and links are sent as a message preview. Each file is opened once when you pick it and streamed from that handle with exactly the announced size; a file that changes or shrinks meanwhile fails the transfer instead of sending something else.

The computer appears under its hostname to other LocalSend devices while scanning, and it can only **send** with this plugin. To receive files, use the LocalSend desktop app.

## Troubleshooting

- **"No devices found"**: check LocalSend is open and in the foreground on the other device, on the same network (not a guest network or isolated Wi-Fi). Some routers block multicast or traffic between wired and wireless clients: try **Scan network**, or tap the refresh button in LocalSend's *Send* tab. If the LocalSend desktop app is running on this computer it holds port 53317; quit it while scanning.
- **"Could not verify the device's identity"**: the device stopped answering (LocalSend closed or backgrounded), or a different device answered at that address.
- **Declined / busy**: the transfer was rejected on the device, or it is already receiving something.
- Run the helper by hand to see what it finds: `python3 ~/.config/omarchy/plugins/io.github.flipelunico.send-to-device/localsend.py discover`

## Remove

```bash
omarchy plugin remove io.github.flipelunico.send-to-device
rm -rf ~/.local/state/send-to-device   # optional: certificate, trusted devices, last-used device
```

## Development

```bash
omarchy plugin validate .
qmllint -I "$OMARCHY_PATH/shell" *.qml
python3 -m unittest discover -s tests
node tests/sanitize.test.mjs
```

## License

[MIT](LICENSE). LocalSend is a trademark of its respective owners; this plugin is an independent client of its open protocol and is not affiliated with the LocalSend project.
