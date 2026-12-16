# Send to Device

AirDrop-style sharing for the [Omarchy](https://omarchy.org) bar. Send files and links from your desktop to any phone or computer on your network running [LocalSend](https://localsend.org): iPhone, iPad, Android, Mac, Windows, or Linux.

![Send to Device](preview.png)

- **One click from the bar.** A popup lists nearby LocalSend devices, ready to pick.
- **Links and text.** Paste a link (the popup pre-fills it from your clipboard) and it arrives on the phone as a message you can open or copy.
- **Files.** Choose them with your desktop's file chooser, or drag files from your file manager onto the bar icon.
- **Progress in the bar.** The icon changes while sending, and a notification confirms delivery.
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
2. Click the bar icon. The popup scans for devices (about 4 seconds) and selects the one you used last when it is present.
3. Paste a link and press **Send link** (or Enter), or press **Choose files…**. You can also drop files onto the bar icon.
4. Accept the transfer on the other device. Enable *Quick Save* in LocalSend to skip that prompt for trusted senders.

Devices only appear while they answer on the network. Each time the popup opens it scans again, so devices that left disappear from the list.

## How it works

`localsend.py` is a small client for the [LocalSend v2 protocol](https://github.com/localsend/protocol), written with the Python standard library and run on demand by the widget. Nothing runs in the background while the popup is closed.

- **Discovery** listens for LocalSend's multicast announcements (224.0.0.167:53317), announces itself once so devices reply, and probes LocalSend's port on hosts your computer already knows plus your local /24.
- **Identity.** On first use it creates a self-signed certificate in `~/.local/state/send-to-device/`. Its SHA-256 is the fingerprint other devices see; current LocalSend versions (iOS included) require this client certificate.
- **Sending** uses LocalSend's `prepare-upload` / `upload` endpoints. Text and links are sent as a message preview, files are streamed.

The computer appears under its hostname to other LocalSend devices while scanning, and it can only **send** with this plugin. To receive files, use the LocalSend desktop app.

## Troubleshooting

- **"No devices found"**: check LocalSend is open and in the foreground on the other device, on the same network (not a guest network or isolated Wi-Fi). Some routers block traffic between wired and wireless clients. Tap the refresh button in LocalSend's *Send* tab to make the device announce itself.
- **Declined / busy**: the transfer was rejected on the device, or it is already receiving something.
- Run the helper by hand to see what it finds: `python3 ~/.config/omarchy/plugins/io.github.flipelunico.send-to-device/localsend.py discover`

## Remove

```bash
omarchy plugin remove io.github.flipelunico.send-to-device
rm -rf ~/.local/state/send-to-device   # optional: certificate and last-used device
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
