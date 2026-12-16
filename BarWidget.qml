import QtQuick
import Quickshell.Io
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import "Sanitize.js" as Sanitize

BarWidget {
  id: root
  moduleName: "io.github.flipelunico.send-to-device"
  implicitWidth: button.implicitWidth
  implicitHeight: button.implicitHeight

  // ---- state ---------------------------------------------------------------
  property bool popupOpen: false
  property var devices: []
  property var target: null          // { alias, ip, port, fingerprint, ... } — always a device from the last scan
  property string preferredFingerprint: "" // last device used; preselected when it shows up and is trusted
  property var trustedFingerprints: []     // devices the user confirmed before
  property var interfaces: []              // [{ name, ip, network }] for the explicit network scan
  property var pendingSend: null           // { args, summary, fingerprint } waiting for the user to confirm a new device
  property var lastSend: null              // { args, summary } of the transfer in flight
  property bool scanning: false
  property bool scannedOnce: false
  property bool busy: false
  property string phase: ""          // "", "waiting", "sending", "done", "error"
  property real progress: 0
  property string message: ""        // error text from the helper
  property string doneAlias: ""
  property string pendingSummary: "" // what is being sent, for the notification

  readonly property string helper: decodeURIComponent(String(Qt.resolvedUrl("localsend.py")).replace(/^file:\/\//, ""))
  readonly property string targetName: target ? target.alias : ""
  readonly property bool targetTrusted: target !== null && isTrusted(target.fingerprint)

  function close() { popupOpen = false }

  function statusText() {
    if (phase === "waiting") return strings.t("waiting").arg(targetName)
    if (phase === "sending") return strings.t("sending").arg(Commons.I18n.formatNumber(Math.round(progress * 100)))
    if (phase === "done") return strings.t("done").arg(doneAlias)
    if (phase === "error") return strings.t("failed").arg(message)
    return ""
  }

  function sameDevice(a, b) {
    return !!(a && b && a.fingerprint === b.fingerprint)
  }

  function isTrusted(fp) {
    return trustedFingerprints.indexOf(fp) !== -1
  }

  // "32B6 ACEF F0A2 F5B2": enough of the certificate hash to tell devices apart.
  function shortFingerprint(fp) {
    return String(fp || "").slice(0, 16).replace(/(.{4})(?=.)/g, "$1 ")
  }

  // Multicast on the default-route interface, unless the user asks to scan
  // one interface's network.
  function scan(probeInterface) {
    if (scanning) return
    scanning = true
    var cmd = ["python3", "-I", helper, "discover", "--timeout", "4"]
    if (probeInterface) cmd.push("--interface", probeInterface, "--probe")
    scanProc.command = cmd
    scanProc.running = true
  }

  function startSend(args, summary) {
    if (busy) return
    busy = true
    phase = "waiting"
    progress = 0
    message = ""
    pendingSummary = summary
    lastSend = { args: args, summary: summary }
    sendProc.command = ["python3", "-I", helper].concat(args)
    sendProc.running = true
  }

  // Every send names the device by fingerprint. A device the user hasn't
  // confirmed yet goes through the confirmation card first.
  function requestSend(command, rest, summary) {
    if (busy) return
    if (!target) { phase = "error"; message = strings.t("pickDevice"); popupOpen = true; return }
    var args = [command, target.fingerprint, target.ip, String(target.port)].concat(rest)
    if (isTrusted(target.fingerprint)) {
      startSend(args, summary)
    } else {
      pendingSend = { args: args, summary: summary, fingerprint: target.fingerprint }
      popupOpen = true
    }
  }

  function confirmPending() {
    if (!pendingSend) return
    var p = pendingSend
    pendingSend = null
    trustedFingerprints = trustedFingerprints.concat([p.fingerprint])
    startSend([p.args[0], "--trust"].concat(p.args.slice(1)), p.summary)
  }

  function sendText(text) {
    var t = String(text || "").trim()
    if (!t) return
    requestSend("send-text", [t], t.length > 120 ? t.slice(0, 120) + "…" : t)
  }

  function sendFiles(paths) {
    if (!paths.length) return
    var names = paths.map(function(p) { return p.split("/").pop() })
    requestSend("send-files", paths,
                names.length === 1 ? names[0] : strings.tn("filesCount", names.length).arg(Commons.I18n.formatNumber(names.length)))
  }

  onTargetChanged: if (pendingSend && (!target || target.fingerprint !== pendingSend.fingerprint)) pendingSend = null

  function notify(headline, body) {
    notifyProc.command = ["omarchy-notification-send", "-g", "\u{F09D5}", Sanitize.plain(headline, 120), Sanitize.plain(body, 200)]
    notifyProc.running = true
  }

  Component.onCompleted: {
    stateProc.command = ["python3", "-I", helper, "state"]
    stateProc.running = true
  }

  onPopupOpenChanged: {
    if (!popupOpen) { pendingSend = null; return }
    if (interfaces.length === 0) {
      interfacesProc.command = ["python3", "-I", helper, "interfaces"]
      interfacesProc.running = true
    }
    if (phase === "done" || phase === "error") phase = ""
    scan()  // every open, so devices that left the network drop off the list
    if (linkField.text === "") {
      clipProc.command = ["wl-paste", "--no-newline", "--type", "text/plain"]
      clipProc.running = true
    }
  }

  Translations { id: strings; directory: Qt.resolvedUrl("i18n") }

  // ---- processes -----------------------------------------------------------
  Process {
    id: stateProc
    stdout: SplitParser {
      onRead: function(line) {
        try {
          var ev = JSON.parse(line)
          if (ev.event !== "state") return
          root.preferredFingerprint = String(ev.lastFingerprint || "")
          if (Array.isArray(ev.trusted)) root.trustedFingerprints = ev.trusted.map(String)
        } catch (e) {}
      }
    }
  }

  Process {
    id: interfacesProc
    stdout: SplitParser {
      onRead: function(line) {
        try {
          var ev = JSON.parse(line)
          if (ev.event === "interfaces" && Array.isArray(ev.interfaces)) root.interfaces = ev.interfaces.slice(0, 2)
        } catch (e) {}
      }
    }
  }

  Process {
    id: scanProc
    stdout: SplitParser {
      onRead: function(line) {
        try {
          var ev = JSON.parse(line)
          if (ev.event !== "devices" || !Array.isArray(ev.devices)) return
          var list = ev.devices.slice(0, 32)
          root.devices = list
          // Only devices that answered can be targets. Keep the current one if it
          // is still here; otherwise preselect only a device the user trusted
          // (the last one used first). A new device must be picked by hand.
          var keep = list.filter(function(d) { return root.sameDevice(d, root.target) })
          var last = list.filter(function(d) { return d.fingerprint === root.preferredFingerprint && root.isTrusted(d.fingerprint) })
          var known = list.filter(function(d) { return root.isTrusted(d.fingerprint) })
          root.target = keep.length ? keep[0] : (last.length ? last[0] : (known.length ? known[0] : null))
        } catch (e) {}
      }
    }
    onExited: { root.scanning = false; root.scannedOnce = true }
  }

  Process {
    id: sendProc
    stdout: SplitParser {
      onRead: function(line) {
        var ev
        try { ev = JSON.parse(line) } catch (e) { return }
        if (ev.event === "waiting") root.phase = "waiting"
        else if (ev.event === "progress") {
          root.phase = "sending"
          root.progress = ev.total > 0 ? Math.min(1, ev.sent / ev.total) : 1
        } else if (ev.event === "done") {
          root.phase = "done"
          root.doneAlias = String(ev.alias || root.targetName).slice(0, 64)
          root.notify(strings.t("done").arg(root.doneAlias), root.pendingSummary)
          linkField.text = ""
        } else if (ev.event === "untrusted" && root.lastSend && root.target) {
          // The helper doesn't know this device (trust file removed): ask again.
          root.trustedFingerprints = root.trustedFingerprints.filter(function(f) { return f !== root.target.fingerprint })
          root.phase = ""
          root.pendingSend = { args: root.lastSend.args, summary: root.lastSend.summary, fingerprint: root.target.fingerprint }
          root.popupOpen = true
        } else if (ev.event === "error") {
          root.phase = "error"
          root.message = String(ev.message || "").slice(0, 200)
        }
      }
    }
    onExited: function(code) {
      root.busy = false
      if (root.pendingSend) return
      if (code !== 0 && root.phase !== "error") { root.phase = "error"; root.message = "exit " + code }
      if (root.phase === "error") root.notify(root.statusText(), root.pendingSummary)
      clearStatus.restart()
    }
  }

  Process {
    id: pickProc
    stdout: SplitParser {
      onRead: function(line) {
        var ev
        try { ev = JSON.parse(line) } catch (e) { return }
        if (ev.event === "picked" && Array.isArray(ev.paths)) {
          root.sendFiles(ev.paths.filter(function(p) { return typeof p === "string" && p.charAt(0) === "/" }))
        } else if (ev.event === "error") {
          root.phase = "error"
          root.message = String(ev.message || "").slice(0, 200)
        }
      }
    }
  }

  Process {
    id: clipProc
    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: {
        var t = String(text || "").trim()
        if (linkField.text === "" && t.length < 2048 && /^https?:\/\/\S+$/.test(t)) linkField.text = t
      }
    }
  }

  Process { id: notifyProc }

  // Clears the "sent" / "failed" line a while after the transfer ends.
  Timer {
    id: clearStatus
    interval: 8000
    onTriggered: if (!root.busy && !root.popupOpen) root.phase = ""
  }

  // ---- bar button ----------------------------------------------------------
  WidgetButton {
    id: button
    anchors.fill: parent
    bar: root.bar
    text: root.busy ? "\u{F1163}" : (root.phase === "error" ? "\u{F0028}" : "\u{F09D5}")
    active: root.busy || dropArea.containsDrag
    tooltipText: root.phase !== "" ? root.statusText()
      : (root.target ? strings.t("tooltip.target").arg(root.targetName) : strings.t("tooltip.idle"))
    onPressed: function(mouseButton) {
      root.popupOpen = !root.popupOpen
    }
  }

  DropArea {
    id: dropArea
    anchors.fill: parent
    keys: ["text/uri-list"]
    onDropped: function(drop) {
      var paths = []
      for (var i = 0; i < drop.urls.length; i++) {
        var u = String(drop.urls[i])
        if (u.indexOf("file://") === 0) paths.push(decodeURIComponent(u.replace(/^file:\/\/[^\/]*/, "")))
        else if (/^https?:\/\//.test(u)) { root.sendText(u); return }
      }
      root.sendFiles(paths)
      drop.accept()
    }
  }

  // ---- popup ---------------------------------------------------------------
  component Label: Text {
    textFormat: Text.PlainText
    color: Commons.Color.popups.text
    font.family: Style.font.family
    font.pixelSize: Style.font.body
    wrapMode: Text.Wrap
  }

  PopupCard {
    id: popup
    anchorItem: root
    bar: root.bar
    owner: root
    open: root.popupOpen
    contentWidth: popup.fittedContentWidth(Style.space(300))
    contentHeight: popup.fittedContentHeight(column.implicitHeight)

    Column {
      id: column
      width: parent.width
      spacing: Style.space(8)

      Label {
        width: parent.width
        text: strings.t("title")
        font.pixelSize: Style.font.title
        font.bold: true
      }

      Item {
        width: parent.width
        height: scanButton.implicitHeight

        PanelSectionHeader {
          anchors.left: parent.left
          anchors.verticalCenter: parent.verticalCenter
          text: strings.t("devices")
          foreground: Commons.Color.popups.text
        }
        Button {
          id: scanButton
          anchors.right: parent.right
          iconText: "\u{F0450}"
          iconSpinning: root.scanning
          text: strings.t("scan")
          fontSize: Style.font.bodySmall
          onClicked: root.scan()
        }
      }

      Column {
        width: parent.width
        spacing: Style.space(2)

        Repeater {
          model: root.devices
          delegate: Button {
            required property var modelData
            width: parent.width
            leftAlign: true
            iconText: modelData.type === "mobile" ? "\u{F011C}" : "\u{F0379}"
            text: (modelData.model ? modelData.alias + " · " + modelData.model : modelData.alias)
              + (root.isTrusted(modelData.fingerprint) ? "" : " · " + strings.t("newDevice"))
            selected: root.sameDevice(modelData, root.target)
            onClicked: root.target = modelData
          }
        }

        Label {
          visible: root.scannedOnce && !root.scanning && root.devices.length === 0
          width: parent.width
          text: strings.t("noDevices")
          opacity: 0.7
          font.pixelSize: Style.font.bodySmall
        }
        Repeater {
          model: root.scannedOnce && !root.scanning && root.devices.length === 0 ? root.interfaces : []
          delegate: Button {
            required property var modelData
            bordered: true
            iconText: "\u{F0317}"
            text: strings.t("probe").arg(modelData.name)
            tooltipText: strings.t("probeHint").arg(modelData.network)
            fontSize: Style.font.bodySmall
            onClicked: root.scan(modelData.name)
          }
        }

        Label {
          visible: root.scanning && root.devices.length === 0
          width: parent.width
          text: strings.t("scanning")
          opacity: 0.7
          font.pixelSize: Style.font.bodySmall
        }
      }

      PanelSeparator { width: parent.width }

      // Confirming a device the first time something is sent to it.
      Column {
        visible: root.pendingSend !== null
        width: parent.width
        spacing: Style.space(6)

        Label {
          width: parent.width
          text: strings.t("confirm.title").arg(root.targetName)
          font.bold: true
        }
        Label {
          width: parent.width
          text: strings.t("confirm.body").arg(root.target ? root.target.ip : "").arg(root.shortFingerprint(root.pendingSend ? root.pendingSend.fingerprint : ""))
          opacity: 0.8
          font.pixelSize: Style.font.bodySmall
        }
        Row {
          width: parent.width
          spacing: Style.space(6)
          Button {
            width: (parent.width - parent.spacing) / 2
            bordered: true
            iconText: "\u{F0565}"
            text: strings.t("confirm.trust")
            onClicked: root.confirmPending()
          }
          Button {
            width: (parent.width - parent.spacing) / 2
            bordered: true
            text: strings.t("confirm.cancel")
            onClicked: root.pendingSend = null
          }
        }
      }

      TextField {
        id: linkField
        width: parent.width
        placeholderText: strings.t("linkPlaceholder")
        foreground: Commons.Color.popups.text
        maximumLength: 65536
        onAccepted: root.sendText(text)
      }

      Row {
        visible: root.pendingSend === null
        width: parent.width
        spacing: Style.space(6)

        Button {
          width: (parent.width - parent.spacing) / 2
          bordered: true
          iconText: "\u{F0339}"
          text: strings.t("sendLink")
          enabled: !root.busy && linkField.text.trim() !== "" && root.target !== null
          opacity: enabled ? 1 : 0.5
          onClicked: root.sendText(linkField.text)
        }
        Button {
          width: (parent.width - parent.spacing) / 2
          bordered: true
          iconText: "\u{F022A}"
          text: strings.t("chooseFiles")
          enabled: !root.busy && root.target !== null
          opacity: enabled ? 1 : 0.5
          onClicked: {
            root.popupOpen = false
            pickProc.command = ["python3", "-I", root.helper, "pick", strings.t("title")]
            pickProc.running = true
          }
        }
      }

      Label {
        visible: root.phase !== ""
        width: parent.width
        text: root.statusText()
        color: root.phase === "error" ? Commons.Color.urgent : Commons.Color.popups.text
      }

      Rectangle {
        visible: root.phase === "sending"
        width: parent.width
        height: Style.space(3)
        radius: height / 2
        color: Qt.rgba(Commons.Color.popups.text.r, Commons.Color.popups.text.g, Commons.Color.popups.text.b, 0.15)
        Rectangle {
          width: parent.width * root.progress
          height: parent.height
          radius: parent.radius
          color: Commons.Color.accent
          Behavior on width { NumberAnimation { duration: Style.duration(200); easing.type: Easing.OutCubic } }
        }
      }

      Label {
        visible: root.phase === "" && !root.busy
        width: parent.width
        text: strings.t("dropHint")
        opacity: 0.5
        font.pixelSize: Style.font.caption
      }
    }
  }
}
