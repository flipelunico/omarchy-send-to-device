// Text that ends up in a notification body, which Omarchy renders as a small
// markup subset (bold, italics, links). Angle brackets become look-alike
// guillemets so nothing in a link, file name or device name can become a tag,
// control characters are dropped, and the length is bounded.
.pragma library

function plain(text, max) {
  var limit = max > 0 ? max : 200
  var out = String(text === undefined || text === null ? "" : text)
    .replace(/[\u0000-\u0008\u000B-\u001F\u007F]/g, "")
    .replace(/</g, "‹")
    .replace(/>/g, "›")
  return out.length > limit ? out.slice(0, limit) + "…" : out
}
