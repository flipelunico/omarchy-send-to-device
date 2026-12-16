// Regression tests for Sanitize.js (the notification-body sink).
// Run from the plugin folder:  node tests/sanitize.test.mjs
import { readFileSync } from "node:fs";
import assert from "node:assert/strict";

const src = readFileSync(new URL("../Sanitize.js", import.meta.url), "utf8").replace(/^\.pragma.*$/m, "");
const plain = new Function(src + "\nreturn plain;")();

const cases = [
  ['<img src="https://example.invalid/tracker">', '‹img src="https://example.invalid/tracker"›'],
  ['<a href="https://evil.example">Bank</a>', '‹a href="https://evil.example"›Bank‹/a›'],
  ["&lt;b&gt;bold&lt;/b&gt;", "&lt;b&gt;bold&lt;/b&gt;"], // decoded later, but < > never come back
  ["line\u0000one\u001b[31m", "lineone[31m"],
  ["https://example.com/?a=1&b=2", "https://example.com/?a=1&b=2"],
  [undefined, ""],
  [null, ""],
];
for (const [input, expected] of cases) assert.equal(plain(input, 200), expected, String(input));

assert.equal(plain("x".repeat(300), 10), "x".repeat(10) + "…");
// Entities that decode to < or > cannot reappear as tags after a decode pass.
const decoded = plain("&lt;b&gt;").replace(/&lt;/g, "<").replace(/&gt;/g, ">");
assert.ok(!/<b>/.test(plain(decoded)));

console.log("sanitize: all tests passed");
