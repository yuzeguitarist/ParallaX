#!/usr/bin/env python3
"""Permanent regression tests for fuzz/dashboard/index.html (F-004 XSS fix)."""

import json
from pathlib import Path
import re
import shutil
import subprocess
import unittest


ROOT = Path(__file__).resolve().parents[1]
DASHBOARD = ROOT / "fuzz/dashboard/index.html"


def extract_script(html: str) -> str:
    scripts = re.findall(r"<script[^>]*>(.*?)</script>", html, flags=re.DOTALL | re.IGNORECASE)
    if len(scripts) != 1:
        raise AssertionError(f"expected exactly one <script> block, found {len(scripts)}")
    return scripts[0]


NODE_HARNESS = r"""
const fs = require("fs");
const vm = require("vm");

const scriptSource = fs.readFileSync(process.argv[2], "utf8");
const payloadTarget = '<img src=x onerror="window.__xss=1">';
const payloadMapKey = '<svg/onload="window.__xss=2">';
const payloadCommit = '<svg/x>';
const payloadNode = '<script>window.__xss=3</script>';

class FakeTextNode {
  constructor(text) {
    this.nodeType = 3;
    this.textContent = String(text);
  }
}

class FakeElement {
  constructor(tag, id = "") {
    this.nodeType = 1;
    this.tagName = String(tag).toUpperCase();
    this.id = id;
    this.className = "";
    this.style = {};
    this.attributes = {};
    this.children = [];
    this.listeners = {};
    this._text = "";
    this.classList = {
      _set: new Set(),
      add(c) { this._set.add(c); },
      remove(c) { this._set.delete(c); },
    };
  }
  get firstChild() { return this.children[0] || null; }
  appendChild(child) { this.children.push(child); return child; }
  removeChild(child) {
    const idx = this.children.indexOf(child);
    if (idx >= 0) this.children.splice(idx, 1);
    return child;
  }
  setAttribute(name, val) { this.attributes[name] = String(val); }
  addEventListener(ev, fn) { this.listeners[ev] = fn; }
  set textContent(v) {
    this.children = [];
    this._text = String(v);
  }
  get textContent() {
    if (this.children.length) {
      return this.children.map((c) => c.textContent).join("");
    }
    return this._text;
  }
  set innerHTML(_v) { throw new Error("Forbidden innerHTML write on " + this.tagName); }
  set outerHTML(_v) { throw new Error("Forbidden outerHTML write on " + this.tagName); }
  insertAdjacentHTML() { throw new Error("Forbidden insertAdjacentHTML on " + this.tagName); }
}

const byId = {};
for (const id of [
  "nodes", "rows", "pin", "kExec", "kCorpus", "kCorpusSub",
  "kCrash", "kCrashSub", "kNodes", "kExecTrend", "kCorpusTrend",
  "chart", "chartCur", "liveDot", "liveTxt", "foot", "updated",
]) {
  byId[id] = new FakeElement(id === "chart" ? "svg" : "div", id);
}

const storage = new Map();
storage.set("plx_pat", "ghp_secret_viewer_token");
storage.set("plx_snapshot_v1", JSON.stringify({
  hist: [10, 20],
  results: [
    {
      node: payloadNode,
      ok: true,
      data: {
        ts: new Date().toISOString(),
        commit: payloadCommit,
        corpus_files: 12,
        corpus_bytes: 2048,
        crash_count: 0,
        oom_timeout_count: 0,
        max_rss_mb: 64,
        disk_free_pct: 80,
        uptime_s: 120,
        targets: [{ target: payloadTarget, execs_per_sec: 500 }],
      },
    },
  ],
}));

const bodyEl = new FakeElement("body");
const document = {
  body: bodyEl,
  getElementById(id) {
    if (!byId[id]) throw new Error("Unknown element id: " + id);
    return byId[id];
  },
  createElement(tag) { return new FakeElement(tag); },
  createElementNS(_ns, tag) { return new FakeElement(tag); },
  createTextNode(text) { return new FakeTextNode(text); },
  write() { throw new Error("Forbidden document.write"); },
};

const nowIso = new Date().toISOString();
const fetchPayloads = {
  "box-a": {
    ts: nowIso,
    commit: payloadCommit,
    corpus_files: 50,
    corpus_bytes: 4096,
    crash_count: 0,
    oom_timeout_count: 0,
    max_rss_mb: 128,
    disk_free_pct: 75,
    uptime_s: 3600,
    execs_per_sec: { [payloadMapKey]: 1234 },
  },
  "box-b": {
    ts: nowIso,
    commit: "abcdef1234567",
    corpus_files: 30,
    corpus_bytes: 2048,
    crash_count: 0,
    oom_timeout_count: 0,
    max_rss_mb: 64,
    disk_free_pct: 70,
    uptime_s: 1800,
    targets: [{ target: payloadTarget, execs_per_sec: 999 }],
  },
  "box-c": null,
};

function fetch(url) {
  const m = /status-([^.]+)\.json/.exec(url);
  const node = m && m[1];
  const data = fetchPayloads[node];
  if (!data) {
    return Promise.resolve({ ok: false, status: 404, json: () => Promise.resolve({}) });
  }
  return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(data) });
}

const windowObj = {
  localStorage: {
    getItem(k) { return storage.has(k) ? storage.get(k) : null; },
    setItem(k, v) { storage.set(k, String(v)); },
    removeItem(k) { storage.delete(k); },
  },
  prompt() { return ""; },
  location: { reload() {} },
};

const sandbox = {
  window: windowObj,
  document,
  fetch,
  setInterval() { return 1; },
  Date,
  Math,
  Number,
  String,
  Array,
  Object,
  JSON,
  Promise,
  Error,
  isNaN,
};

vm.runInNewContext(scriptSource, sandbox);

function walk(node, out) {
  if (!node) return;
  if (node.nodeType === 1) {
    out.push(node);
    for (const child of node.children) walk(child, out);
  }
}

// Phase 1 (synchronous, before fetch Promise.all microtasks settle):
// verify the cached plx_snapshot_v1 render produced text-only DOM nodes.
const cachedElements = [];
for (const el of Object.values(byId)) walk(el, cachedElements);
const cachedForbidden = cachedElements.filter((e) => ["IMG", "SCRIPT", "IFRAME"].includes(e.tagName));
if (cachedForbidden.length) {
  throw new Error("Cached render injected tags: " + cachedForbidden.map((e) => e.tagName).join(","));
}
const cachedTargetCells = cachedElements
  .filter((e) => e.tagName === "TD" && e.className.includes("cell-target"))
  .map((e) => e.textContent);
const cachedNodeCards = byId.nodes.children.length;

// Phase 2: Wait for fetch Promise.all microtasks to settle and validate live render.
setImmediate(() => {
  setImmediate(() => {
    if (windowObj.__xss) {
      throw new Error("XSS payload executed");
    }
    const allElements = [];
    for (const el of Object.values(byId)) walk(el, allElements);
    const forbiddenTags = allElements.filter((e) => ["IMG", "SCRIPT", "IFRAME"].includes(e.tagName));
    if (forbiddenTags.length) {
      throw new Error("Injected element tags created: " + forbiddenTags.map((e) => e.tagName).join(","));
    }
    const targetCells = allElements
      .filter((e) => e.tagName === "TD" && e.className.includes("cell-target"))
      .map((e) => e.textContent);
    const snapRaw = storage.get("plx_snapshot_v1") || "";
    const snapObj = JSON.parse(snapRaw);
    const savedKeys = Object.keys((snapObj.results[0] && snapObj.results[0].data && snapObj.results[0].data.execs_per_sec) || {});
    console.log(JSON.stringify({
      ok: true,
      cachedTargetCells,
      cachedNodeCards,
      targetCells,
      chartChildren: byId.chart.children.length,
      nodeCards: byId.nodes.children.length,
      savedSnapshotHasPayload: savedKeys.includes(payloadMapKey),
    }));
  });
});
"""


class FuzzDashboardSecurityTests(unittest.TestCase):
    def test_dashboard_has_no_html_injection_sinks(self):
        html = DASHBOARD.read_text(encoding="utf-8")
        script = extract_script(html)
        for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "onclick="):
            self.assertNotIn(forbidden, script, f"forbidden sink {forbidden!r} found in dashboard script")

    def test_dashboard_renders_untrusted_targets_and_cached_snapshots_as_text_only(self):
        node = shutil.which("node")
        if node is None:
            self.skipTest("node is not available")
        script = extract_script(DASHBOARD.read_text(encoding="utf-8"))
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            script_path = Path(td) / "dashboard.js"
            harness_path = Path(td) / "harness.js"
            script_path.write_text(script, encoding="utf-8")
            harness_path.write_text(NODE_HARNESS, encoding="utf-8")
            proc = subprocess.run(
                [node, str(harness_path), str(script_path)],
                capture_output=True,
                text=True,
                check=False,
                timeout=15,
            )
            self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")
            result = json.loads(proc.stdout)
            self.assertTrue(result["ok"])
            self.assertEqual(result["cachedNodeCards"], 1)
            self.assertIn('<img src=x onerror="window.__xss=1">', result["cachedTargetCells"])
            self.assertEqual(result["nodeCards"], 3)
            self.assertEqual(result["chartChildren"], 3)
            self.assertIn('<svg/onload="window.__xss=2">', result["targetCells"])
            self.assertIn('<img src=x onerror="window.__xss=1">', result["targetCells"])
            self.assertTrue(result["savedSnapshotHasPayload"])


if __name__ == "__main__":
    unittest.main()
