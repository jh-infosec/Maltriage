"""
A scan as one self-contained HTML page, in the dark style of ShadowSnip.

`maltriage scan --html report.html` writes it. One file, nothing fetched:
no fonts, scripts or images from anywhere, so it opens offline and a page
that fetched nothing tells nobody it was opened. A list of the files scanned
on the left, the one selected on the right, its findings, hashes and the
members inside it, and filters by severity across the top.

Two rules, because a report is the one output people open on a desktop and
pass around:

  - Everything from a sample (names, strings, finding details, member
    names) is data and only ever data. The page carries it as JSON in a
    `<script type="application/json">` block, with `<`, `>` and `&` escaped
    so no string can close that block, and the page's own script puts it on
    screen with `textContent`, never as markup. A Content-Security-Policy
    allows exactly that one script, by its hash, and nothing else.
  - No path. A file is named by its file name and a member by where it sits
    inside its container; the directory a file was scanned from, which
    carries a user name and a layout, is not written. The JSON report still
    has it for the person who ran the scan.
"""

from __future__ import annotations

import base64
import hashlib
import json
from datetime import datetime, timezone
from pathlib import PurePath
from typing import Any

from .models import SEVERITY_RANK, Report

#: Reports drawn into the page across the whole tree, top-level files and
#: their members together. A directory of large archives can reach tens of
#: thousands; past this the page says how many it left out.
MAX_NODES = 20_000
_MAX_DETAIL = 2000


def _finding(finding: dict[str, Any]) -> dict[str, Any]:
    out = {
        "severity": finding.get("severity", "info"),
        "key": str(finding.get("key", "")),
        "detail": str(finding.get("detail", ""))[:_MAX_DETAIL],
        "extractor": str(finding.get("extractor", "")),
    }
    evidence = finding.get("evidence") or []
    if evidence:
        out["evidence"] = [f"{e.get('name')}: {e.get('value')}" for e in evidence[:12]
                           if isinstance(e, dict)]
    mitre = finding.get("mitre") or []
    if mitre:
        out["mitre"] = [str(m.get("id", m)) if isinstance(m, dict) else str(m) for m in mitre]
    return out


class _Budget:
    def __init__(self) -> None:
        self.left = MAX_NODES
        self.dropped = 0


def _node(report: Report, name: str, budget: _Budget) -> dict[str, Any]:
    budget.left -= 1
    data = report.data or {}
    filetype = data.get("filetype") or {}
    hashes = data.get("hashes") or {}
    archive = data.get("archive") or {}
    findings = sorted((_finding(f) for f in report.findings),
                      key=lambda f: -SEVERITY_RANK.get(f["severity"], 0))
    node: dict[str, Any] = {
        "name": name,
        "size": report.size_bytes,
        "type": str(filetype.get("magic_label") or filetype.get("family") or "unknown"),
        "family": str(archive.get("container_kind") or archive.get("format")
                      or filetype.get("family") or "unknown"),
        "severity": report.severity,
        "own": max((f["severity"] for f in findings),
                   key=lambda s: SEVERITY_RANK.get(s, 0), default="info"),
        "sha256": hashes.get("sha256"),
        "sha1": hashes.get("sha1"),
        "md5": hashes.get("md5"),
        "analysed": report.analyzed_at,
        "findings": findings,
        "short": [f"{label}: {note}"[:400] for label, note in list(report.thin().items())[:40]],
        "errors": [f"{name_}: {why}"[:400] for name_, why in list(report.errors.items())[:20]],
        "children": [],
    }
    for child in report.children:
        if budget.left <= 0:
            budget.dropped += 1
            continue
        inside = child.path.split("!/", 1)[-1] if "!/" in child.path else child.filename
        node["children"].append(_node(child, inside, budget))
    return node


def payload(reports: list[Report], version: str) -> dict[str, Any]:
    """What the page shows, as plain data: no path anywhere in it."""
    budget = _Budget()
    files = []
    for report in reports:
        if budget.left <= 0:
            budget.dropped += 1
            continue
        files.append(_node(report, PurePath(report.filename).name or "file", budget))
    counts = {severity: 0 for severity in ("high", "medium", "low", "info")}
    for node in files:
        counts[node["severity"]] = counts.get(node["severity"], 0) + 1
    return {
        "version": version,
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "files": files,
        "counts": counts,
        "dropped": budget.dropped,
    }


def _embed(value: Any) -> str:
    """JSON that cannot end the element it sits in."""
    text = json.dumps(value, ensure_ascii=True, separators=(",", ":"))
    return text.replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")


def render(reports: list[Report], version: str) -> str:
    data = _embed(payload(reports, version))
    digest = base64.b64encode(hashlib.sha256(_SCRIPT.encode("utf-8")).digest()).decode()
    policy = (f"default-src 'none'; style-src 'unsafe-inline'; "
              f"script-src 'sha256-{digest}'; img-src data:; base-uri 'none'; form-action 'none'")
    return (_PAGE.replace("@POLICY@", policy)
                 .replace("@STYLE@", _STYLE)
                 .replace("@DATA@", data)
                 .replace("@SCRIPT@", _SCRIPT))


_PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="@POLICY@">
<meta name="referrer" content="no-referrer">
<title>maltriage report</title>
<style>@STYLE@</style>
</head>
<body>
<header class="bar">
  <div class="brand"><span class="mark" aria-hidden="true"></span><span class="word">maltriage</span></div>
  <nav class="filters" aria-label="Filter by severity">
    <button type="button" class="btn primary" data-filter="all">All <b id="n-all"></b></button>
    <button type="button" class="btn" data-filter="high"><i class="dot high"></i>High <b id="n-high"></b></button>
    <button type="button" class="btn" data-filter="medium"><i class="dot medium"></i>Medium <b id="n-medium"></b></button>
    <button type="button" class="btn" data-filter="low"><i class="dot low"></i>Low <b id="n-low"></b></button>
    <button type="button" class="btn" data-filter="info"><i class="dot info"></i>Info <b id="n-info"></b></button>
  </nav>
  <input id="search" class="btn search" type="search" placeholder="Search files and findings" aria-label="Search files and findings">
  <div class="verdict" id="verdict"></div>
</header>
<main class="body">
  <section class="pane list">
    <div class="pane-title" id="list-title">Files</div>
    <div class="table-wrap">
      <table class="grid" id="files">
        <thead><tr><th>#</th><th class="name">File</th><th>Type</th><th>Size</th><th>Severity</th><th>Findings</th></tr></thead>
        <tbody></tbody>
      </table>
      <div class="empty" id="empty" hidden>No files match.</div>
    </div>
  </section>
  <section class="pane detail" id="detail" aria-live="polite"></section>
</main>
<footer class="status">
  <span id="status"></span>
  <span class="version" id="version"></span>
</footer>
<script type="application/json" id="report-data">@DATA@</script>
<script>@SCRIPT@</script>
</body>
</html>
"""

_STYLE = """
:root{
  --bg:#03060c;--chrome:#0f1521;--surface:#040910;--panel:#0a121f;--panel-line:#172643;
  --row:#0b111a;--row-alt:#070e1b;--head:#050b14;--line:#08101c;
  --sel:#12223d;--sel-line:#30589e;
  --btn:#101722;--btn-line:#2b4b84;--btn-alt:#152136;
  --primary:#4d8dff;--primary-ink:#ffffff;--outline:#223e72;
  --ink:#d5e1f4;--muted:#7e899a;--soft:#9aa3ad;--link:#9dc0ff;
  --high:#ea6d71;--high-bg:#2b1926;--high-line:#762c36;
  --medium:#e3b261;--medium-bg:#2a2214;--medium-line:#6b5426;
  --low:#9dc0ff;--low-bg:#11203a;--low-line:#2b4b84;
  --info:#7e899a;--info-bg:#101722;--info-line:#1c2a40;
  --mono:"Cascadia Mono","Cascadia Code",Consolas,"SFMono-Regular",Menlo,monospace;
  --sans:"Segoe UI","Segoe UI Variable",system-ui,-apple-system,"Helvetica Neue",Arial,sans-serif;
}
*{box-sizing:border-box}
html,body{height:100%}
body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.45 var(--sans);
  display:flex;flex-direction:column;min-height:100vh}
button,input{font:inherit;color:inherit}
.bar{display:flex;align-items:center;gap:10px;flex-wrap:wrap;padding:10px 12px;background:var(--chrome);
  border-bottom:1px solid var(--line)}
.brand{display:flex;align-items:center;gap:10px;margin-right:12px}
.mark{width:18px;height:18px;position:relative;display:inline-block;
  background:
   linear-gradient(var(--ink),var(--ink)) 0 0/6px 2px no-repeat,
   linear-gradient(var(--ink),var(--ink)) 0 0/2px 6px no-repeat,
   linear-gradient(var(--ink),var(--ink)) 100% 0/6px 2px no-repeat,
   linear-gradient(var(--ink),var(--ink)) 100% 0/2px 6px no-repeat,
   linear-gradient(var(--ink),var(--ink)) 0 100%/6px 2px no-repeat,
   linear-gradient(var(--ink),var(--ink)) 0 100%/2px 6px no-repeat,
   linear-gradient(var(--ink),var(--ink)) 100% 100%/6px 2px no-repeat,
   linear-gradient(var(--ink),var(--ink)) 100% 100%/2px 6px no-repeat}
.word{font:700 16px var(--mono);letter-spacing:.3px}
.filters{display:flex;gap:8px;flex-wrap:wrap}
.btn{background:var(--btn);border:1px solid var(--btn-line);border-radius:4px;padding:6px 14px;
  color:var(--ink);cursor:pointer;line-height:1.3}
.btn:hover{background:var(--btn-alt)}
.btn:focus-visible,.grid tbody tr:focus-visible,.member:focus-visible{outline:2px solid var(--primary);outline-offset:1px}
.btn b{font-weight:600;color:var(--soft);margin-left:4px}
.btn.primary,.btn[aria-pressed="true"]{background:var(--primary);border-color:var(--primary);color:var(--primary-ink)}
.btn.primary b,.btn[aria-pressed="true"] b{color:var(--primary-ink)}
.btn.outline{background:transparent;border-color:var(--outline);color:var(--link)}
.btn.small{padding:3px 10px;font-size:12px}
.search{cursor:text;min-width:220px;flex:1 1 220px;max-width:340px;background:var(--surface);border-color:var(--outline)}
.search::placeholder{color:var(--muted)}
.dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:7px;vertical-align:1px}
.dot.high{background:var(--high)}.dot.medium{background:var(--medium)}
.dot.low{background:var(--low)}.dot.info{background:var(--info)}
.verdict{margin-left:auto;font-size:13px;color:var(--muted)}
.verdict strong{color:var(--ink)}
.body{flex:1;display:grid;grid-template-columns:minmax(0,1.15fr) minmax(0,1fr);gap:12px;padding:12px;min-height:0}
.pane{background:var(--surface);border:1px solid var(--panel-line);border-radius:4px;min-height:0;
  display:flex;flex-direction:column;overflow:hidden}
.pane-title{color:var(--muted);font-size:13px;padding:8px 12px;background:var(--panel);border-bottom:1px solid var(--line)}
.table-wrap{overflow:auto;flex:1}
.grid{width:100%;border-collapse:collapse;font-size:13px}
.grid th{position:sticky;top:0;background:var(--head);color:var(--muted);font-weight:500;text-align:center;
  padding:8px 10px;border-bottom:1px solid var(--line);white-space:nowrap}
.grid td{padding:7px 10px;text-align:center;border-bottom:1px solid var(--line);white-space:nowrap}
.grid th.name,.grid td.name{text-align:left;white-space:normal;word-break:break-all}
.grid tbody tr{background:var(--row);cursor:pointer}
.grid tbody tr:nth-child(even){background:var(--row-alt)}
.grid tbody tr:hover{background:#0f1a2b}
.grid tbody tr[aria-selected="true"]{background:var(--sel);box-shadow:inset 0 0 0 1px var(--sel-line);font-weight:600}
.chip{display:inline-block;border:1px solid;border-radius:3px;padding:0 7px;font-size:12px;line-height:18px;font-weight:600;text-transform:lowercase}
.chip.high{color:var(--high);background:var(--high-bg);border-color:var(--high-line)}
.chip.medium{color:var(--medium);background:var(--medium-bg);border-color:var(--medium-line)}
.chip.low{color:var(--low);background:var(--low-bg);border-color:var(--low-line)}
.chip.info{color:var(--info);background:var(--info-bg);border-color:var(--info-line)}
.empty{color:var(--muted);padding:24px;text-align:center}
.detail{overflow:auto}
.detail .inner{padding:14px 16px 20px}
.crumbs{color:var(--muted);font-size:12px;margin-bottom:6px;word-break:break-all}
.crumbs button{background:none;border:0;padding:0;color:var(--link);cursor:pointer}
.title{display:flex;align-items:center;gap:10px;margin:0 0 12px;font-size:17px;font-weight:600;word-break:break-all}
.meta{display:grid;grid-template-columns:max-content minmax(0,1fr);gap:4px 14px;font-size:13px;margin:0 0 14px;
  padding:10px 12px;background:var(--row);border:1px solid var(--line);border-radius:4px}
.meta dt{color:var(--muted)}.meta dd{margin:0;word-break:break-all}
.mono{font-family:var(--mono);font-size:12.5px}
.hash{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
h3{font-size:12px;font-weight:600;letter-spacing:.6px;text-transform:uppercase;color:var(--muted);margin:16px 0 8px}
.finding{border:1px solid var(--line);border-left:3px solid var(--info-line);background:var(--row);
  border-radius:4px;padding:8px 10px;margin-bottom:6px}
.finding.high{border-left-color:var(--high)}.finding.medium{border-left-color:var(--medium)}
.finding.low{border-left-color:var(--low-line)}
.finding .head{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.finding .key{font-family:var(--mono);font-size:12.5px;color:var(--ink)}
.finding .from{color:var(--muted);font-size:12px;margin-left:auto}
.finding p{margin:6px 0 0;color:var(--soft);word-break:break-word}
.finding .ev{margin-top:6px;font-family:var(--mono);font-size:12px;color:var(--muted);word-break:break-all}
.members{list-style:none;margin:0;padding:0}
.members .members{padding-left:16px;border-left:1px solid var(--panel-line);margin-left:6px}
.member{display:flex;gap:8px;align-items:center;width:100%;text-align:left;background:none;border:0;
  padding:5px 6px;border-radius:3px;cursor:pointer;color:var(--ink)}
.member:hover{background:var(--sel)}
.member .n{flex:1;min-width:0;word-break:break-all}
.member .c{color:var(--muted);font-size:12px;white-space:nowrap}
.note{color:var(--muted);font-size:12.5px;margin:2px 0;word-break:break-word}
.none{color:var(--muted)}
.status{display:flex;justify-content:space-between;gap:12px;padding:6px 12px;font-size:12.5px;color:var(--muted);
  background:var(--bg);border-top:1px solid var(--line)}
.version{color:var(--muted);opacity:.8}
@media (max-width:860px){
  body{height:auto}
  .body{grid-template-columns:1fr;flex:none}
  .pane.list{max-height:45vh}
  .pane.detail{overflow:visible}
  .verdict{margin-left:0;width:100%}
  .grid td:nth-child(3),.grid th:nth-child(3){display:none}
}
"""

_SCRIPT = r"""
(function () {
  "use strict";
  var data = JSON.parse(document.getElementById("report-data").textContent);
  var RANK = {info: 0, low: 1, medium: 2, high: 3};
  var filter = "all", query = "", selected = null, path = [];
  var tbody = document.querySelector("#files tbody");
  var detail = document.getElementById("detail");

  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }
  function chip(severity) { return el("span", "chip " + severity, severity); }
  function size(n) {
    if (n < 1024) return n + " B";
    var units = ["KB", "MB", "GB", "TB"], value = n, i = -1;
    do { value /= 1024; i++; } while (value >= 1024 && i < units.length - 1);
    return (value >= 100 ? value.toFixed(0) : value.toFixed(1)) + " " + units[i];
  }
  function total(node) {
    var n = node.findings.length;
    node.children.forEach(function (c) { n += total(c); });
    return n;
  }
  function text(node) {
    var parts = [node.name, node.type, node.family, node.sha256 || ""];
    node.findings.forEach(function (f) { parts.push(f.key, f.detail); });
    node.children.forEach(function (c) { parts.push(text(c)); });
    return parts.join(" ").toLowerCase();
  }
  data.files.forEach(function (f, i) { f.index = i + 1; f.search = text(f); });

  function status(message) {
    var s = document.getElementById("status");
    s.textContent = message || (data.files.length + " file(s)  |  generated " +
      data.generated.replace("T", " ").replace("+00:00", " UTC") + "  |  no paths in this report" +
      (data.dropped ? "  |  " + data.dropped + " member(s) not drawn" : ""));
  }

  function visible() {
    return data.files.filter(function (f) {
      return (filter === "all" || f.severity === filter) && (!query || f.search.indexOf(query) >= 0);
    });
  }

  function drawList() {
    tbody.textContent = "";
    var shown = visible();
    shown.forEach(function (f) {
      var tr = el("tr");
      tr.tabIndex = 0;
      tr.setAttribute("aria-selected", String(f === selected));
      tr.appendChild(el("td", "", String(f.index).padStart(3, "0")));
      tr.appendChild(el("td", "name", f.name));
      tr.appendChild(el("td", "", f.family));
      tr.appendChild(el("td", "", size(f.size)));
      var s = el("td"); s.appendChild(chip(f.severity)); tr.appendChild(s);
      tr.appendChild(el("td", "", total(f)));
      tr.addEventListener("click", function () { select(f); });
      tr.addEventListener("keydown", function (e) {
        if (e.key === "ArrowDown" && tr.nextSibling) { e.preventDefault(); tr.nextSibling.focus(); tr.nextSibling.click(); }
        if (e.key === "ArrowUp" && tr.previousSibling) { e.preventDefault(); tr.previousSibling.focus(); tr.previousSibling.click(); }
        if (e.key === "Enter" || e.key === " ") { e.preventDefault(); select(f); }
      });
      tbody.appendChild(tr);
    });
    document.getElementById("empty").hidden = shown.length > 0;
    document.getElementById("list-title").textContent =
      "Files (" + shown.length + (shown.length !== data.files.length ? " of " + data.files.length : "") + ")";
  }

  function select(file) {
    selected = file; path = [file];
    drawList(); drawDetail();
  }

  function copy(value, label) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(value).then(function () { status(label + " copied to the clipboard"); },
                                                 function () { status("Copy was not allowed here"); });
    } else { status("Copy is not available here"); }
  }

  function memberList(nodes, depth) {
    var ul = el("ul", "members");
    nodes.forEach(function (child) {
      var li = el("li");
      var b = el("button", "member");
      b.type = "button";
      b.appendChild(chip(child.severity));
      b.appendChild(el("span", "n", child.name));
      var count = total(child);
      b.appendChild(el("span", "c", child.children.length ? child.children.length + " inside" :
                                       count + " finding" + (count === 1 ? "" : "s")));
      b.addEventListener("click", function () { path.push(child); drawDetail(); });
      li.appendChild(b);
      if (child.children.length && depth < 2) li.appendChild(memberList(child.children, depth + 1));
      ul.appendChild(li);
    });
    return ul;
  }

  function drawDetail() {
    detail.textContent = "";
    var inner = el("div", "inner");
    detail.appendChild(inner);
    if (!path.length) {
      inner.appendChild(el("div", "pane-title", "Details"));
      inner.appendChild(el("p", "none", "Select a file to see its findings."));
      return;
    }
    var node = path[path.length - 1];
    if (path.length > 1) {
      var crumbs = el("div", "crumbs");
      path.forEach(function (p, i) {
        if (i) crumbs.appendChild(document.createTextNode("  \u203a  "));
        if (i < path.length - 1) {
          var link = el("button", "", p.name); link.type = "button";
          link.addEventListener("click", function () { path = path.slice(0, i + 1); drawDetail(); });
          crumbs.appendChild(link);
        } else crumbs.appendChild(document.createTextNode(p.name));
      });
      inner.appendChild(crumbs);
    }
    var title = el("h2", "title");
    title.appendChild(chip(node.severity));
    title.appendChild(el("span", "", node.name));
    inner.appendChild(title);

    var meta = el("dl", "meta");
    function row(label, value, mono, copyable) {
      if (value === undefined || value === null || value === "") return;
      meta.appendChild(el("dt", "", label));
      var dd = el("dd");
      if (copyable) {
        var wrap = el("span", "hash");
        wrap.appendChild(el("span", "mono", value));
        var b = el("button", "btn outline small", "Copy"); b.type = "button";
        b.addEventListener("click", function () { copy(value, label); });
        wrap.appendChild(b); dd.appendChild(wrap);
      } else { dd.appendChild(el("span", mono ? "mono" : "", value)); }
      meta.appendChild(dd);
    }
    row("Type", node.type);
    row("Size", size(node.size) + (node.size >= 1024 ? "  (" + node.size.toLocaleString() + " bytes)" : ""));
    row("SHA-256", node.sha256, true, true);
    row("SHA-1", node.sha1, true);
    row("MD5", node.md5, true);
    if (node.severity !== node.own) row("Its own findings", "at most " + node.own + "; " + node.severity + " from what it holds");
    row("Analysed", (node.analysed || "").replace("T", " "));
    inner.appendChild(meta);

    inner.appendChild(el("h3", "", "Findings (" + node.findings.length + ")"));
    if (!node.findings.length) inner.appendChild(el("p", "none", "Nothing to report about this file itself."));
    node.findings.forEach(function (f) {
      var box = el("div", "finding " + f.severity);
      var head = el("div", "head");
      head.appendChild(chip(f.severity));
      head.appendChild(el("span", "key", f.key));
      head.appendChild(el("span", "from", f.extractor + (f.mitre ? "  |  " + f.mitre.join(", ") : "")));
      box.appendChild(head);
      box.appendChild(el("p", "", f.detail));
      if (f.evidence && f.evidence.length) box.appendChild(el("div", "ev", f.evidence.join("   ")));
      inner.appendChild(box);
    });

    if (node.children.length) {
      inner.appendChild(el("h3", "", "Inside (" + node.children.length + ")"));
      inner.appendChild(memberList(node.children, 0));
    }
    if (node.short.length || node.errors.length) {
      inner.appendChild(el("h3", "", "Came back short"));
      node.errors.forEach(function (n) { inner.appendChild(el("p", "note", n)); });
      node.short.forEach(function (n) { inner.appendChild(el("p", "note", n)); });
    }
    detail.scrollTop = 0;
  }

  // Counts and verdict
  ["high", "medium", "low", "info"].forEach(function (s) {
    document.getElementById("n-" + s).textContent = data.counts[s] || 0;
  });
  document.getElementById("n-all").textContent = data.files.length;
  var held = (data.counts.high || 0) + (data.counts.medium || 0);
  var verdict = document.getElementById("verdict");
  verdict.appendChild(el("strong", "", held ? held + " held at the gate" : "Nothing held at the gate"));
  verdict.appendChild(document.createTextNode("  (medium and above)"));
  document.getElementById("version").textContent = "maltriage v" + data.version;

  var buttons = document.querySelectorAll("[data-filter]");
  function press(value) {
    filter = value;
    buttons.forEach(function (b) {
      var on = b.getAttribute("data-filter") === value;
      b.setAttribute("aria-pressed", String(on));
      b.classList.toggle("primary", on);
    });
    drawList();
  }
  buttons.forEach(function (b) {
    b.addEventListener("click", function () { press(b.getAttribute("data-filter")); });
  });
  document.getElementById("search").addEventListener("input", function (e) {
    query = e.target.value.trim().toLowerCase(); drawList();
  });

  status();
  press("all");
  var first = data.files.slice().sort(function (a, b) { return RANK[b.severity] - RANK[a.severity] || a.index - b.index; })[0];
  if (first) select(first); else drawDetail();
})();
"""
