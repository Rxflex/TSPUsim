// Playground wiring: loads the model (WebAssembly), runs a crafted exchange
// or a capture through the chosen profile, and renders the result.
import init, { profiles, analyze, craft } from "./pkg/tspu_web.js";

const $ = (id) => document.getElementById(id);
const MAX_ROWS = 2000;
const MAX_CAPTURE = 64 * 1024 * 1024;

const BASE = { carrier: "tcp", port: 443, split: 0, out_of_order: false, record_split: 0, ech: false, fake_sni: "", post_quantum: false, server_bytes: 32768, client_bytes: 0 };
const PRESETS = {
  blocked: { profile: "tspu-2022.toml", sni: "twitter.com", server: "198.51.100.7" },
  split: { profile: "tspu-2022.toml", sni: "instagram.com", server: "198.51.100.7", split: 100, post_quantum: true },
  quic: { profile: "community-2026.toml", sni: "x.com", carrier: "quic", server: "203.0.113.10", fake_sni: "www.google.com", server_bytes: 8192 },
  hosting: { profile: "community-2026.toml", sni: "example.org", server: "198.51.100.7", server_bytes: 65536 },
  bridge: { profile: "tspu-2026-mobile.toml", sni: "ok.ru", server: "203.0.113.66", post_quantum: true, server_bytes: 65536 },
  mobile: { profile: "tspu-2026-mobile.toml", sni: "example.org", server: "203.0.113.66", post_quantum: true, server_bytes: 65536 },
  dc: { profile: "datacenter-2026.toml", sni: "twitter.com", server: "203.0.113.200", split: 100, post_quantum: true },
  disorder: { profile: "datacenter-2026.toml", sni: "twitter.com", server: "203.0.113.200", split: 100, out_of_order: true, post_quantum: true },
  records: { profile: "datacenter-2026.toml", sni: "twitter.com", server: "203.0.113.200", record_split: 40 },
  borrowed: { profile: "datacenter-2026.toml", sni: "www.microsoft.com", server: "198.51.100.7" },
  ech: { profile: "datacenter-2026.toml", sni: "cloudflare-ech.com", server: "203.0.113.10", ech: true },
};

let shipped = [];
let capture = null;
let edited = false;

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") node.className = v;
    else node.setAttribute(k, v);
  }
  node.append(...children.filter((c) => c !== null && c !== undefined));
  return node;
}

function selectProfile(path) {
  const p = shipped.find((x) => x.path === path) ?? shipped[0];
  $("profile").value = p.path;
  $("toml").value = p.text;
  $("profile-desc").textContent = p.description || p.name;
  edited = false;
}

function applyPreset(name) {
  const preset = { ...BASE, ...PRESETS[name] };
  selectProfile(preset.profile);
  for (const [key, value] of Object.entries(preset)) {
    const input = $(key);
    if (!input || key === "profile") continue;
    if (input.type === "checkbox") input.checked = value;
    else input.value = value;
  }
  $("tab-craft").click();
  run();
}

function exchange() {
  const f = new FormData($("craft"));
  const num = (k) => Number(f.get(k) || 0);
  return {
    sni: String(f.get("sni") || "").trim(),
    carrier: f.get("carrier"),
    port: num("port"),
    server: String(f.get("server") || "").trim(),
    split: num("split"),
    out_of_order: $("out_of_order").checked,
    record_split: num("record_split"),
    ech: $("ech").checked,
    fake_sni: String(f.get("fake_sni") || "").trim(),
    server_bytes: Math.min(num("server_bytes"), 4_000_000),
    client_bytes: Math.min(num("client_bytes"), 4_000_000),
    post_quantum: $("post_quantum").checked,
  };
}

function capturing() {
  return $("tab-capture").getAttribute("aria-selected") === "true";
}

function run() {
  $("error").hidden = true;
  const path = $("profile").value;
  const text = $("toml").value;
  const clock = $("clock").value;
  try {
    let json;
    if (capturing()) {
      if (!capture) throw new Error("choose a capture first");
      json = analyze(path, text, capture.bytes, clock);
    } else {
      json = craft(path, text, JSON.stringify(exchange()), clock, Date.now() / 1000);
    }
    render(JSON.parse(json));
  } catch (e) {
    $("error-text").textContent = String(e.message ?? e);
    $("error").hidden = false;
  }
}

const VERDICT = {
  pass: ["outline", "passed"],
  drop: ["destructive", "dropped"],
  rewrite: ["secondary", "RST/ACK"],
  held: ["secondary", "held"],
};

function render(report) {
  $("empty").hidden = true;
  for (const id of ["summary", "packets-card", "timeline-card"]) $(id).hidden = false;

  const count = (v) => report.packets.filter((p) => p.verdict === v).length;
  const fired = [...new Set(report.events.filter((e) => e.kind === "triggered").map((e) => e.rule))];
  $("summary").replaceChildren(
    stat("Profile", report.profile),
    stat("Local time", report.local_time),
    stat("Passed", count("pass")),
    stat("Dropped", count("drop"), count("drop") ? "bad" : ""),
    stat("Rewritten", count("rewrite"), count("rewrite") ? "bad" : ""),
    stat("Rules fired", fired.length ? fired.join(", ") : "none", fired.length ? "bad" : "good"),
  );

  const rows = report.packets.slice(0, MAX_ROWS).map((p) => {
    const [variant, label] = VERDICT[p.verdict] ?? VERDICT.held;
    return el("tr", {},
      el("td", { class: "mono dim" }, p.at.toFixed(3)),
      el("td", { class: "dir", title: p.upstream ? "from the subscriber" : "to the subscriber" }, p.upstream ? "→" : "←"),
      el("td", {}, p.note),
      el("td", { class: "num mono" }, String(p.size)),
      el("td", {}, el("span", { class: "badge", "data-variant": variant }, label)));
  });
  $("packets").replaceChildren(...rows);
  const more = report.packets.length > MAX_ROWS ? `, first ${MAX_ROWS} shown` : "";
  const skipped = report.skipped ? `, ${report.skipped} frames without IP skipped` : "";
  $("packets-caption").textContent = `${report.packets.length} packets${more}${skipped}. → from the subscriber, ← to the subscriber.`;

  $("timeline").replaceChildren(...report.events.map((e) => el("li", { class: `event ${e.kind}` },
    el("span", { class: "mono dim" }, e.at.toFixed(3)),
    el("span", { class: "badge", "data-variant": kindVariant(e.kind) }, e.kind.replace(/-/g, " ")),
    el("div", {},
      el("div", { class: "mono flow" }, e.flow),
      el("div", {}, e.message),
      e.rule ? el("div", { class: "dim small" }, `rule ${e.rule}${e.reference ? " · " + e.reference : ""}`) : null))));
}

function stat(label, value, tone = "") {
  return el("div", { class: `stat ${tone}` }, el("span", { class: "dim small" }, label), el("strong", {}, String(value)));
}

function kindVariant(kind) {
  if (["triggered", "enforced", "banned", "fragment-dropped", "overload"].includes(kind)) return "destructive";
  if (["observed", "inspection-stopped", "spared", "role-confused"].includes(kind)) return "secondary";
  return "outline";
}

function setCapture(name, bytes) {
  if (bytes.length > MAX_CAPTURE) {
    $("error-text").textContent = "captures over 64 MB are too large for the page; use the CLI";
    $("error").hidden = false;
    return;
  }
  capture = { name, bytes };
  $("file-name").textContent = `${name} (${(bytes.length / 1024).toFixed(1)} KB)`;
}

async function main() {
  await init();
  shipped = JSON.parse(profiles());
  $("profile").replaceChildren(...shipped.map((p) => el("option", { value: p.path }, p.path.replace(/\.toml$/, ""))));
  $("profile").disabled = false;
  $("run").disabled = false;
  selectProfile("tspu-2022.toml");

  $("profile").addEventListener("change", (e) => {
    if (edited && !confirm("Drop your edits to this profile?")) return;
    selectProfile(e.target.value);
  });
  $("toml").addEventListener("input", () => { edited = true; });
  $("reset").addEventListener("click", () => selectProfile($("profile").value));
  $("run").addEventListener("click", run);
  $("craft").addEventListener("submit", (e) => { e.preventDefault(); run(); });
  document.querySelectorAll("[data-preset]").forEach((b) => b.addEventListener("click", () => applyPreset(b.dataset.preset)));
  $("file").addEventListener("change", async (e) => {
    const file = e.target.files[0];
    if (file) setCapture(file.name, new Uint8Array(await file.arrayBuffer()));
  });
  $("drop").addEventListener("dragover", (e) => { e.preventDefault(); $("drop").classList.add("over"); });
  $("drop").addEventListener("dragleave", () => $("drop").classList.remove("over"));
  $("drop").addEventListener("drop", async (e) => {
    e.preventDefault();
    $("drop").classList.remove("over");
    const file = e.dataTransfer.files[0];
    if (file) setCapture(file.name, new Uint8Array(await file.arrayBuffer()));
  });
  $("sample").addEventListener("click", async () => {
    const res = await fetch("pkg/lab-sample.pcap");
    setCapture("lab-sample.pcap", new Uint8Array(await res.arrayBuffer()));
    run();
  });
  $("theme").addEventListener("click", () => document.documentElement.classList.toggle("dark"));
}

main().catch((e) => {
  $("profile-desc").textContent = `The model failed to load: ${e}`;
});
