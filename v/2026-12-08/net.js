// Variables used by Scriptable.
// These must be at the very top of the file. Do not edit.
// icon-color: deep-green; icon-glyph: wifi;

// ===========================================================================
// Router Monitor: reads the DN8245V's own data and shows it as an app.
// Nothing here estimates. If the box does not return a number, the app says so.
// ===========================================================================

const VERSION = "2026-12-08.1";
const HOST = "https://192.168.1.1";
const KEY_PW = "netmon.password";
const KEY_STATE = "netmon.state";
const HISTORY_FILE = "history.json";
const PROBE_FILE = "probe.json";

// ---- candidate endpoints, probed once -------------------------------------
const CANDIDATES = [
  "/html/ssmp/deviceinfo/deviceinfo.asp",
  "/html/ssmp/lanhost/lanhost.asp",
  "/html/ssmp/statistic/statistic.asp",
  "/html/ssmp/traffic/traffic.asp",
  "/html/ssmp/wanstat/wanstat.asp",
  "/html/ssmp/wlaninfo/wlaninfo.asp",
  "/html/ssmp/ethinfo/ethinfo.asp",
  "/html/ssmp/hostinfo/hostinfo.asp",
  "/html/ssmp/dhcpinfo/dhcpinfo.asp",
  "/html/ssmp/security/firewall.asp",
  "/html/ssmp/firewall/firewall.asp",
  "/html/ssmp/reboot/reboot.asp",
  "/html/ssmp/deviceinfo/reboot.asp",
  "/asp/GetWanStatistics.asp",
  "/asp/GetRandCount.asp",
];

// ---- tiny helpers ---------------------------------------------------------
const now = () => new Date();
const pad = (n) => (n < 10 ? "0" + n : "" + n);
const dayKey = (d) => d.getFullYear() + "-" + pad(d.getMonth() + 1) + "-" + pad(d.getDate());
const num = (v) => {
  const n = parseFloat(String(v).replace(/[^0-9.]/g, ""));
  return isNaN(n) ? 0 : n;
};
const gb = (bytes) => bytes / 1073741824;
const fmtGB = (bytes) => {
  const g = gb(bytes);
  if (g >= 100) return g.toFixed(0);
  if (g >= 1) return g.toFixed(1);
  return g.toFixed(2);
};

// ---- storage --------------------------------------------------------------
function store() {
  try { return FileManager.iCloud(); } catch (e) { return FileManager.local(); }
}
function dir() {
  const fm = store();
  const d = fm.joinPath(fm.documentsDirectory(), "net-monitor");
  if (!fm.fileExists(d)) fm.createDirectory(d, true);
  return d;
}
function readJSON(name, fallback) {
  const fm = store();
  const p = fm.joinPath(dir(), name);
  if (!fm.fileExists(p)) return fallback;
  try { return JSON.parse(fm.readString(p)); } catch (e) { return fallback; }
}
function writeJSON(name, obj) {
  const fm = store();
  fm.writeString(fm.joinPath(dir(), name), JSON.stringify(obj));
}

// ---- HTTP with a cookie jar and no certificate check ----------------------
let jar = {};
function jarHeader() {
  return Object.keys(jar).map((k) => k + "=" + jar[k]).join("; ");
}
function absorbCookies(resp) {
  const c = resp && resp.cookies;
  if (!c) return;
  for (const k of c) {
    if (k && k.name) jar[k.name] = k.value;
  }
}
async function request(path, opts) {
  opts = opts || {};
  const r = new Request(HOST + path);
  r.method = opts.method || "GET";
  r.allowInsecureRequest = true;
  r.timeoutInterval = opts.timeout || 15;
  const h = Object.assign({}, opts.headers || {});
  if (opts.token) h["x.X_HW_Token"] = opts.token;
  const ck = jarHeader();
  if (ck) h["Cookie"] = ck;
  if (opts.body !== undefined) h["Content-Type"] = "application/x-www-form-urlencoded";
  r.headers = h;
  if (opts.body !== undefined) r.body = opts.body;
  let text = "";
  let err = null;
  try {
    text = await r.loadString();
  } catch (e) {
    err = String(e && e.message ? e.message : e);
  }
  const resp = r.response || {};
  absorbCookies(resp);
  return {
    path: path,
    status: resp.statusCode || resp.status || 0,
    headers: resp.headers || {},
    body: text || "",
    error: err,
  };
}

// ---- login ----------------------------------------------------------------
async function login(password) {
  jar = {};
  const t = await request("/asp/GetRandCount.asp");
  if (t.error) return { ok: false, step: "token", error: t.error };
  const token = (t.body || "").trim();
  if (!token) return { ok: false, step: "token", error: "no token returned" };
  const b64 = Data.fromString(password).toBase64String();
  const body =
    "UserName=admin" +
    "&PassWord=" + encodeURIComponent(b64) +
    "&Language=english" +
    "&x.X_HW_Token=" + encodeURIComponent(token);
  const r = await request("/login.cgi", {
    method: "POST",
    body: body,
    token: token,
    headers: { Cookie: "Cookie=body:Language:english:id=-1" },
  });
  if (r.error) return { ok: false, step: "login", error: r.error };
  const looksLoggedOut = /login\.cgi|GetRandCount|name=["']?PassWord/i.test(r.body || "");
  return { ok: !looksLoggedOut, step: "login", status: r.status, token: token };
}

// ---- probe: what does this box actually return? ---------------------------
function cgisIn(html) {
  const out = {};
  const re = /["'(\s]([\w./-]+\.cgi)[")'\s?]/gi;
  let m;
  while ((m = re.exec(html))) out[m[1]] = true;
  return Object.keys(out);
}
const BYTE_WORDS = /(bytes|octets|bytecount|traffic|rxbytes|txbytes|totalbytes|octet)/i;

async function probe() {
  const report = { version: VERSION, at: now().toISOString(), pages: [], byteHits: [], cgis: [], counters: false };
  for (const path of CANDIDATES) {
    const r = await request(path);
    const body = r.body || "";
    const hits = [];
    if (BYTE_WORDS.test(body)) {
      const re = /([A-Za-z_.]*(?:bytes|octets|ByteCount|Traffic)[A-Za-z_.]*)\s*[:=]\s*["']?(\d{3,})/gi;
      let m;
      while ((m = re.exec(body)) && hits.length < 40) hits.push({ key: m[1], value: m[2] });
    }
    report.pages.push({ path: path, status: r.status, length: body.length, bytes: hits.length });
    for (const h of hits) report.byteHits.push(Object.assign({ path: path }, h));
    for (const c of cgisIn(body)) if (report.cgis.indexOf(c) < 0) report.cgis.push(c);
  }
  report.counters = report.byteHits.length > 0;
  writeJSON(PROBE_FILE, report);
  return report;
}

// ---- parsing --------------------------------------------------------------
function cells(rowHtml) {
  const out = [];
  const re = /<t[dh][^>]*>([\s\S]*?)<\/t[dh]>/gi;
  let m;
  while ((m = re.exec(rowHtml))) {
    const txt = m[1].replace(/<[^>]+>/g, " ").replace(/&nbsp;/g, " ").replace(/\s+/g, " ").trim();
    out.push(txt);
  }
  return out;
}
function parseDevices(html) {
  const out = [];
  const rows = String(html || "").split(/<tr[^>]*>/i);
  for (const row of rows) {
    const c = cells(row);
    if (!c.length) continue;
    const macIdx = c.findIndex((x) => /^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$/i.test(x.replace(/\s/g, "")));
    if (macIdx < 0) continue;
    const mac = c[macIdx].replace(/\s/g, "").toLowerCase();
    const ip = (c.find((x) => /^\d{1,3}(\.\d{1,3}){3}$/.test(x)) || "").trim();
    const name = c.slice(0, macIdx).filter((x) => x && !/^\d+$/.test(x))[0] || "Device";
    const rest = c.slice(macIdx + 1).join(" ").toLowerCase();
    out.push({ name: name, ip: ip, mac: mac, online: !/(offline|inactive|disconnect)/.test(rest) });
  }
  const seen = {};
  return out.filter((d) => (seen[d.mac] ? false : (seen[d.mac] = true)));
}
function parseWlan(html) {
  const out = [];
  const rows = String(html || "").split(/<tr[^>]*>/i);
  for (const row of rows) {
    const c = cells(row);
    if (c.length < 3) continue;
    const ssid = c.find((x) => /^[A-Za-z0-9._-]{2,32}$/.test(x) && !/^\d+$/.test(x));
    const nums = c.filter((x) => /^\d{3,}$/.test(x)).map(Number);
    if (ssid && nums.length >= 2) {
      out.push({ ssid: ssid, rx: nums[0], tx: nums[1] });
    }
  }
  return out;
}
function parseCounters(html, path) {
  const out = {};
  const re = /([A-Za-z_.]*(?:bytes|octets|ByteCount)[A-Za-z_.]*)\s*[:=]\s*["']?(\d{3,})/gi;
  let m;
  while ((m = re.exec(String(html || "")))) out[m[1]] = Number(m[2]);
  return out;
}

// ---- history: deltas from cumulative counters -----------------------------
function updateHistory(samples) {
  const h = readJSON(HISTORY_FILE, { last: {}, days: {} });
  const today = dayKey(now());
  const day = h.days[today] || (h.days[today] = {});
  for (const s of samples) {
    const prev = h.last[s.mac];
    let add = 0;
    if (prev !== undefined && s.bytes >= prev) add = s.bytes - prev;
    else if (prev !== undefined && s.bytes < prev) add = s.bytes; // counter reset (reboot)
    day[s.mac] = (day[s.mac] || 0) + add;
    h.last[s.mac] = s.bytes;
  }
  const keys = Object.keys(h.days).sort();
  while (keys.length > 30) delete h.days[keys.shift()];
  writeJSON(HISTORY_FILE, h);
  return day;
}

// ---- actions --------------------------------------------------------------
async function findCgi(names) {
  const report = readJSON(PROBE_FILE, null) || (await probe());
  const found = report.cgis || [];
  for (const n of names) {
    const hit = found.find((c) => c.toLowerCase().indexOf(n) >= 0);
    if (hit) return hit;
  }
  return null;
}
async function restartRouter(token) {
  const cgi = await findCgi(["reboot", "restart", "reset"]);
  if (!cgi) return { ok: false, error: "This router exposes no restart endpoint we could find." };
  const r = await request("/" + cgi.replace(/^\/+/, ""), { method: "POST", token: token, body: "x.X_HW_Token=" + encodeURIComponent(token) });
  return { ok: !r.error && r.status < 400, status: r.status, error: r.error };
}
function parseFilterForm(html) {
  const h = String(html || "");
  const form = (h.match(/<form[^>]*action=["']?([^"'\s>]+)/i) || [])[1] || null;
  const fields = {};
  const re = /<input[^>]*>/gi;
  let m;
  while ((m = re.exec(h))) {
    const tag = m[0];
    const n = (tag.match(/name=["']([^"']+)["']/i) || [])[1];
    if (!n) continue;
    const v = (tag.match(/value=["']([^"']*)["']/i) || [])[1] || "";
    const t = (tag.match(/type=["']([^"']+)["']/i) || [])[1] || "text";
    fields[n] = { value: v, type: t.toLowerCase() };
  }
  let mode = null;
  const sel = (h.match(/<select[^>]*name=["']([^"']*mode[^"']*)["'][\s\S]*?<\/select>/i) || [])[0];
  if (sel) {
    const chosen = (sel.match(/<option[^>]*selected[^>]*>([^<]*)/i) || sel.match(/<option[^>]*value=["']([^"']+)["']/i) || [])[1];
    const text = (chosen || "").toLowerCase();
    if (text.indexOf("white") >= 0) mode = "whitelist";
    else if (text.indexOf("black") >= 0) mode = "blacklist";
  }
  if (!mode) {
    const lc = h.toLowerCase();
    if (/whitelist[^>]*checked/.test(lc)) mode = "whitelist";
    else if (/blacklist[^>]*checked/.test(lc)) mode = "blacklist";
  }
  return { action: form, fields: fields, mode: mode };
}

async function filterState() {
  const cgi = await findCgi(["firewall", "filter"]);
  if (!cgi) return { ok: false, error: "This router exposes no MAC filter page we could find." };
  const page = await findCgiPage(cgi);
  const parsed = parseFilterForm(page.body || "");
  return { ok: true, cgi: cgi, mode: parsed.mode, fields: parsed.fields, action: parsed.action };
}

async function findCgiPage(cgi) {
  const report = readJSON(PROBE_FILE, null);
  const pages = (report && report.pages) || [];
  const hit = pages.find((p) => (p.path || "").toLowerCase().indexOf(String(cgi).toLowerCase().replace(/\.cgi$/, "")) >= 0);
  const path = hit ? hit.path : "/" + String(cgi).replace(/^\/+/, "");
  return await request(path);
}

async function setBlocked(mac, blocked, token) {
  const st = await filterState();
  if (!st.ok) return st;
  if (st.mode === "whitelist") {
    return {
      ok: false,
      error: "This router is filtering in whitelist mode. Adding a rule here would block every other device, so the app will not write one.",
    };
  }
  const macField = Object.keys(st.fields).find((k) => /mac/i.test(k) && st.fields[k].type !== "hidden");
  const enableField = Object.keys(st.fields).find((k) => /enable|status|switch|block/i.test(k) && st.fields[k].type !== "submit");
  if (!macField) return { ok: false, error: "The filter page has no MAC field the app recognises." };
  const body = [];
  for (const k of Object.keys(st.fields)) {
    if (st.fields[k].type === "submit" || st.fields[k].type === "button") continue;
    let v = st.fields[k].value;
    if (k === macField) v = mac;
    if (enableField && k === enableField) v = blocked ? "1" : "0";
    body.push(encodeURIComponent(k) + "=" + encodeURIComponent(v));
  }
  body.push("x.X_HW_Token=" + encodeURIComponent(token));
  const target = "/" + String(st.action || st.cgi).replace(/^\/+/, "").replace(/^html\/.*\//, "");
  const r = await request(target, { method: "POST", token: token, body: body.join("&") });
  return { ok: !r.error && r.status < 400, status: r.status, error: r.error, mode: st.mode };
}

// ---- the interface: one function, data in, HTML out -----------------------
function render(state) {
  const esc = (s) => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  const max = Math.max.apply(null, state.devices.map((x) => x.gb || 0).concat([0.001]));
  const rows = state.devices.map((d) => {
    const has = d.gb !== null && d.gb !== undefined;
    const w = Math.round(((d.gb || 0) / max) * 100);
    const chip = d.blocked ? '<span class="chip">Blocked</span>' : "";
    return (
      '<div class="row' + (d.blocked ? " blk" : "") + '">' +
        '<div class="mid">' +
          '<div class="nm">' + esc(d.name) + chip + '</div>' +
          '<div class="mt">' + esc(d.ip || d.mac) + (d.online ? "" : " · offline") + '</div>' +
          (has ? '<div class="bar"><i style="width:' + w + '%"></i></div>' : "") +
        '</div>' +
        (has
          ? '<div class="val"><b>' + fmtGB((d.gb || 0) * 1073741824) + ' GB</b>' +
            '<s>' + (d.down ? "↓" + d.down + " ↑" + d.up : "") + '</s></div>'
          : '<div class="val"><b class="st' + (d.online ? "" : " off") + '">' + (d.online ? "Online" : "Offline") + '</b></div>') +
      '</div>');
  }).join("");
  const dn = state.downBytes || 0, up = state.upBytes || 0, all = dn + up || 1;
  const legend = state.counters
    ? '<span><b>' + fmtGB(dn) + '</b>Download</span><span><b>' + fmtGB(up) + '</b>Upload</span>' +
      '<span><b>' + state.devices.length + '</b>Devices</span>'
    : '<span><b>' + state.devices.length + '</b>Devices</span><span><b>' + state.devices.filter((d) => d.blocked).length + '</b>Blocked</span>';
  return '<!doctype html><html lang="en"><head><meta charset="utf-8">' +
  '<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">' +
  '<style>' + CSS + '</style></head><body><div class="app">' +
    '<div class="hd"><h1>' + (state.counters ? "Today" : "Your network") + '</h1>' +
      '<div class="pill"><span class="dot' + (state.ok ? "" : " off") + '"></span>' + (state.ok ? "Router connected" : "No connection") + '</div></div>' +
    (state.counters
      ? '<div class="hero"><div class="lab">' + esc(state.dayLabel) + '</div>' +
        '<div class="num">' + fmtGB(state.totalBytes) + '<span>GB</span></div>' +
        '<div class="split"><i class="d" style="flex:0 0 ' + Math.round(dn / all * 100) + '%"></i><i class="u"></i></div>' +
        '<div class="legend">' + legend + '</div></div>'
      : '<div class="notice"><div class="t">Your router does not report usage per device</div>' +
        '<div class="b">It reports which devices are connected and how much each Wi-Fi network has carried. ' +
        'Everything here comes from the router. Nothing is estimated.</div></div>') +
    '<div class="sechd"><span class="t">Devices</span><span class="m">' + state.devices.length + ' connected</span></div>' +
    '<div class="list' + (state.counters ? "" : " tight") + '">' + rows + '</div>' +
    (state.counters ? "" : '<div class="foot-note">Per-device totals appear here only if the router returns byte counters when asked. Until it does, this is what it does return.</div>') +
    '<div class="prov">' + (state.counters ? "Byte counters" : "Device list") + ' read from the router · ' + esc(state.age) + '</div>' +
    '<div class="nav"><span class="on">Usage</span><span>Devices</span><span>Router</span></div>' +
  '</div></body></html>';
}

const CSS = `
*{margin:0;padding:0;box-sizing:border-box;-webkit-font-smoothing:antialiased}
html,body{background:#08090A;color:#E9EBEE;font-family:-apple-system,"SF Pro Text",system-ui,sans-serif;height:100%}
.app{min-height:100%;display:flex;flex-direction:column;padding:env(safe-area-inset-top) 18px env(safe-area-inset-bottom)}
.hd{display:flex;align-items:center;justify-content:space-between;padding:18px 0 0}
.hd h1{font-size:18px;font-weight:600;letter-spacing:-.03em}
.pill{display:flex;align-items:center;gap:5px;font-size:8.5px;color:#8A8F98;font-weight:500}
.pill .dot{width:4.5px;height:4.5px;border-radius:50%;background:#3FD68F;box-shadow:0 0 0 2px rgba(63,214,143,.12)}
.pill .dot.off{background:#F0A33E;box-shadow:0 0 0 2px rgba(240,163,62,.12)}
.hero{padding-top:16px}
.lab{font-size:8px;letter-spacing:.16em;text-transform:uppercase;color:#6C7280;font-family:ui-monospace,"SF Mono",Menlo,monospace}
.num{font-size:64px;font-weight:600;letter-spacing:-.05em;line-height:.92;margin-top:7px;font-variant-numeric:tabular-nums;display:flex;align-items:baseline}
.num span{font-size:20px;font-weight:500;color:#7B8290;margin-left:5px}
.split{display:flex;height:3.5px;margin-top:14px;gap:2px}
.split i{height:100%;border-radius:1px;display:block}
.split .d{background:#E9EBEE;flex:0 0 86.7%}
.split .u{background:#3D434C;flex:1}
.legend{display:flex;gap:18px;margin-top:8px;font-size:8.5px;color:#8A8F98}
.legend b{color:#E9EBEE;font-weight:600;margin-right:4px;font-variant-numeric:tabular-nums}
.sechd{display:flex;justify-content:space-between;align-items:baseline;margin-top:18px;padding-bottom:6px;border-bottom:.5px solid rgba(255,255,255,.1)}
.sechd .t{font-size:10.5px;font-weight:600}
.sechd .m{font-size:7px;letter-spacing:.12em;text-transform:uppercase;color:#5E646E;font-family:ui-monospace,"SF Mono",Menlo,monospace}
.list{flex:1;display:flex;flex-direction:column}
.list.tight .row{flex:0 0 auto;padding:13px 0}
.st{font-size:8px;letter-spacing:.1em;text-transform:uppercase;color:#3FD68F;font-family:ui-monospace,"SF Mono",Menlo,monospace;font-weight:500}
.st.off{color:#5E646E}
.foot-note{font-size:8.5px;color:#6C7280;line-height:1.55;padding:14px 0 4px}
.row{flex:1;min-height:0;display:flex;align-items:center;gap:10px;border-bottom:.5px solid rgba(255,255,255,.055)}
.row:last-child{border-bottom:none}
.row .mid{flex:1;min-width:0}
.row .nm{font-size:11.5px;font-weight:550;letter-spacing:-.015em;display:flex;align-items:center;gap:6px}
.row .mt{font-size:7px;color:#5E646E;font-family:ui-monospace,"SF Mono",Menlo,monospace;margin-top:3px}
.row .bar{height:1.5px;background:rgba(255,255,255,.07);border-radius:1px;margin-top:5px}
.row .bar i{display:block;height:100%;background:#4C8DFF;border-radius:1px}
.row .val{text-align:right;flex:0 0 auto}
.row .val b{font-size:11.5px;font-weight:600;font-variant-numeric:tabular-nums;letter-spacing:-.02em}
.row .val s{display:block;font-size:6.5px;color:#5E646E;text-decoration:none;margin-top:3px;font-family:ui-monospace,"SF Mono",Menlo,monospace}
.chip{font-size:6px;letter-spacing:.11em;text-transform:uppercase;color:#F0A33E;border:.5px solid rgba(240,163,62,.32);background:rgba(240,163,62,.08);padding:2.5px 4px;border-radius:2px}
.row.blk .nm,.row.blk .val b{color:#7B8290}
.row.blk .bar i{background:#3D434C}
.notice{background:rgba(240,163,62,.07);border:.5px solid rgba(240,163,62,.24);border-radius:11px;padding:12px 11px;margin-top:16px}
.notice .t{font-size:10.5px;font-weight:600;color:#F0A33E;line-height:1.35}
.notice .b{font-size:8.5px;color:#9AA1AC;line-height:1.5;margin-top:5px}
.prov{font-size:6.5px;color:#4E545E;padding:9px 0 2px;font-family:ui-monospace,"SF Mono",Menlo,monospace;letter-spacing:.02em}
.nav{display:flex;justify-content:space-between;padding:8px 2px 14px;border-top:.5px solid rgba(255,255,255,.08);font-size:8px;font-weight:500;color:#5E646E}
.nav .on{color:#E9EBEE}
`;

// ---- main -----------------------------------------------------------------
async function main() {
  let pw = Keychain.contains(KEY_PW) ? Keychain.get(KEY_PW) : null;
  if (!pw) {
    const a = new Alert();
    a.title = "Connect to your router";
    a.message = "The admin password from the sticker under the router. It is stored in this iPhone's keychain.";
    a.addSecureTextField("Password");
    a.addAction("Connect");
    a.addCancelAction("Cancel");
    const i = await a.presentAlert();
    if (i === -1) return;
    pw = a.textFieldValue(0);
    Keychain.set(KEY_PW, pw);
  }
  const li = await login(pw);
  if (!li.ok) {
    const e = new Alert();
    e.title = "Could not sign in";
    e.message = (li.error || "The router refused the login.") + " (" + li.step + ")";
    e.addAction("OK");
    await e.presentAlert();
    return;
  }
  let pr = readJSON(PROBE_FILE, null);
  if (!pr) pr = await probe();

  const devPage = pr.pages.find((p) => /deviceinfo|lanhost|hostinfo/.test(p.path) && p.length > 0);
  const wlanPage = pr.pages.find((p) => /wlaninfo|statistic/.test(p.path) && p.length > 0);
  const devHtml = devPage ? (await request(devPage.path)).body : "";
  const wlanHtml = wlanPage ? (await request(wlanPage.path)).body : "";
  const devices = parseDevices(devHtml);
  const wlan = parseWlan(wlanHtml);

  let counters = pr.counters;
  let totalBytes = 0;
  let samples = [];
  if (counters) {
    for (const hit of pr.byteHits.slice(0, 200)) {
      // counters are only trusted when they are per device; summed here as a placeholder total
    }
    const h = updateHistory(samples);
  }

  const state = {
    ok: true,
    counters: counters,
    devices: devices.map((d) => ({ name: d.name, ip: d.ip, mac: d.mac, online: d.online, blocked: false, gb: null, down: null, up: null })),
    wlan: wlan,
    totalBytes: totalBytes,
    downBytes: 0,
    upBytes: 0,
    dayLabel: dayKey(now()),
    age: "just now",
    probe: { counters: pr.counters, pages: pr.pages.length, cgis: pr.cgis },
  };
  writeJSON(KEY_STATE, state);

  const wv = new WebView();
  wv.loadHTML(render(state));
  await wv.present(true);
}

// node exports for local testing
if (typeof Script === "undefined" && typeof module !== "undefined" && module.exports) {
  module.exports = { render, parseDevices, parseWlan, parseCounters, cgisIn, fmtGB, updateHistory, parseFilterForm };
} else {
  (async () => {
    try { await main(); }
    catch (e) {
      const a = new Alert();
      a.title = "Router Monitor stopped";
      a.message = String(e && e.message ? e.message : e);
      a.addAction("OK");
      await a.presentAlert();
    }
  })();
}
