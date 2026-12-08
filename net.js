// Variables used by Scriptable.
// These must be at the very top of the file. Do not edit.
// icon-color: deep-green; icon-glyph: wifi;

// ===========================================================================
// Router Monitor: reads the DN8245V's own data and shows it as an app.
// Nothing here estimates. If the box does not return a number, the app says so.
// ===========================================================================

const VERSION = "2026-12-08.10";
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

// ---- storage: the app's own sandbox, never iCloud -------------------------
// The cloud file manager raises "iCloud is not supported" on a phone that is not
// signed into iCloud Drive, and its methods raise the same way, so this script
// never asks for it. Everything the app saves lives in the app's own sandbox,
// which always exists, and every storage call is wrapped so that a failure can
// never stop the screen from drawing.
let storageOK = true;
function store() {
  try { return FileManager.local(); } catch (e) { storageOK = false; return null; }
}
function dir() {
  const fm = store();
  if (!fm) return null;
  try {
    const d = fm.joinPath(fm.documentsDirectory(), "net-monitor");
    if (!fm.fileExists(d)) fm.createDirectory(d, true);
    return d;
  } catch (e) { storageOK = false; return null; }
}
function readJSON(name, fallback) {
  try {
    const fm = store();
    const d = fm ? dir() : null;
    if (!fm || !d) return fallback;
    const p = fm.joinPath(d, name);
    if (!fm.fileExists(p)) return fallback;
    const text = fm.readString(p);
    if (!text) return fallback;
    return JSON.parse(text);
  } catch (e) { storageOK = false; return fallback; }
}
function writeJSON(name, obj) {
  try {
    const fm = store();
    const d = fm ? dir() : null;
    if (!fm || !d) return false;
    fm.writeString(fm.joinPath(d, name), JSON.stringify(obj));
    return true;
  } catch (e) { storageOK = false; return false; }
}
function getPw() {
  try { return Keychain.contains(KEY_PW) ? Keychain.get(KEY_PW) : null; } catch (e) { return null; }
}
function setPw(v) {
  try { Keychain.set(KEY_PW, v); return true; } catch (e) { return false; }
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
// Some Huawei pages build the table with script, or keep the rows in a JSON
// blob, or use a field order the table reader does not recognise. Every one of
// those still carries the MAC somewhere in the response, so this pass anchors on
// the MAC itself and reads the surrounding text for an address and a name.
function macScan(html) {
  const text = String(html || "");
  const out = [];
  const seen = {};
  const re = /([0-9a-f]{2}[:-]){5}[0-9a-f]{2}/gi;
  let m;
  while ((m = re.exec(text))) {
    const mac = m[0].toLowerCase().replace(/-/g, ":");
    if (seen[mac]) continue;
    seen[mac] = true;
    const win = text.slice(Math.max(0, m.index - 500), m.index + 500);
    const plain = win.replace(/<[^>]+>/g, " ").replace(/&nbsp;/g, " ").replace(/&amp;/g, "&").replace(/\s+/g, " ").trim();
    const low = plain.toLowerCase();
    const at = low.indexOf(mac);
    const before = at > 0 ? plain.slice(0, at) : plain;
    const ipm = plain.match(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/);
    let name = "Device";
    const toks = before.split(/[\s"',;:{}\[\]()<>|=]+/).filter(Boolean).reverse();
    for (const t of toks) {
      if (/^\d+$/.test(t)) continue;
      if (/^(\d{1,3}\.){3}\d{1,3}$/.test(t)) continue;
      if (/^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$/i.test(t)) continue;
      if (t.length < 3 || t.length > 40) continue;
      if (/^(mac|macaddress|address|ip|ipaddress|hostname|name|type|port|status|online|offline|interface|ssid|true|false|null|undefined|device|info|value)$/i.test(t)) continue;
      name = t;
      break;
    }
    out.push({ name: name, ip: ipm ? ipm[1] : "", mac: mac, online: !/(offline|inactive|disconnect)/i.test(plain) });
  }
  return out;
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
  let resetFlag = false;
  const h = readJSON(HISTORY_FILE, { last: {}, days: {} });
  const today = dayKey(now());
  const day = h.days[today] || (h.days[today] = {});
  for (const s of samples) {
    const prev = h.last[s.mac];
    let add = 0;
    if (prev !== undefined && s.bytes >= prev) add = s.bytes - prev;
    else if (prev !== undefined && s.bytes < prev) { add = s.bytes; resetFlag = true; } // counter reset (reboot)
    day[s.mac] = (day[s.mac] || 0) + add;
    h.last[s.mac] = s.bytes;
  }
  const keys = Object.keys(h.days).sort();
  while (keys.length > 30) delete h.days[keys.shift()];
  writeJSON(HISTORY_FILE, h);
  if (resetFlag) logEvent("reset", "Counter reset detected · the router restarted");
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
function visibleText(html) {
  return String(html || "")
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/&nbsp;/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

// A 200 is not success. This reads what came back and says plainly what is wrong.
function replyProblem(resp) {
  const status = resp.status || 0;
  const raw = resp.body || "";
  const text = visibleText(raw).toLowerCase();
  if (resp.error) return "the request failed: " + resp.error;
  if (status >= 400) return "the router answered " + status;
  if (/login\.cgi|getrandcount/.test(raw.toLowerCase()) || /password/.test(text)) {
    return "the router answered with its sign-in page, so the session had expired";
  }
  const words = ["error", "failed", "failure", "invalid", "denied", "not allowed", "unsuccessful", "wrong"];
  for (const w of words) if (text.indexOf(w) >= 0) return 'the router\'s reply says "' + w + '"';
  return null;
}

async function restartRouter(token) {
  const pr = readJSON(PROBE_FILE, null) || (await probe());
  const page = (pr.pages || []).find((p) => /reboot|restart|reset/i.test(p.path) && p.length > 0);
  if (!page) return { ok: false, error: "This router never showed the app a restart page, so nothing was sent." };
  const html = (await request(page.path)).body || "";
  const form = parseFilterForm(html);
  const names = Object.keys(form.fields || {});
  if (!form.action || !names.length) {
    return { ok: false, error: "The restart page has no form the app recognises, so nothing was sent." };
  }
  const body = [];
  let hasToken = false;
  for (const k of names) {
    if (form.fields[k].type === "submit" || form.fields[k].type === "button") continue;
    const isToken = /^x\.X_HW_Token$/i.test(k);
    if (isToken) hasToken = true;
    body.push(encodeURIComponent(k) + "=" + encodeURIComponent(isToken ? token : form.fields[k].value));
  }
  if (!hasToken) body.push("x.X_HW_Token=" + encodeURIComponent(token));
  const target = "/" + String(form.action || page.path).replace(/^\/+/, "").replace(/^html\/.*\//, "");
  const r = await request(target, { method: "POST", token: token, body: body.join("&") });
  const problem = replyProblem(r);
  if (problem) return { ok: false, error: problem, status: r.status };
  return { ok: true, status: r.status, fields: names.length };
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
  let hasToken = false;
  for (const k of Object.keys(st.fields)) {
    if (st.fields[k].type === "submit" || st.fields[k].type === "button") continue;
    let v = st.fields[k].value;
    if (/^x\.X_HW_Token$/i.test(k)) { hasToken = true; v = token; }
    if (k === macField) v = mac;
    if (enableField && k === enableField) v = blocked ? "1" : "0";
    body.push(encodeURIComponent(k) + "=" + encodeURIComponent(v));
  }
  if (!hasToken) body.push("x.X_HW_Token=" + encodeURIComponent(token));
  const target = "/" + String(st.action || st.cgi).replace(/^\/+/, "").replace(/^html\/.*\//, "");
  const r = await request(target, { method: "POST", token: token, body: body.join("&") });
  const problem = replyProblem(r);
  if (problem) return { ok: false, status: r.status, error: problem, mode: st.mode };
  return { ok: true, status: r.status, mode: st.mode };
}

// ---- events: what the app actually did and saw ------------------------------
function logEvent(kind, text) {
  const h = readJSON(HISTORY_FILE, { last: {}, days: {} });
  const ev = h.events || (h.events = []);
  const last = ev[0];
  if (last && last.kind === kind && last.text === text && (Date.now() - Date.parse(last.t)) < 5 * 60000) return;
  ev.unshift({ t: now().toISOString(), kind: kind, text: text });
  h.events = ev.slice(0, 60);
  writeJSON(HISTORY_FILE, h);
}
function recentEvents(n) {
  const h = readJSON(HISTORY_FILE, {});
  return (h.events || []).slice(0, n);
}
function aliasOf(mac) {
  const h = readJSON(HISTORY_FILE, {});
  return (h.aliases || {})[mac] || null;
}
function setAlias(mac, name) {
  const h = readJSON(HISTORY_FILE, { last: {}, days: {} });
  const a = h.aliases || (h.aliases = {});
  a[mac] = name;
  writeJSON(HISTORY_FILE, h);
}

// ---- the interface: one function, data in, HTML out ------------------------
function render(state) {
  const esc = (v) => String(v === undefined || v === null ? "" : v)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  const list = state.devices || [];
  const max = Math.max.apply(null, list.map((d) => d.gb || 0).concat([0.001]));
  const blocked = list.filter((d) => d.blocked).length;
  const perDevice = list.some((d) => d.gb !== null && d.gb !== undefined);
  const wifi = !!(state.wlan && state.wlan.length);

  const rows = list.map((d, i) => {
    const has = d.gb !== null && d.gb !== undefined;
    const w = Math.round(((d.gb || 0) / max) * 100);
    const tag = d.blocked ? '<span class="tag">BLOCKED</span>' : "";
    return '<div class="tr' + (d.blocked ? " blk" : "") + '" data-i="' + i + '">' +
      '<div class="ti">' + icon(d.kind) + '</div>' +
      '<div class="tn"><div class="n">' + esc(d.name) + tag + '</div>' +
        '<div class="m">' + esc(d.mac) + (d.online ? "" : " · offline") + '</div></div>' +
      (has ? '<div class="meter"><i><b style="width:' + w + '%"></b></i></div>' : '<div class="meter"></div>') +
      (has
        ? '<div class="dn">' + one(d.gb) + '</div><div class="up">' + one(d.up || 0) + '</div>'
        : '<div class="dn st' + (d.online ? "" : " off") + '">' + (d.online ? "UP" : "OFF") + '</div><div class="up"></div>') +
      '<div class="act">' + CHEV + '</div></div>';
  }).join("");

  const kpi = perDevice
    ? '<div class="kpi">' +
        '<div><div class="k">DOWN</div><div class="v">' + one(state.downGB) + '<small>GB</small></div></div>' +
        '<div><div class="k">UP</div><div class="v">' + one(state.upGB) + '<small>GB</small></div></div>' +
        '<div><div class="k">DEVICES</div><div class="v">' + list.length + '</div></div>' +
        '<div><div class="k">BLOCKED</div><div class="v' + (blocked ? " warn" : "") + '">' + blocked + '</div></div>' +
      '</div>'
    : (wifi
      ? '<div class="kpi">' +
          '<div><div class="k">WIFI DOWN</div><div class="v">' + one(state.downGB) + '<small>GB</small></div></div>' +
          '<div><div class="k">WIFI UP</div><div class="v">' + one(state.upGB) + '<small>GB</small></div></div>' +
          '<div><div class="k">DEVICES</div><div class="v">' + list.length + '</div></div>' +
          '<div><div class="k">BLOCKED</div><div class="v' + (blocked ? " warn" : "") + '">' + blocked + '</div></div>' +
        '</div>'
      : '<div class="kpi">' +
          '<div><div class="k">DEVICES</div><div class="v">' + list.length + '</div></div>' +
          '<div><div class="k">ONLINE</div><div class="v">' + list.filter((d) => d.online).length + '</div></div>' +
          '<div><div class="k">BLOCKED</div><div class="v' + (blocked ? " warn" : "") + '">' + blocked + '</div></div>' +
          '<div><div class="k">WIFI</div><div class="v">&mdash;</div></div>' +
        '</div>');

  const chart = (state.series && state.series.length >= 3)
    ? '<div class="chart"><div class="ch"><span>WIFI TOTAL · SAMPLES</span><span>' + esc(state.seriesNote || "") + '</span></div>' + spark(state.series) + '</div>'
    : '';

  const honesty = perDevice ? "" :
    '<div class="notice"><div class="t">Your router does not report usage per device</div>' +
    '<div class="b">' + (wifi
      ? 'The totals above are what this router says its Wi-Fi networks carried, all devices together. It reports which devices are connected, not what each one used. Nothing here is estimated.'
      : 'It reports which devices are connected, and on this box nothing about how much any of them carried. Nothing here is estimated.') +
    '</div></div>';

  const evs = state.storage === false
    ? '<div class="lg"><span class="lt">—</span><span>History is unavailable on this iPhone, so nothing is being recorded. The reading above is live.</span></div>'
    : ((state.events || []).slice(0, 4).map((e) =>
        '<div class="lg"><span class="lt">' + clock(e.t) + '</span><span>' + esc(e.text) + '</span></div>').join("")
       || '<div class="lg"><span class="lt">—</span><span>Nothing yet. The app records what it does and sees.</span></div>');

  const empty = list.length ? "" :
    '<div class="notice"><div class="t">The router answered, but it gave no device list</div>' +
    '<div class="b">The sign-in worked. The page the app reads for connected devices came back without a row it recognises, ' +
    'so this is the app not knowing where to look, not an empty network. ' +
    (state.probe ? 'The probe reached ' + state.probe.pages + ' page' + (state.probe.pages === 1 ? '' : 's') +
      ' and byte counters were ' + (state.probe.counters ? 'found' : 'not found') + '.' : '') +
    '</div>' +
    (state.probe && state.probe.sample && state.probe.sample.length
      ? '<div class="pd">' + state.probe.sample.map((x) => esc(x)).join("<br>") + '</div>' : '') +
    '</div>';

  const sheet = list.map((d, i) =>
    '<div class="sheet" id="sh' + i + '"><div class="grab"></div>' +
    '<div class="shh"><div class="ti">' + icon(d.kind) + '</div><div>' +
      '<div class="shn">' + esc(d.name) + (d.blocked ? ' <span class="tag">BLOCKED</span>' : '') + '</div>' +
      '<div class="shm">' + esc(d.ip || "") + ' · ' + esc(d.mac) + '</div></div></div>' +
    '<div class="shrow"><span>Today</span><b>' + (d.gb === null || d.gb === undefined ? "no counter" : one(d.gb) + " GB") + '</b></div>' +
    '<div class="shrow"><span>State</span><b>' + (d.online ? "online" : "offline") + '</b></div>' +
    '<div class="shrow"><span>Seen by the router as</span><b>' + esc(d.reported || d.name) + '</b></div>' +
    '<div class="shnote">Rename and blocking run from the menu that appears when you close this screen.</div>' +
    '</div>').join("");

  return '<!doctype html><html lang="en"><head><meta charset="utf-8">' +
  '<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">' +
  '<style>' + CSS + '</style></head><body><div class="app">' +
    '<div class="hd"><div class="l"><div class="ic">' + ROUTER + '</div><div>' +
      '<h1>Home Gateway</h1><div class="s">' + esc(state.model || "DN8245V") + ' · ' + esc(state.hostLabel || "192.168.1.1") + '</div></div></div>' +
      '<div class="r"><b>SESSION</b>' + (state.ok ? "LINK UP" : "NO LINK") + '</div></div>' +
    kpi + honesty + empty + chart +
    '<div class="thead"><span style="width:15px"></span><span style="flex:1">DEVICE</span>' +
      '<span style="width:33px"></span><span style="width:46px;text-align:right">' + (perDevice ? "DOWN" : "") + '</span>' +
      '<span style="width:38px;text-align:right">' + (perDevice ? "UP" : "") + '</span><span style="width:15px"></span></div>' +
    '<div class="tbody">' + rows + '</div>' +
    '<div class="log"><div class="sl">EVENTS</div>' + evs + '</div>' +
    '<div class="sys"><div class="sl">SYSTEM</div>' +
      '<div class="sysn"><span class="si">' + WARN + '</span><div>' +
        '<div class="st">Restart, block, rename: close this screen to act</div>' +
        '<div class="sd">A restart drops every device for about two minutes. Each action is confirmed first and written to the log.</div>' +
      '</div></div></div>' +
    '<div class="foot"><span>' + esc(VERSION) + ' · ' + (perDevice ? "ROUTER BYTE COUNTERS" : (wifi ? "ROUTER WIFI COUNTERS + DEVICE LIST" : "ROUTER DEVICE LIST")) + ' · ' + esc(state.age || "now") + '</span>' +
      '<span>RUN ' + esc(state.runAt || "") + '</span></div>' +
    '<div class="scrim" id="scrim"></div>' + sheet +
  '</div><script>' + PAGE_JS + '</script></body></html>';
}

const PAGE_JS = "var s=document.getElementById('scrim');" +
  "function close(){s.classList.remove('on');document.querySelectorAll('.sheet').forEach(function(e){e.classList.remove('on')})}" +
  "document.querySelectorAll('.tr').forEach(function(r){r.addEventListener('click',function(){" +
  "var sh=document.getElementById('sh'+r.getAttribute('data-i'));if(!sh)return;s.classList.add('on');sh.classList.add('on')})});" +
  "s.addEventListener('click',close);";

function spark(series) {
  const w = 1095, h = 150, mx = Math.max.apply(null, series.concat([1]));
  const mn = Math.min.apply(null, series);
  const flat = mx === mn; // identical samples would otherwise draw a solid block
  const pts = series.map((v, i) => {
    const y = flat ? h / 2 : h - (v / mx) * (h - 10) - 5;
    return (i * w / (series.length - 1)).toFixed(1) + "," + y.toFixed(1);
  }).join(" ");
  return '<svg viewBox="0 0 ' + w + ' ' + h + '" preserveAspectRatio="none" height="52">' +
    '<defs><linearGradient id="g" x1="0" y1="0" x2="0" y2="1">' +
    '<stop offset="0" stop-color="#3FD68F" stop-opacity=".26"/><stop offset="1" stop-color="#3FD68F" stop-opacity="0"/></linearGradient></defs>' +
    '<polygon points="0,' + h + ' ' + pts + ' ' + w + ',' + h + '" fill="url(#g)"/>' +
    '<polyline points="' + pts + '" fill="none" stroke="#3FD68F" stroke-width="2" stroke-linejoin="round"/></svg>';
}

const ICO = {
  tv: '<rect x="2.5" y="4" width="19" height="13" rx="2.2"/><path d="M8.5 20.5h7M12 17v3.5"/>',
  phone: '<rect x="6.5" y="2.2" width="11" height="19.6" rx="3"/><path d="M10.4 18.6h3.2"/>',
  console: '<rect x="2.2" y="7.5" width="19.6" height="9.6" rx="4.8"/><path d="M7.2 10.9v2.6M5.9 12.2h2.6"/>',
  laptop: '<rect x="4.5" y="4.6" width="15" height="10.4" rx="1.8"/><path d="M2.4 18.6h19.2"/>',
  tablet: '<rect x="4.6" y="2.2" width="14.8" height="19.6" rx="2.6"/><path d="M10.4 18.7h3.2"/>',
  speaker: '<rect x="6.4" y="2.2" width="11.2" height="19.6" rx="3"/><circle cx="12" cy="8.4" r="1.9"/><circle cx="12" cy="16.2" r="2.6"/>',
  chip: '<rect x="7" y="7" width="10" height="10" rx="1.6"/><path d="M10 3.2v3.8M14 3.2v3.8M10 17v3.8M14 17v3.8M3.2 10h3.8M3.2 14h3.8M17 10h3.8M17 14h3.8"/>',
  router: '<rect x="2.6" y="12.6" width="18.8" height="7.2" rx="2.2"/><path d="M6.4 16.2h.01M9.6 16.2h.01M7.2 9.6l-2-2.6M16.8 9.6l2-2.6M12 9.2V5.4"/>',
  warn: '<path d="M12 3.4l9.2 16.2H2.8z"/><path d="M12 9.4v4.6M12 17.2h.01"/>',
  chev: '<path d="M9.5 5.5L16 12l-6.5 6.5"/>'
};
function svg(d, sw) {
  return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="' + (sw || 1.6) +
    '" stroke-linecap="round" stroke-linejoin="round">' + d + '</svg>';
}
function icon(kind) { return svg(ICO[kind] || ICO.chip); }
const ROUTER = svg(ICO.router, 1.5);
const WARN = svg(ICO.warn, 1.6);
const CHEV = svg(ICO.chev, 1.8);

function one(g) {
  const n = Number(g || 0);
  if (n >= 100) return n.toFixed(0);
  if (n >= 1) return n.toFixed(1);
  return n.toFixed(2);
}
function clock(iso) {
  const d = new Date(iso);
  return pad(d.getHours()) + ":" + pad(d.getMinutes());
}

const CSS = `
*{margin:0;padding:0;box-sizing:border-box;-webkit-font-smoothing:antialiased;-webkit-tap-highlight-color:transparent}
html,body{background:#0A0D12;color:#CFD8E3;font-family:-apple-system,"SF Pro Text",system-ui,sans-serif}
.app{min-height:100vh;display:flex;flex-direction:column;padding:calc(env(safe-area-inset-top) + 6px) 14px calc(env(safe-area-inset-bottom) + 6px)}
.hd{display:flex;align-items:flex-end;justify-content:space-between;padding:4px 2px 7px;border-bottom:.5px solid #1B2430}
.hd .l{display:flex;align-items:center;gap:6px}
.hd .ic{width:17px;height:17px;border-radius:4px;background:#111823;border:.5px solid #1B2430;display:flex;align-items:center;justify-content:center;color:#8FA3B8}
.hd .ic svg{width:10px;height:10px}
.hd h1{font-size:11px;font-weight:600;color:#EAF0F7;letter-spacing:-.01em}
.hd .s{font-size:6.5px;color:#5C6B7D;margin-top:2px;font-family:ui-monospace,"SF Mono",Menlo,monospace;letter-spacing:.06em}
.hd .r{text-align:right;font-family:ui-monospace,"SF Mono",Menlo,monospace;font-size:6px;letter-spacing:.1em;color:#3FD68F}
.hd .r b{display:block;font-weight:500;color:#5C6B7D;margin-bottom:2px}
.kpi{display:flex;padding:8px 0 7px;border-bottom:.5px solid #1B2430}
.kpi>div{flex:1;padding-right:6px}
.kpi .k{font-family:ui-monospace,"SF Mono",Menlo,monospace;font-size:5.5px;letter-spacing:.16em;color:#5C6B7D}
.kpi .v{font-family:ui-monospace,"SF Mono",Menlo,monospace;font-size:14px;font-weight:500;color:#EAF0F7;margin-top:3px;letter-spacing:-.02em}
.kpi .v small{font-size:6.5px;color:#5C6B7D;margin-left:2px;letter-spacing:.04em}
.kpi .v.warn{color:#F0A33E}
.chart{padding:8px 0 6px;border-bottom:.5px solid #1B2430}
.chart .ch{display:flex;justify-content:space-between;font-family:ui-monospace,"SF Mono",Menlo,monospace;font-size:5.5px;letter-spacing:.14em;color:#5C6B7D;margin-bottom:5px}
.chart svg{display:block;width:100%}
.thead{display:flex;align-items:center;gap:6px;padding:6px 2px 4px;font-family:ui-monospace,"SF Mono",Menlo,monospace;font-size:5.5px;letter-spacing:.14em;color:#4C5A6B}
.tbody{display:flex;flex-direction:column}
.tr{display:flex;align-items:center;gap:6px;padding:7px 0;border-bottom:.5px solid #141C26}
.tr:last-child{border-bottom:none}
.tr .ti{width:15px;height:15px;display:flex;align-items:center;justify-content:center;color:#7C8FA4;flex:0 0 auto}
.tr .ti svg{width:9px;height:9px}
.tr .tn{flex:1;min-width:0}
.tr .n{font-size:10px;font-weight:550;color:#E3EAF2;letter-spacing:-.01em;display:flex;align-items:center;gap:4px}
.tr .m{font-family:ui-monospace,"SF Mono",Menlo,monospace;font-size:6px;color:#4C5A6B;margin-top:2px;letter-spacing:.03em}
.tr .meter{width:33px;flex:0 0 auto}
.tr .meter i{display:block;height:1.8px;background:#1B2430;border-radius:1px;overflow:hidden}
.tr .meter i b{display:block;height:100%;background:#3FD68F;border-radius:1px}
.tr .dn{width:46px;flex:0 0 auto;text-align:right;font-family:ui-monospace,"SF Mono",Menlo,monospace;font-size:9px;color:#EAF0F7;font-weight:500}
.tr .up{width:38px;flex:0 0 auto;text-align:right;font-family:ui-monospace,"SF Mono",Menlo,monospace;font-size:7.5px;color:#6B7A8C}
.tr .dn.st{font-size:6px;letter-spacing:.1em;color:#3FD68F}
.tr .dn.st.off{color:#5E646E}
.tr .act{width:15px;flex:0 0 auto;color:#3C4756;display:flex;justify-content:flex-end}
.tr .act svg{width:9px;height:9px}
.tr.blk .n,.tr.blk .dn{color:#5C6B7D}
.tr.blk .meter i b{background:#3A4553}
.tag{font-family:ui-monospace,"SF Mono",Menlo,monospace;font-size:5px;letter-spacing:.12em;color:#F0A33E;border:.5px solid rgba(240,163,62,.3);padding:1.5px 3px;border-radius:2px}
.notice{background:rgba(240,163,62,.07);border:.5px solid rgba(240,163,62,.24);border-radius:8px;padding:8px 8px;margin:8px 0 0}
.notice .t{font-size:9px;font-weight:600;color:#F0A33E;line-height:1.3}
.notice .b{font-size:7px;color:#9AA1AC;line-height:1.5;margin-top:3px}
.notice .pd{font-family:ui-monospace,"SF Mono",Menlo,monospace;font-size:6px;color:#5E646E;line-height:1.7;margin-top:5px;word-break:break-all}
.log{border-top:.5px solid #1B2430;padding:6px 2px 2px;margin-top:10px}
.log .sl,.sys .sl{font-family:ui-monospace,"SF Mono",Menlo,monospace;font-size:5.5px;letter-spacing:.16em;color:#4C5A6B;margin-bottom:4px}
.lg{display:flex;gap:6px;font-size:7.5px;color:#8FA3B8;padding:2px 0;line-height:1.35}
.lg .lt{font-family:ui-monospace,"SF Mono",Menlo,monospace;font-size:6px;color:#4C5A6B;width:26px;flex:0 0 auto;padding-top:1px}
.sys{border-top:.5px solid #1B2430;padding:6px 2px 2px}
.sysn{display:flex;gap:6px;padding:7px 8px;border:.5px solid #1B2430;border-radius:5px;background:#0C1117}
.sysn .si{width:10px;height:10px;color:#F0A33E;flex:0 0 auto;margin-top:1px}
.sysn .st{font-size:8.5px;font-weight:600;color:#D6DEE8;line-height:1.3}
.sysn .sd{font-size:7px;color:#6B7A8C;line-height:1.45;margin-top:2px}
.foot{display:flex;justify-content:space-between;font-family:ui-monospace,"SF Mono",Menlo,monospace;font-size:5.5px;letter-spacing:.1em;color:#3C4756;padding:7px 2px 2px}
.scrim{position:fixed;inset:0;background:rgba(4,6,9,.7);opacity:0;pointer-events:none;transition:opacity .18s;z-index:8}
.scrim.on{opacity:1;pointer-events:auto}
.sheet{position:fixed;left:0;right:0;bottom:0;background:#0F141B;border-top:.5px solid #22303F;border-radius:12px 12px 0 0;
 padding:8px 14px calc(env(safe-area-inset-bottom) + 14px);transform:translateY(110%);transition:transform .22s ease;z-index:9}
.sheet.on{transform:translateY(0)}
.grab{width:28px;height:2.5px;border-radius:2px;background:rgba(255,255,255,.18);margin:0 auto 10px}
.shh{display:flex;align-items:center;gap:8px}
.shh .ti{width:22px;height:22px;border-radius:6px;background:#141C26;display:flex;align-items:center;justify-content:center;color:#8FA3B8}
.shh .ti svg{width:12px;height:12px}
.shn{font-size:12px;font-weight:600;color:#EAF0F7;display:flex;align-items:center;gap:5px}
.shm{font-family:ui-monospace,"SF Mono",Menlo,monospace;font-size:6.5px;color:#5C6B7D;margin-top:3px}
.shrow{display:flex;justify-content:space-between;padding:8px 0;border-top:.5px solid #1B2430;font-size:8.5px;color:#8FA3B8}
.shrow b{color:#EAF0F7;font-weight:600;font-family:ui-monospace,"SF Mono",Menlo,monospace;font-size:8px}
.shnote{font-size:7px;color:#5E646E;padding-top:8px;border-top:.5px solid #1B2430;line-height:1.4}
`;

// ---- main -----------------------------------------------------------------
function guessKind(name) {
  const n = String(name || "").toLowerCase();
  if (/tv|television|samsung|bravia/.test(n)) return "tv";
  if (/iphone|phone|redmi|galaxy|pixel/.test(n)) return "phone";
  if (/playstation|ps5|xbox|console|switch/.test(n)) return "console";
  if (/laptop|macbook|thinkpad|dell|lenovo/.test(n)) return "laptop";
  if (/ipad|tablet|tab/.test(n)) return "tablet";
  if (/speaker|alexa|echo|homepod|sonos/.test(n)) return "speaker";
  return "chip";
}

async function blockedMacs() {
  try {
    const st = await filterState();
    if (!st.ok || st.mode === "whitelist") return [];
    const page = await findCgiPage(st.cgi);
    const macs = [];
    const re = /([0-9a-f]{2}[:-]){5}[0-9a-f]{2}/gi;
    let m;
    while ((m = re.exec(page.body || ""))) macs.push(m[0].toLowerCase().replace(/-/g, ":"));
    return macs;
  } catch (e) { return []; }
}

async function say(title, message) {
  const a = new Alert();
  a.title = title;
  a.message = message || "";
  a.addAction("OK");
  await a.presentAlert();
}

async function collect(li) {
  let pr = readJSON(PROBE_FILE, null);
  if (!pr) pr = await probe();

  // Try every page that could hold the device table and use the first that
  // actually yields rows, following one level of iframe if the page is a shell.
  function frameSrc(html) {
    const m = String(html || "").match(/<iframe[^>]+src=["']([^"']+)["']/i);
    return m ? m[1] : null;
  }
  const devPaths = pr.pages.filter((p) => /deviceinfo|lanhost|hostinfo|dhcp|sta\.asp|wlansta/i.test(p.path) && p.length > 0).map((p) => p.path);
  let found = [];
  let devHtml = "";
  for (const path of devPaths) {
    const r = await request(path);
    let body = r.body || "";
    let rows = parseDevices(body);
    if (!rows.length) {
      const src = frameSrc(body);
      if (src) {
        const inner = await request(src.indexOf("http") === 0 ? src : HOST + (src.charAt(0) === "/" ? "" : "/") + src);
        if ((inner.body || "").length > (body || "").length) { body = inner.body; rows = parseDevices(body); }
      }
    }
    if (!devHtml) devHtml = body;
    if (rows.length) { found = rows; devHtml = body; break; }
  }
  const wlanPaths = pr.pages.filter((p) => /wlaninfo|statistic|traffic|wanstat/i.test(p.path) && p.length > 0).map((p) => p.path);
  let wlan = [];
  let wlanHtml = "";
  for (const path of wlanPaths) {
    const r = await request(path);
    const body = r.body || "";
    if (!wlanHtml) wlanHtml = body;
    const rows = parseWlan(body);
    if (rows.length) { wlan = rows; wlanHtml = body; break; }
  }
  const blockedList = await blockedMacs();

  const h = readJSON(HISTORY_FILE, {});
  const seen = h.seen || {};
  for (const d of found) {
    const prev = seen[d.mac];
    if (!prev) logEvent("join", (aliasOf(d.mac) || d.name) + " joined the network");
    else if (prev.online && !d.online) logEvent("offline", (aliasOf(d.mac) || d.name) + " went offline");
    else if (!prev.online && d.online) logEvent("online", (aliasOf(d.mac) || d.name) + " came back online");
  }
  const nowSeen = {};
  for (const d of found) nowSeen[d.mac] = { online: d.online, name: d.name };
  h.seen = nowSeen;
  writeJSON(HISTORY_FILE, h);

  const devices = found.map((d) => ({
    name: aliasOf(d.mac) || d.name,
    reported: d.name,
    ip: d.ip, mac: d.mac, online: d.online,
    blocked: blockedList.indexOf(d.mac) >= 0,
    kind: guessKind(d.name),
    gb: null, up: null,
  }));

  // totals and samples come from the box's own per-network counters
  let rx = 0, tx = 0;
  for (const w of wlan) { rx += (w.rx || 0); tx += (w.tx || 0); }
  const total = rx + tx;
  const hist = readJSON(HISTORY_FILE, { last: {}, days: {} });
  const prevTotal = hist.wlanLast;
  const deltas = hist.wlanSeries || [];
  if (typeof prevTotal === "number" && total >= prevTotal) {
    deltas.push(total - prevTotal);
    while (deltas.length > 60) deltas.shift();
  } else if (typeof prevTotal === "number" && total < prevTotal) {
    logEvent("reset", "Counter reset detected · the router restarted");
  }
  hist.wlanLast = total;
  hist.wlanSeries = deltas;
  writeJSON(HISTORY_FILE, hist);

  const state = {
    ok: true,
    probe: {
      pages: pr.pages.filter((p) => p.length > 0).length,
      counters: !!pr.counters,
      sample: pr.pages.filter((p) => p.length > 0).slice(0, 4).map((p) => p.path + "  " + p.length + " chars"),
    },
    counters: devices.some((d) => d.gb !== null),
    devices: devices,
    wlan: wlan,
    downGB: gb(rx), upGB: gb(tx),
    series: deltas.length >= 3 ? deltas : null,
    seriesNote: deltas.length >= 3 ? "each bar is one run" : "",
    events: recentEvents(4),
    model: "DN8245V-56",
    hostLabel: HOST.replace(/^https:\/\//, ""),
    age: "just now",
    storage: storageOK,
    runAt: pad(now().getHours()) + ":" + pad(now().getMinutes()),
  };
  writeJSON(KEY_STATE, state);
  return state;
}

async function pickDevice(title, list) {
  if (!list.length) { await say("No devices", "The router is not listing any devices right now."); return null; }
  const a = new Alert();
  a.title = title;
  list.forEach((d) => a.addAction(d.name + (d.blocked ? "  (blocked)" : "") + (d.online ? "" : "  (offline)")));
  a.addCancelAction("Cancel");
  const i = await a.presentAlert();
  return i < 0 ? null : list[i];
}

async function doRestart(pw) {
  const c = new Alert();
  c.title = "Restart the router?";
  c.message = "Every device drops off the network for about two minutes, including this iPhone. Nothing is erased and no setting changes; the router just reboots. A restart cannot be undone once sent.";
  c.addAction("Restart now");
  c.addCancelAction("Cancel");
  if ((await c.presentAlert()) !== 0) return false;
  const li = await login(pw);
  if (!li.ok) { await say("Restart not sent", li.error || "The router refused the login."); return false; }
  const r = await restartRouter(li.token);
  if (!r.ok) { await say("Restart not sent", r.error || ("The router answered " + r.status + ".")); return false; }
  logEvent("restart", "Asked the router to restart · every device drops");
  await say("The router accepted the restart request", "The app cannot see the box restart from here. What proves it: the router's lights, and this iPhone's Wi-Fi dropping and coming back in about two minutes. If nothing drops, the request did not take and the app will say so next time.");
  return false; // the box is rebooting, so do not re-render now
}

async function doBlock(pw, state) {
  const d = await pickDevice("Block or unblock which device?", state.devices || []);
  if (!d) return false;
  const target = !d.blocked;
  const c = new Alert();
  c.title = (target ? "Block " : "Unblock ") + d.name + "?";
  c.message = target
    ? "The router will refuse this device on the Wi-Fi. You can undo it here later. If the router is filtering in whitelist mode the app refuses to write anything, because one rule there would cut off every other device."
    : "The block is removed and the device can join again.";
  c.addAction(target ? "Block it" : "Unblock it");
  c.addCancelAction("Cancel");
  if ((await c.presentAlert()) !== 0) return false;
  const li = await login(pw);
  if (!li.ok) { await say("Nothing changed", li.error || "The router refused the login."); return false; }
  const r = await setBlocked(d.mac, target, li.token);
  if (!r.ok) { await say(target ? "Not blocked" : "Not unblocked", r.error || ("The router answered " + r.status + ".")); return false; }
  logEvent(target ? "blocked" : "unblocked", (target ? "Blocked " : "Unblocked ") + d.name);
  await say("The router accepted the change", (target
    ? d.name + " should lose its connection now. What proves it: the device dropping off, and it showing offline here on the next run."
    : d.name + " should be able to join again. What proves it: the device reconnecting, and it showing online here on the next run."));
  return true;
}

async function doRename(state) {
  const d = await pickDevice("Rename which device?", state.devices || []);
  if (!d) return false;
  const a = new Alert();
  a.title = "Rename " + d.name;
  a.message = "The name is stored on this iPhone only. The router has no name field, so this is what the app calls it.";
  a.addTextField("Name", d.name);
  a.addAction("Save");
  a.addCancelAction("Cancel");
  if ((await a.presentAlert()) !== 0) return false;
  const name = String(a.textFieldValue(0) || "").trim();
  if (!name) return false;
  setAlias(d.mac, name);
  logEvent("renamed", "Renamed " + d.name + " to " + name);
  return true;
}

function stripHeavy(html) {
  // Style blocks go: they are the bulk of a Huawei page and carry no data.
  // Script blocks stay but are cut short, because on some firmware the device
  // list is built from a data blob inside a script and that is the evidence.
  return String(html || "")
    .replace(/<style[\s\S]*?<\/style>/gi, "\n<!-- style block removed -->\n")
    .replace(/<script([^>]*)>([\s\S]*?)<\/script>/gi, function (all, attrs, body) {
      const cut = body.length > 6000 ? body.slice(0, 6000) + "\n/* script truncated at 6000 characters */" : body;
      return "<script" + attrs + ">" + cut + "</script>";
    });
}

async function sendDiagnostics(pw) {
  const lines = [];
  lines.push("Router Monitor diagnostics");
  lines.push("version: " + VERSION);
  lines.push("generated: " + now().toISOString());
  lines.push("router: " + HOST);
  lines.push("");
  lines.push("WHAT WAS STRIPPED");
  lines.push("style blocks were removed, and each script block was cut to 6,000 characters, because a device list is");
  lines.push("sometimes built from data inside a script and that is worth keeping. Each page is also cut at 60,000 characters.");
  lines.push("Table markup, form fields, input names and attributes are kept exactly as the router sent them.");
  lines.push("");
  const pr = readJSON(PROBE_FILE, null);
  lines.push("SAVED PROBE REPORT");
  lines.push(pr ? JSON.stringify(pr, null, 1) : "none saved yet");
  lines.push("");
  lines.push("LIVE FETCH AT DIAGNOSTIC TIME");
  const li = await login(pw);
  if (!li.ok) {
    lines.push("login failed: " + (li.error || "no error given") + " (" + li.step + ")");
  } else {
    const frames = [];
    let budget = 300000;
    const doPage = async (path) => {
      const r = await request(path);
      const raw = r.body || "";
      const devs = parseDevices(raw);
      const wl = parseWlan(raw);
      const frm = (raw.match(/<iframe[^>]+src=["']([^"']+)["']/i) || [])[1];
      if (frm) frames.push(frm);
      lines.push("=== " + path);
      lines.push("status " + r.status + " - raw length " + raw.length + " - devices parsed " + devs.length +
        " - wifi rows parsed " + wl.length + (frm ? " - iframe " + frm : ""));
      if (devs.length) lines.push("devices: " + devs.map((d) => d.name + " " + d.ip + " " + d.mac).join(" | "));
      if (raw.length) {
        let chunk = stripHeavy(raw);
        if (chunk.length > 60000) chunk = chunk.slice(0, 60000) + "\n<!-- truncated at 60000 characters -->";
        if (chunk.length <= budget) { lines.push(chunk); budget -= chunk.length; }
        else lines.push("<!-- omitted to keep the file small: size budget reached -->");
      }
      lines.push("");
    };
    for (const path of CANDIDATES) await doPage(path);
    const extra = [];
    for (const f of frames) {
      const p = f.indexOf("http") === 0 ? f : (f.charAt(0) === "/" ? f : "/" + f);
      if (extra.indexOf(p) < 0 && CANDIDATES.indexOf(p) < 0) extra.push(p);
    }
    for (const p of extra) await doPage(p);
  }
  const text = lines.join("\n");
  const fm = store();
  const d = fm ? dir() : null;
  if (!fm || !d) { await say("Cannot write the file", "Storage is unavailable on this iPhone, so the report cannot be written."); return false; }
  const p = fm.joinPath(d, "router-diagnostics.txt");
  fm.writeString(p, text);
  // ShareSheet is a static presenter in Scriptable: ShareSheet.present(items).
  try {
    await ShareSheet.present([p]);
    return false;
  } catch (e) {
    // Never lose the run over the share sheet: put the report on the clipboard.
    const cap = 40000;
    const clip = text.length > cap
      ? text.slice(0, cap) + "\n\n<!-- cut at " + cap + " characters to fit a chat message; the full file is at " + p + " -->"
      : text;
    Pasteboard.copy(clip);
    await say("Report copied", "The share sheet would not open, so the report is on the clipboard. Paste it into the chat. It is " +
      clip.length + " characters" + (text.length > cap ? " (the first " + cap + " of " + text.length + ")." : "."));
    return false;
  }
}

async function actions(pw, state) {
  const a = new Alert();
  a.title = "Router";
  a.message = "Close the dashboard and pick an action, or close this to finish.";
  a.addAction("Restart the router");
  a.addAction("Block or unblock a device");
  a.addAction("Rename a device");
  a.addAction("Send diagnostics");
  a.addAction("Copy the probe report");
  a.addCancelAction("Done");
  const i = await a.presentAlert();
  if (i === 0) return await doRestart(pw);
  if (i === 1) return await doBlock(pw, state);
  if (i === 2) return await doRename(state);
  if (i === 3) return await sendDiagnostics(pw);
  if (i === 4) {
    const pr = readJSON(PROBE_FILE, null) || { note: "no probe report yet" };
    Pasteboard.copy(JSON.stringify(pr, null, 1));
    await say("Probe report copied", "It lists every page this router answered and where it keeps byte counters. Paste it wherever you like.");
    return false;
  }
  return false;
}

async function main() {
  let pw = getPw();
  if (!pw) {
    const a = new Alert();
    a.title = "Connect to your router";
    a.message = "The admin password from the sticker under the router. It is stored in this iPhone's keychain.";
    a.addSecureTextField("Password", "");
    a.addAction("Connect");
    a.addCancelAction("Cancel");
    const i = await a.presentAlert();
    if (i === -1) return;
    pw = a.textFieldValue(0);
    setPw(pw);
  }
  for (let round = 0; round < 4; round++) {
    const li = await login(pw);
    if (!li.ok) {
      const e = new Alert();
      e.title = "Could not sign in";
      e.message = (li.error || "The router refused the login.") + " (" + li.step + ")";
      e.addAction("OK");
      await e.presentAlert();
      return;
    }
    logEvent("signin", "Signed in to the router");
    const state = await collect(li);
    const wv = new WebView();
    wv.loadHTML(render(state));
    await wv.present(true);
    const acted = await actions(pw, state);
    if (!acted) return;
  }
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
