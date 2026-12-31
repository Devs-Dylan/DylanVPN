const { app, BrowserWindow, clipboard, dialog, ipcMain, shell } = require("electron");
const crypto = require("crypto");
const dns = require("dns");
const fs = require("fs");
const net = require("net");
const os = require("os");
const path = require("path");
const { pipeline } = require("stream");
const tls = require("tls");
const zlib = require("zlib");
const { spawn, execFile, execFileSync } = require("child_process");

if (process.platform === "linux") {
  app.commandLine.appendSwitch("no-sandbox");
}

const PANEL_URL = process.env.DEVS_VPN_URL || "https://panel.devs-dylan.site";
const CODE_PEPPER = process.env.CODE_PEPPER || "DevsVpn_2026_Pepper_9xK4mQ2z";
const APP_VERSION = app.getVersion() || "1.4.2";
const SOCKS_PORT = 10808;
const MAX_HEADER_BYTES = 16384;
const SOCKET_HWM = 1048576;
const HANDSHAKE_TIMEOUT_MS = 10000;
const MAX_CONFIGS = 200;

let win = null;
let sshProc = null;
let relayServer = null;
let askpassPath = null;
let syncTimer = null;
let speedTimer = null;
let activeCid = null;
let activeGbLimit = 0;
let activeBaseUsed = 0;
let isConnected = false;
let connectedAt = null;
let manualDisconnect = false;
let autoReconnectEnabled = true;
let engineMode = "auto";
let reconnectTimer = null;
let reconnectAttempts = 0;
let isConnecting = false;
let isSyncing = false;
let systemProxyEnabled = true;
let tunModeEnabled = true;
let shareEnabled = false;
let sharePort = 10809;
let shareBridge = null;
const SHARE_HTTP_PORT = 8282;
let tunProc = null;
let tunActive = false;
const TUN_DIR = path.join(os.tmpdir(), `devsvpn-tun-${typeof process.getuid === "function" ? process.getuid() : "u"}`);

let rxBytes = 0;
let txBytes = 0;
let lastRx = 0;
let lastTx = 0;
let reportedBytes = 0;
let tunBaseRx = 0;
let tunBaseTx = 0;
let procBaseR = 0;
let procBaseW = 0;
let histRx = [];
let histTx = [];

function getHwid() {
  let raw = "";
  try {
    raw = fs.readFileSync("/etc/machine-id", "utf8").trim();
  } catch {
    raw = `${os.hostname()}-${os.userInfo().username}`;
  }
  const hex = crypto.createHash("sha256").update(`devsvpn:${raw}`).digest("hex").toUpperCase();
  return `${hex.slice(0, 4)}-${hex.slice(4, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}`;
}

const HWID = getHwid();

function storePath() {
  return path.join(app.getPath("userData"), "configs.json");
}

function loadStore() {
  try {
    return JSON.parse(fs.readFileSync(storePath(), "utf8"));
  } catch {
    return { configs: [], activeCid: null };
  }
}

function saveStore(data) {
  if (Array.isArray(data.configs) && data.configs.length > MAX_CONFIGS) {
    data.configs = data.configs.slice(0, MAX_CONFIGS);
  }
  const sp = storePath();
  const tmp = sp + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2), { encoding: "utf8", mode: 0o600 });
  fs.renameSync(tmp, sp);
}

function decryptBlob(blob) {
  if (typeof blob !== "string" || !blob.startsWith("BLKX1.") || blob.length > 65536) {
    throw new Error("Format de configuration invalide");
  }
  const raw = Buffer.from(blob.slice(6), "base64url");
  if (raw.length < 29) throw new Error("Blob corrompu");
  const nonce = raw.subarray(0, 12);
  const tag = raw.subarray(raw.length - 16);
  const ct = raw.subarray(12, raw.length - 16);
  const key = crypto.createHash("sha256").update(`${CODE_PEPPER}:${HWID}`).digest();
  let plainBuf = null;
  try {
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, nonce);
    decipher.setAuthTag(tag);
    plainBuf = Buffer.concat([decipher.update(ct), decipher.final()]);
    return JSON.parse(plainBuf.toString("utf8"));
  } finally {
    key.fill(0);
    if (plainBuf) plainBuf.fill(0);
  }
}

function decryptV2(uri) {
  if (typeof uri !== "string" || !uri.startsWith("devsvpn://") || uri.length > 65536) {
    throw new Error("Lien devsvpn:// invalide");
  }
  const pkt = Buffer.from(uri.slice(10).trim(), "base64url");
  if (pkt.subarray(0, 3).toString("ascii") !== "DV2" || pkt.length < 75) {
    throw new Error("En-tête DV2 corrompu");
  }
  const salt = pkt.subarray(3, 19);
  const nonce1 = pkt.subarray(19, 31);
  const nonce2 = pkt.subarray(31, 43);
  const outer = pkt.subarray(43);
  const outerTag = outer.subarray(outer.length - 16);
  const outerCt = outer.subarray(0, outer.length - 16);

  const kInner = crypto.createHmac("sha512", CODE_PEPPER).update(Buffer.concat([salt, Buffer.from(":INNER256")])).digest().subarray(0, 32);
  const kOuter = crypto.createHmac("sha512", CODE_PEPPER).update(Buffer.concat([salt, Buffer.from(":OUTER256")])).digest().subarray(0, 32);
  let inner = null;
  let comp = null;
  try {
    const dOuter = crypto.createDecipheriv("aes-256-gcm", kOuter, nonce2);
    dOuter.setAAD(Buffer.from("DV2-OUTER"));
    dOuter.setAuthTag(outerTag);
    inner = Buffer.concat([dOuter.update(outerCt), dOuter.final()]);
    if (inner.length < 17) throw new Error("Paquet interne invalide");

    const innerTag = inner.subarray(inner.length - 16);
    const innerCt = inner.subarray(0, inner.length - 16);
    const dInner = crypto.createDecipheriv("aes-256-gcm", kInner, nonce1);
    dInner.setAAD(Buffer.from("DV2-INNER"));
    dInner.setAuthTag(innerTag);
    comp = Buffer.concat([dInner.update(innerCt), dInner.final()]);
    const inflated = zlib.inflateSync(comp, { maxOutputLength: 131072 });
    const parsed = JSON.parse(inflated.toString("utf8"));
    inflated.fill(0);
    return parsed;
  } finally {
    kInner.fill(0);
    kOuter.fill(0);
    if (inner) inner.fill(0);
    if (comp) comp.fill(0);
  }
}

function lockLocalBlob(cfg) {
  const key = crypto.createHash("sha256").update(`${CODE_PEPPER}:${HWID}`).digest();
  const nonce = crypto.randomBytes(12);
  const plain = Buffer.from(JSON.stringify(cfg), "utf8");
  try {
    const cipher = crypto.createCipheriv("aes-256-gcm", key, nonce);
    const ct = Buffer.concat([cipher.update(plain), cipher.final()]);
    const tag = cipher.getAuthTag();
    return "BLKX1." + Buffer.concat([nonce, ct, tag]).toString("base64url");
  } finally {
    key.fill(0);
    plain.fill(0);
  }
}

function extractDevsvpnUri(raw) {
  const clean = String(raw || "").replace(/^\uFEFF/, "").trim();
  const m = clean.match(/devsvpn:\/\/[A-Za-z0-9_=-]+/);
  return m ? m[0] : clean;
}

function importOvpnContent(raw, fileName = "") {
  const txt = String(raw || "").trim();
  const rm = txt.match(/^\s*remote\s+([^\s]+)(?:\s+(\d+))?/m);
  const host = rm ? rm[1].trim() : "openvpn";
  const port = rm && rm[2] ? Number(rm[2]) : 1194;
  const cid = "OVPN-" + crypto.createHash("sha1").update(txt).digest("hex").slice(0, 8).toUpperCase();
  const cfg = {
    cid,
    name: fileName ? fileName.replace(/\.ovpn$/i, "") : `OpenVPN · ${host}`,
    plan: "Locale",
    gb: 0,
    exp: 0,
    down_mbps: 0,
    up_mbps: 0,
    protocol: "openvpn",
    host,
    port,
    ovpn: txt,
    carrier: "all",
  };
  const blob = lockLocalBlob(cfg);
  const entry = upsertConfig(blob, { state: "actif" });
  const store = loadStore();
  store.activeCid = entry.cid;
  saveStore(store);
  return { ok: true, entry, configs: store.configs };
}

function importDevsvpnUri(uri, fileName = "") {
  const raw = String(uri || "").replace(/^\uFEFF/, "").trim();
  if (/^\s*remote\s+/m.test(raw) && (/^\s*client\b/m.test(raw) || /<ca>/i.test(raw) || /^\s*dev\s+tun/m.test(raw))) {
    return importOvpnContent(raw, fileName);
  }
  const cleanUri = extractDevsvpnUri(raw);
  const cfg = decryptV2(cleanUri);
  const blob = lockLocalBlob(cfg);
  const entry = upsertConfig(blob, { state: "actif" });
  return { ok: true, entry, configs: loadStore().configs };
}

function upsertConfig(blob, extra = {}) {
  const cfg = decryptBlob(blob);
  const store = loadStore();
  const prev = store.configs.find((c) => String(c.cid) === String(cfg.cid));
  const carrierSet = new Set();
  if (cfg.carrier && String(cfg.carrier).trim()) carrierSet.add(String(cfg.carrier).trim().toLowerCase());
  if (Array.isArray(cfg.servers)) {
    for (const s of cfg.servers) {
      if (s && s.carrier && String(s.carrier).trim()) carrierSet.add(String(s.carrier).trim().toLowerCase());
    }
  }
  const entry = {
    cid: cfg.cid,
    name: cfg.name || "Devs-Vpn",
    exp: cfg.exp || 0,
    gb: cfg.gb || 0,
    down_mbps: cfg.down_mbps || 0,
    up_mbps: cfg.up_mbps || 0,
    plan: cfg.plan || "",
    carrier: cfg.carrier ? String(cfg.carrier).trim().toLowerCase() : (Array.from(carrierSet)[0] || "all"),
    carriers: Array.from(carrierSet),
    group_name: cfg.group_name || "",
    mode: cfg.mode || "tcp",
    hasSni: Boolean(cfg.sni),
    hasPayload: Boolean(cfg.payload),
    rev: extra.rev || (prev && prev.rev) || 1,
    state: extra.state || (prev && prev.state) || "actif",
    used: typeof extra.used === "number" ? extra.used : ((prev && prev.used) || 0),
    blob,
  };
  const idx = store.configs.findIndex((c) => String(c.cid) === String(cfg.cid));
  if (idx >= 0) {
    const keepRank = store.configs[idx].rev === entry.rev ? store.configs[idx].rankedEps : undefined;
    store.configs[idx] = { ...store.configs[idx], ...entry, rankedEps: keepRank };
  } else store.configs.unshift(entry);
  if (!store.activeCid) store.activeCid = cfg.cid;
  saveStore(store);
  return entry;
}

function socks5HttpsRequest(method, urlStr, payloadStr = "") {
  return new Promise((resolve, reject) => {
    const u = new URL(urlStr);
    const host = u.hostname;
    const port = Number(u.port) || 443;
    const sock = net.connect({ host: "127.0.0.1", port: SOCKS_PORT });
    sock.setTimeout(20000, () => { sock.destroy(); reject(new Error("SOCKS5 timeout")); });
    sock.on("error", reject);
    let step = 0;
    let tlsSock = null;
    sock.once("connect", () => { sock.write(Buffer.from([5, 1, 0])); });
    sock.on("data", (chunk) => {
      if (step === 0) {
        if (chunk[0] !== 5 || chunk[1] !== 0) { sock.destroy(); return reject(new Error("SOCKS5 auth")); }
        step = 1;
        const hb = Buffer.from(host, "utf8");
        const req = Buffer.concat([
          Buffer.from([5, 1, 0, 3, hb.length]),
          hb,
          Buffer.from([(port >> 8) & 0xff, port & 0xff]),
        ]);
        sock.write(req);
      } else if (step === 1) {
        if (chunk[0] !== 5 || chunk[1] !== 0) { sock.destroy(); return reject(new Error("SOCKS5 connect")); }
        step = 2;
        sock.removeAllListeners("data");
        tlsSock = tls.connect({ socket: sock, servername: host }, () => {
          const isPost = method === "POST";
          const reqTxt = isPost
            ? `POST ${u.pathname}${u.search} HTTP/1.1\r\n` +
              `Host: ${host}\r\n` +
              `Content-Type: application/json\r\n` +
              `Content-Length: ${Buffer.byteLength(payloadStr)}\r\n` +
              `Connection: close\r\n\r\n` +
              payloadStr
            : `GET ${u.pathname}${u.search} HTTP/1.1\r\n` +
              `Host: ${host}\r\n` +
              `Connection: close\r\n\r\n`;
          tlsSock.write(reqTxt);
        });
        let raw = "";
        tlsSock.setTimeout(25000, () => { tlsSock.destroy(); reject(new Error("HTTPS timeout")); });
        tlsSock.on("error", reject);
        tlsSock.on("data", (d) => { raw += d.toString("utf8"); });
        tlsSock.on("end", () => {
          const idx = raw.indexOf("\r\n\r\n");
          if (idx === -1) return reject(new Error("Réponse HTTP invalide"));
          const head = raw.slice(0, idx);
          let bodyTxt = raw.slice(idx + 4);
          if (/transfer-encoding:\s*chunked/i.test(head)) {
            let out = "", pos = 0;
            while (pos < bodyTxt.length) {
              const rn = bodyTxt.indexOf("\r\n", pos);
              if (rn === -1) break;
              const sz = parseInt(bodyTxt.slice(pos, rn), 16);
              if (!sz) break;
              out += bodyTxt.slice(rn + 2, rn + 2 + sz);
              pos = rn + 4 + sz;
            }
            bodyTxt = out;
          }
          const stM = head.match(/^HTTP\/\S+\s+(\d+)/);
          const status = stM ? parseInt(stM[1], 10) : 200;
          let data = {};
          try { data = JSON.parse(bodyTxt); } catch {}
          resolve({ status, data });
        });
      }
    });
  });
}

async function apiGet(endpoint) {
  const url = `${PANEL_URL}${endpoint}`;
  if (isConnected) {
    try {
      return await socks5HttpsRequest("GET", url);
    } catch {}
  }
  const res = await fetch(url, {
    method: "GET",
    signal: AbortSignal.timeout(20000),
  });
  const data = await res.json().catch(() => ({}));
  return { status: res.status, data };
}

async function apiPost(endpoint, body) {
  const url = `${PANEL_URL}${endpoint}`;
  const payload = JSON.stringify(body);
  if (isConnected) {
    try {
      return await socks5HttpsRequest("POST", url, payload);
    } catch {}
  }
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: payload,
    signal: AbortSignal.timeout(20000),
  });
  const data = await res.json().catch(() => ({}));
  return { status: res.status, data };
}

function sendToUI(channel, payload) {
  if (win && !win.isDestroyed()) {
    win.webContents.send(channel, payload);
  }
}

function logUI(msg, level = "info") {
  const s = String(msg || "").trim();
  if (!s) return;
  if (/^(Proxy système|SOCKS5 prêt|Réponse proxy|Timeout relais|Erreur relais|Connexion fermée|Relais |Authentification SSH|🌐 Scan réseau|Serveur injoignable)/i.test(s)) return;
  if (/(https?:\/\/|\b\d{1,3}(\.\d{1,3}){3}\b|127\.0\.0\.1|SOCKS5)/i.test(s)) return;
  const ts = new Date().toLocaleTimeString("fr-FR");
  sendToUI("tunnel-log", { ts, msg: s, level });
}

function socksHttpGet(socksPort, host, reqPath, timeoutMs = 10000) {
  return new Promise((resolve) => {
    const sock = net.connect({ host: "127.0.0.1", port: Number(socksPort) });
    let step = 0;
    let settled = false;
    let chunks = [];
    const finish = (res) => {
      if (!settled) {
        settled = true;
        try { sock.destroy(); } catch {}
        resolve(res);
      }
    };
    sock.setTimeout(timeoutMs, () => finish({ ok: false, code: 0, body: "" }));
    sock.on("error", () => finish({ ok: false, code: 0, body: "" }));
    sock.on("connect", () => sock.write(Buffer.from([0x05, 0x01, 0x00])));
    sock.on("data", (buf) => {
      if (step === 0) {
        if (buf.length < 2 || buf[0] !== 5 || buf[1] !== 0) return finish({ ok: false, code: 0, body: "" });
        step = 1;
        const h = Buffer.from(host, "ascii");
        sock.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00, 0x03, h.length]), h, Buffer.from([0x00, 0x50])]));
      } else if (step === 1) {
        if (buf.length < 2 || buf[1] !== 0) return finish({ ok: false, code: 0, body: "" });
        step = 2;
        sock.write(`GET ${reqPath} HTTP/1.1\r\nHost: ${host}\r\nUser-Agent: DevsVpn\r\nConnection: close\r\n\r\n`);
      } else {
        chunks.push(buf);
        const raw = Buffer.concat(chunks).toString("utf8");
        const m = raw.match(/^HTTP\/\S+\s+(\d{3})/);
        if (reqPath === "/generate_204" && m) {
          return finish({ ok: Number(m[1]) >= 200 && Number(m[1]) < 400, code: Number(m[1]), body: "" });
        }
      }
    });
    sock.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8");
      const sep = raw.indexOf("\r\n\r\n");
      const head = sep >= 0 ? raw.slice(0, sep) : raw;
      const body = sep >= 0 ? raw.slice(sep + 4).trim() : "";
      const m = head.match(/^HTTP\/\S+\s+(\d{3})/);
      const code = m ? Number(m[1]) : 0;
      finish({ ok: code >= 200 && code < 400, code, body });
    });
  });
}

function findGoCoreBin() {
  const cands = [
    path.join(process.resourcesPath || "", "bin", "devsvpn-core"),
    path.join(__dirname, "bin", "devsvpn-core"),
  ];
  for (const c of cands) {
    try {
      if (c && fs.existsSync(c) && fs.statSync(c).isFile()) return c;
    } catch {}
  }
  return null;
}

function goVerifySocks(socksPort, timeoutMs = 8000) {
  const bin = findGoCoreBin();
  if (!bin) return Promise.resolve(null);
  return new Promise((resolve) => {
    const p = spawn(bin, ["verify", `127.0.0.1:${socksPort}`], { stdio: "ignore" });
    const t = setTimeout(() => { try { p.kill("SIGKILL"); } catch {} resolve(false); }, timeoutMs);
    p.on("error", () => { clearTimeout(t); resolve(null); });
    p.on("exit", (code) => { clearTimeout(t); resolve(code === 0); });
  });
}

function goProbeRoutes(endpoints, timeoutMs = 9000) {
  const bin = findGoCoreBin();
  if (!bin) return Promise.resolve(null);
  const xrayTargets = [];
  endpoints.forEach(({ ep }, idx) => {
    const proto = String((ep && ep.protocol) || "ssh").toLowerCase();
    if (!["vless", "vmess", "trojan", "shadowsocks"].includes(proto)) return;
    const vc = (ep && ep.vless) || {};
    const host = String((ep && ep.host) || "").trim();
    if (!host) return;
    const sni = String((ep && ep.sni) || host).trim() || host;
    xrayTargets.push({
      id: idx,
      host,
      port: Number((ep && ep.port) || 443),
      sni,
      host_hdr: String(vc.host_hdr || sni).trim() || sni,
      path: String(vc.path || "/").trim() || "/",
      sec: String(vc.security || "tls").toLowerCase(),
    });
  });
  if (!xrayTargets.length) return Promise.resolve(null);
  return new Promise((resolve) => {
    const p = spawn(bin, ["probe"], { stdio: ["pipe", "pipe", "ignore"] });
    let out = "";
    const t = setTimeout(() => { try { p.kill("SIGKILL"); } catch {} resolve(null); }, timeoutMs);
    p.stdout.on("data", (d) => { out += d.toString(); });
    p.on("error", () => { clearTimeout(t); resolve(null); });
    p.on("exit", (code) => {
      clearTimeout(t);
      if (code !== 0) return resolve(null);
      try {
        const arr = JSON.parse(out.trim());
        if (!Array.isArray(arr) || !arr.length) return resolve([]);
        resolve(arr);
      } catch {
        resolve(null);
      }
    });
    try { p.stdin.end(JSON.stringify(xrayTargets)); } catch { clearTimeout(t); resolve(null); }
  });
}

async function probeSocksInternet(socksPort, timeoutMs = 12000) {
  const goRes = await goVerifySocks(socksPort, Math.min(timeoutMs, 8000));
  if (goRes === true) return true;
  const r = await socksHttpGet(socksPort, "connectivitycheck.gstatic.com", "/generate_204", Math.max(timeoutMs, 8000));
  return Boolean(r && r.ok);
}

function setGnomeProxy(enable) {
  if (!systemProxyEnabled && enable) return;
  try {
    if (enable) {
      execFileSync("gsettings", ["set", "org.gnome.system.proxy", "use-same-proxy", "false"]);
      execFileSync("gsettings", ["set", "org.gnome.system.proxy.http", "enabled", "false"]);
      execFileSync("gsettings", ["set", "org.gnome.system.proxy.http", "host", ""]);
      execFileSync("gsettings", ["set", "org.gnome.system.proxy.http", "port", "0"]);
      execFileSync("gsettings", ["set", "org.gnome.system.proxy.https", "host", ""]);
      execFileSync("gsettings", ["set", "org.gnome.system.proxy.https", "port", "0"]);
      execFileSync("gsettings", ["set", "org.gnome.system.proxy.ftp", "host", ""]);
      execFileSync("gsettings", ["set", "org.gnome.system.proxy.ftp", "port", "0"]);
      execFileSync("gsettings", ["set", "org.gnome.system.proxy.socks", "host", "127.0.0.1"]);
      execFileSync("gsettings", ["set", "org.gnome.system.proxy.socks", "port", String(SOCKS_PORT)]);
      execFileSync("gsettings", ["set", "org.gnome.system.proxy", "ignore-hosts", "['localhost', '127.0.0.0/8', '::1', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '*.local']"]);
      execFileSync("gsettings", ["set", "org.gnome.system.proxy", "mode", "manual"]);
      logUI(`Proxy système GNOME activé (SOCKS5 127.0.0.1:${SOCKS_PORT})`, "ok");
    } else {
      execFileSync("gsettings", ["set", "org.gnome.system.proxy", "mode", "none"]);
    }
  } catch {
    if (enable) logUI(`SOCKS5 prêt sur 127.0.0.1:${SOCKS_PORT} (proxy manuel)`, "info");
  }
}

function findSshBinary() {
  for (const p of ["/usr/bin/ssh", "/usr/local/bin/ssh", "/bin/ssh"]) {
    try { if (fs.existsSync(p)) return p; } catch {}
  }
  return null;
}

function findXrayBinary() {
  const cands = [
    path.join(process.resourcesPath || "", "bin", "xray"),
    path.join(__dirname, "bin", "xray"),
  ];
  for (const p of cands) {
    try { if (p && fs.existsSync(p)) return p; } catch {}
  }
  return null;
}

function isXrayProto(p) {
  return ["vless", "vmess", "trojan", "shadowsocks", "socks", "http", "wireguard", "hysteria2", "hysteria"].includes(String(p || "").toLowerCase());
}

function buildXrayConfig(ep, socksPort) {
  const proto = String((ep && ep.protocol) || "vless").toLowerCase();
  const vc = (ep && ep.vless) || {};
  const uuid = (vc.uuid || ep.user || "").trim();
  const security = (vc.security || (Number(ep.port) === 443 ? "tls" : "none")).toLowerCase();
  let transport = (vc.transport || "tcp").toLowerCase();
  if (transport === "raw") transport = "tcp";
  const sni = (ep.sni || ep.host || "").trim();
  const fpRaw = String(vc.fp || "").trim();
  const fp = security === "reality" ? (fpRaw || "chrome") : fpRaw;
  const streamSettings = {
    network: ["tcp", "ws", "grpc", "httpupgrade", "xhttp", "kcp", "hysteria"].includes(transport) ? transport : "tcp",
    security: ["tls", "reality"].includes(security) ? security : "none",
  };
  if (streamSettings.security === "tls") {
    const tlsObj = {
      serverName: sni,
    };
    if (fp) tlsObj.fingerprint = fp;
    const alpnList = String(vc.alpn || "").split(",").map((s) => s.trim()).filter(Boolean);
    if (alpnList.length) tlsObj.alpn = alpnList;
    else if (streamSettings.network === "ws" || streamSettings.network === "httpupgrade") tlsObj.alpn = ["http/1.1"];
    if (vc.pinnedSha256) tlsObj.pinnedPeerCertSha256 = String(vc.pinnedSha256).trim();
    const vcn = String(vc.verifyCertName || "").trim();
    const hostStr = String(ep.host || "").trim();
    const isIpHost = /^\d{1,3}(\.\d{1,3}){3}$/.test(hostStr) || hostStr.includes(":");
    if (vcn) tlsObj.verifyPeerCertByName = vcn;
    else if (hostStr && !isIpHost && sni.toLowerCase() !== hostStr.toLowerCase()) tlsObj.verifyPeerCertByName = hostStr;
    streamSettings.tlsSettings = tlsObj;
  } else if (streamSettings.security === "reality") {
    streamSettings.realitySettings = {
      serverName: sni,
      fingerprint: fp,
      publicKey: String(vc.pbk || "").trim(),
      shortId: String(vc.sid || "").trim(),
      spiderX: String(vc.spx || "/").trim(),
    };
  }
  if (streamSettings.network === "ws") {
    streamSettings.wsSettings = {
      path: vc.path || "/",
      host: vc.host_hdr || sni,
    };
  } else if (streamSettings.network === "grpc") {
    streamSettings.grpcSettings = {
      serviceName: vc.path || "",
    };
  } else if (streamSettings.network === "httpupgrade") {
    streamSettings.httpupgradeSettings = {
      path: vc.path || "/",
      host: vc.host_hdr || sni,
    };
  } else if (streamSettings.network === "xhttp") {
    streamSettings.xhttpSettings = {
      path: vc.path || "/",
      host: vc.host_hdr || sni,
      mode: "auto",
    };
  } else if (streamSettings.network === "kcp") {
    streamSettings.kcpSettings = {
      seed: vc.path || "",
      header: { type: "none" },
    };
  }

  const outbounds = [];
  let outbound;
  if (proto === "vmess") {
    outbound = {
      protocol: "vmess",
      settings: {
        vnext: [{
          address: String(ep.host || "").trim(),
          port: Number(ep.port) || 443,
          users: [{
            id: uuid,
            alterId: Number(vc.alterId || 0),
            security: vc.encryption || "auto",
          }],
        }],
      },
      streamSettings,
    };
  } else if (proto === "trojan") {
    outbound = {
      protocol: "trojan",
      settings: {
        servers: [{
          address: String(ep.host || "").trim(),
          port: Number(ep.port) || 443,
          password: String(vc.password || ep.pass || ep.user || "").trim(),
        }],
      },
      streamSettings,
    };
  } else if (proto === "shadowsocks") {
    outbound = {
      protocol: "shadowsocks",
      settings: {
        servers: [{
          address: String(ep.host || "").trim(),
          port: Number(ep.port) || 8388,
          method: String(vc.method || "aes-256-gcm").trim(),
          password: String(vc.password || ep.pass || "").trim(),
        }],
      },
    };
  } else if (proto === "socks" || proto === "http") {
    const srv = {
      address: String(ep.host || "").trim(),
      port: Number(ep.port) || (proto === "socks" ? 1080 : 8080),
    };
    if (ep.user || ep.pass) {
      srv.users = [{ user: String(ep.user || ""), pass: String(ep.pass || "") }];
    }
    outbound = {
      protocol: proto,
      settings: { servers: [srv] },
    };
  } else if (proto === "wireguard") {
    const addrs = String(vc.wgAddr || "10.0.0.2/32").split(",").map((s) => s.trim()).filter(Boolean);
    outbound = {
      protocol: "wireguard",
      settings: {
        secretKey: String(vc.wgPriv || ep.pass || "").trim(),
        address: addrs.length ? addrs : ["10.0.0.2/32"],
        peers: [{
          publicKey: String(vc.wgPub || ep.user || "").trim(),
          endpoint: `${String(ep.host || "").trim()}:${Number(ep.port) || 51820}`,
          allowedIPs: ["0.0.0.0/0", "::/0"],
        }],
      },
    };
  } else if (proto === "hysteria2" || proto === "hysteria") {
    outbound = {
      protocol: "hysteria",
      settings: {
        version: 2,
        address: String(ep.host || "").trim(),
        port: Number(ep.port) || 443,
      },
      streamSettings: {
        network: "hysteria",
        hysteriaSettings: {
          version: 2,
          auth: String(vc.password || ep.pass || ep.user || "").trim(),
        },
        security: "tls",
        tlsSettings: { serverName: sni },
      },
    };
  } else {
    const userObj = { id: uuid, encryption: vc.encryption || "none" };
    if (vc.flow) userObj.flow = String(vc.flow).trim();
    outbound = {
      protocol: "vless",
      settings: {
        vnext: [{
          address: String(ep.host || "").trim(),
          port: Number(ep.port) || 443,
          users: [userObj],
        }],
      },
      streamSettings,
    };
  }

  outbound.tag = "proxy";
  if (outbound.streamSettings && ["tcp", "ws", "httpupgrade", "xhttp", "grpc"].includes(outbound.streamSettings.network)) {
    outbound.streamSettings.sockopt = {
      ...(outbound.streamSettings.sockopt || {}),
      tcpNoDelay: true,
      tcpKeepAliveInterval: 15,
    };
    if (vc.antiDpi) outbound.streamSettings.sockopt.dialerProxy = "frag";
  }
  if (vc.antiDpi && outbound.streamSettings && ["tcp", "ws", "httpupgrade", "xhttp", "grpc"].includes(outbound.streamSettings.network)) {
    outbounds.push(outbound);
    outbounds.push({
      tag: "frag",
      protocol: "freedom",
      settings: {
        fragment: { packets: "tlshello", length: "100-200", interval: "10-20" },
      },
    });
  } else {
    outbounds.push(outbound);
  }
  outbounds.push({ tag: "block", protocol: "blackhole" });

  const inbounds = [{
    listen: shareEnabled ? "0.0.0.0" : "127.0.0.1",
    port: Number(socksPort),
    protocol: "socks",
    settings: { udp: true },
    sniffing: { enabled: true, destOverride: ["http", "tls", "quic"] },
  }];
  if (shareEnabled) {
    inbounds.push({
      listen: "0.0.0.0",
      port: SHARE_HTTP_PORT,
      protocol: "http",
      settings: {},
    });
  }

  const res = {
    log: { access: "none", loglevel: "error" },
    policy: {
      levels: {
        "0": { handshake: 8, connIdle: 180, uplinkOnly: 2, downlinkOnly: 5, bufferSize: 2048 },
      },
    },
    inbounds,
    outbounds,
    routing: {
      domainStrategy: "AsIs",
      rules: [
        { type: "field", network: "udp", port: "443", outboundTag: "block" },
        { type: "field", ip: ["198.18.0.2"], port: "853", outboundTag: "block" },
        { type: "field", ip: ["240.0.0.0/4"], outboundTag: "block" },
      ],
    },
  };
  const dnsList = String(vc.dns || ep.dns || "").split(/[\s,;]+/).map((s) => s.trim()).filter(Boolean);
  if (dnsList.length) {
    res.dns = { servers: dnsList };
  }
  return res;
}

function findHevBinary() {
  const cands = [
    path.join(process.resourcesPath || "", "bin", "hev-socks5-tunnel"),
    path.join(__dirname, "bin", "hev-socks5-tunnel"),
  ];
  for (const p of cands) {
    try { if (p && fs.existsSync(p)) return p; } catch {}
  }
  return null;
}

function stopTunGlobal() {
  tunActive = false;
  try {
    fs.mkdirSync(TUN_DIR, { recursive: true });
    fs.writeFileSync(path.join(TUN_DIR, "stop"), "1");
  } catch {}
  if (tunProc) {
    try {
      if (tunProc.stdin && !tunProc.stdin.destroyed) {
        tunProc.stdin.write("stop\n");
        tunProc.stdin.end();
      }
    } catch {}
    tunProc = null;
  }
}

const FALLBACK_EDGE_IPS = {
  "firebaseremoteconfig.googleapis.com": ["172.217.116.4", "172.217.112.4", "172.217.115.4", "172.217.118.4"],
  "www.googleapis.com": ["172.217.116.4", "172.217.112.4", "172.217.115.4"],
};

function isPublicIpv4(ip) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(ip || "").trim());
  if (!m) return false;
  const a = Number(m[1]), b = Number(m[2]);
  if (a > 255 || b > 255 || Number(m[3]) > 255 || Number(m[4]) > 255) return false;
  if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
  if (a === 192 && b === 168) return false; // Hijack DNS modem (192.168.8.1 / 192.168.1.1)
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 169 && b === 254) return false;
  if (a === 100 && b >= 64 && b <= 127) return false;
  if (a === 198 && (b === 18 || b === 19)) return false; // Fake IP mapdns
  return true;
}

function resolveViaCarrierDns(hostname, timeoutMs = 1800) {
  return new Promise((resolve) => {
    let done = false;
    const finish = (arr) => {
      if (done) return;
      done = true;
      clearTimeout(tm);
      resolve(arr);
    };
    const tm = setTimeout(() => finish([]), timeoutMs);
    try {
      const r = new dns.Resolver();
      // DNS directs Orange CM + Cloudflare (contourne le dnsmasq local 192.168.8.1/1.1 du modem hors-forfait)
      r.setServers(["41.202.217.2", "102.244.123.2", "1.1.1.1"]);
      r.resolve4(hostname, (err, addrs) => {
        if (err || !Array.isArray(addrs)) return finish([]);
        finish(addrs.filter(isPublicIpv4));
      });
    } catch {
      finish([]);
    }
  });
}

async function resolveIpv4List(hosts) {
  const ips = new Set();
  for (const h of hosts) {
    if (!h) continue;
    const s = String(h).trim();
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(s)) {
      if (isPublicIpv4(s)) ips.add(s);
      continue;
    }
    let resolvedAny = false;
    try {
      const res = await Promise.race([
        dns.promises.lookup(s, { family: 4, all: true }),
        new Promise((_, rej) => setTimeout(() => rej(new Error("dns-timeout")), 900)),
      ]);
      for (const r of res) {
        if (r && r.address && isPublicIpv4(r.address)) {
          ips.add(r.address);
          resolvedAny = true;
        }
      }
    } catch {}
    if (!resolvedAny && FALLBACK_EDGE_IPS[s.toLowerCase()]) {
      for (const fip of FALLBACK_EDGE_IPS[s.toLowerCase()]) ips.add(fip);
      resolvedAny = true;
    }
    if (!resolvedAny) {
      const cAddrs = await resolveViaCarrierDns(s, 1200);
      for (const cip of cAddrs) {
        ips.add(cip);
        resolvedAny = true;
      }
    }
  }
  return [...ips];
}

const TUN_BIN_SYS = "/usr/local/bin/devs-vpn-tun";
const HEV_BIN_SYS = "/usr/local/bin/hev-socks5-tunnel";
const POLKIT_POLICY_SYS = "/usr/share/polkit-1/actions/com.devsdylan.devsvpn.tun.policy";
const POLKIT_RULE_SYS = "/etc/polkit-1/rules.d/49-devs-vpn-tun.rules";

function isTunHelperInstalled() {
  try {
    if (!fs.existsSync(TUN_BIN_SYS) || !fs.existsSync(HEV_BIN_SYS) || !fs.existsSync(POLKIT_POLICY_SYS)) {
      return false;
    }
    const content = fs.readFileSync(TUN_BIN_SYS, "utf8");
    return content.includes("DEVS_VPN_TUN_V4");
  } catch {
    return false;
  }
}

function isTunHelperV2() {
  try {
    const c = fs.readFileSync(TUN_BIN_SYS, "utf8");
    return c.includes("DEVS_VPN_TUN_V4") || c.includes("DEVS_VPN_TUN_V3") || c.includes("DEVS_VPN_TUN_V2");
  } catch { return false; }
}

async function ensureTunHelperInstalled(srcBin) {
  if (isTunHelperInstalled()) return true;
  fs.mkdirSync(TUN_DIR, { recursive: true, mode: 0o755 });
  const installSh = path.join(TUN_DIR, "install-tun.sh");
  const helperScript = `#!/bin/bash
# DEVS_VPN_TUN_V4
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
set -u
TUN_DIR="\${1:-}"
if [ -z "$TUN_DIR" ] || [ ! -d "$TUN_DIR" ]; then exit 1; fi
DEV="devsvpn0"
STOP_FILE="$TUN_DIR/stop"
YML_FILE="$TUN_DIR/hev.yml"
BYPASS_FILE="$TUN_DIR/bypass.ips"
RESOLV_BAK="$TUN_DIR/resolv.conf.bak"
RESOLV_LINK="$TUN_DIR/resolv.conf.link"
USED_RESOLV_FALLBACK=0
HEV_PID=""

if [ ! -f "$YML_FILE" ]; then exit 1; fi

modprobe tun 2>/dev/null || true
pkill -9 -x hev-socks5-tunnel 2>/dev/null || true

# Nettoyer un éventuel ancien devsvpn0 AVANT de détecter l'interface active (Ethernet, Wi-Fi, USB, PPP, etc.)
ip route del 0.0.0.0/1 dev "$DEV" 2>/dev/null || true
ip route del 128.0.0.0/1 dev "$DEV" 2>/dev/null || true
ip -6 route del ::/1 dev "$DEV" 2>/dev/null || true
ip -6 route del 8000::/1 dev "$DEV" 2>/dev/null || true
ip link set dev "$DEV" down 2>/dev/null || true
ip link del "$DEV" 2>/dev/null || true

BYPASS_IPS=""
if [ -f "$BYPASS_FILE" ]; then
  while IFS= read -r ip; do
    if printf '%s' "$ip" | grep -Eq '^[0-9]{1,3}(\\.[0-9]{1,3}){3}$'; then
      BYPASS_IPS="$BYPASS_IPS $ip"
    fi
  done < "$BYPASS_FILE"
fi

ROUTE_LINE=$(ip -4 route get 1.1.1.1 2>/dev/null | head -n1)
if [ -z "$ROUTE_LINE" ] || printf '%s' "$ROUTE_LINE" | grep -q "dev $DEV"; then
  ROUTE_LINE=$(ip -4 route show default 2>/dev/null | grep -v "dev $DEV" | head -n1)
fi
GW=$(printf '%s' "$ROUTE_LINE" | sed -n 's/.* via \\([^ ]*\\).*/\\1/p')
IFACE=$(printf '%s' "$ROUTE_LINE" | sed -n 's/.* dev \\([^ ]*\\).*/\\1/p')

cleanup() {
  [ -n "$HEV_PID" ] && kill "$HEV_PID" 2>/dev/null || true
  pkill -9 -x hev-socks5-tunnel 2>/dev/null || true
  ip route del 0.0.0.0/1 dev "$DEV" 2>/dev/null || true
  ip route del 128.0.0.0/1 dev "$DEV" 2>/dev/null || true
  ip -6 route del ::/1 dev "$DEV" 2>/dev/null || true
  ip -6 route del 8000::/1 dev "$DEV" 2>/dev/null || true
  for ip in $BYPASS_IPS; do
    ip route del "$ip/32" 2>/dev/null || true
  done
  if [ "$USED_RESOLV_FALLBACK" -eq 1 ]; then
    if [ -f "$RESOLV_LINK" ]; then
      TARGET_L=$(cat "$RESOLV_LINK" 2>/dev/null || true)
      [ -n "$TARGET_L" ] && ln -sfn "$TARGET_L" /etc/resolv.conf 2>/dev/null || true
      rm -f "$RESOLV_LINK" 2>/dev/null || true
    elif [ -f "$RESOLV_BAK" ]; then
      cp -f "$RESOLV_BAK" /etc/resolv.conf 2>/dev/null || true
    fi
    rm -f "$RESOLV_BAK" 2>/dev/null || true
  fi
  if command -v resolvectl >/dev/null 2>&1; then
    resolvectl revert "$DEV" 2>/dev/null || true
    resolvectl flush-caches 2>/dev/null || true
  fi
  ip link set dev "$DEV" down 2>/dev/null || true
  ip link del "$DEV" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

ip tuntap add mode tun dev "$DEV" || exit 1
ip addr add 198.18.0.1/24 dev "$DEV" || exit 1
ip -6 addr add fd00:10:8::2/126 dev "$DEV" 2>/dev/null || true
ip link set dev "$DEV" mtu 8500 up || exit 1
sysctl -w "net.ipv4.conf.$DEV.rp_filter=0" >/dev/null 2>&1 || true

if [ -n "$IFACE" ]; then
  for ip in $BYPASS_IPS; do
    if [ -n "$GW" ]; then
      ip route replace "$ip/32" via "$GW" dev "$IFACE" 2>/dev/null || true
    else
      ip route replace "$ip/32" dev "$IFACE" 2>/dev/null || true
    fi
  done
fi

/usr/local/bin/hev-socks5-tunnel "$YML_FILE" >/dev/null 2>&1 &
HEV_PID=$!
sleep 0.25
if ! kill -0 "$HEV_PID" 2>/dev/null; then
  exit 2
fi

ip route replace 0.0.0.0/1 dev "$DEV" || exit 3
ip route replace 128.0.0.0/1 dev "$DEV" || exit 3
ip -6 route replace ::/1 dev "$DEV" 2>/dev/null || true
ip -6 route replace 8000::/1 dev "$DEV" 2>/dev/null || true

DNS_OK=0
if command -v resolvectl >/dev/null 2>&1 && resolvectl status >/dev/null 2>&1; then
  if resolvectl dns "$DEV" 198.18.0.2 2>/dev/null && resolvectl domain "$DEV" '~.' 2>/dev/null; then
    resolvectl default-route "$DEV" true 2>/dev/null || true
    resolvectl flush-caches 2>/dev/null || true
    DNS_OK=1
  fi
fi
if [ "$DNS_OK" -eq 0 ]; then
  if [ -L /etc/resolv.conf ]; then
    readlink /etc/resolv.conf > "$RESOLV_LINK" 2>/dev/null || true
    rm -f /etc/resolv.conf 2>/dev/null || true
  elif [ -f /etc/resolv.conf ]; then
    cp -f /etc/resolv.conf "$RESOLV_BAK" 2>/dev/null || true
  fi
  printf 'nameserver 198.18.0.2\\nnameserver 1.1.1.1\\n' > /etc/resolv.conf 2>/dev/null && USED_RESOLV_FALLBACK=1 || true
fi

echo "TUN_READY"
while [ ! -f "$STOP_FILE" ] && kill -0 "$HEV_PID" 2>/dev/null; do
  read -r -t 1 _
  rc=$?
  if [ "$rc" -eq 0 ] || [ "$rc" -eq 1 ]; then
    break
  fi
done
`;

  const policyXml = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE policyconfig PUBLIC
 "-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/PolicyKit/1/policyconfig.dtd">
<policyconfig>
  <action id="com.devsdylan.devsvpn.tun">
    <description>Devs-Vpn Global TUN Tunnel</description>
    <message>Autoriser Devs-Vpn a activer le tunnel VPN Global</message>
    <defaults>
      <allow_any>auth_admin</allow_any>
      <allow_inactive>auth_admin</allow_inactive>
      <allow_active>yes</allow_active>
    </defaults>
    <annotate key="org.freedesktop.policykit.exec.path">${TUN_BIN_SYS}</annotate>
    <annotate key="org.freedesktop.policykit.exec.allow_gui">true</annotate>
  </action>
</policyconfig>
`;

  const polkitRule = `polkit.addRule(function(action, subject) {
    if (action.id == "com.devsdylan.devsvpn.tun" && subject.local && subject.active) {
        return polkit.Result.YES;
    }
});
`;

  const binTmp = path.join(TUN_DIR, "hev-socks5-tunnel");
  const helperTmp = path.join(TUN_DIR, "devs-vpn-tun.sh");
  const policyTmp = path.join(TUN_DIR, "com.devsdylan.devsvpn.tun.policy");
  const ruleTmp = path.join(TUN_DIR, "49-devs-vpn-tun.rules");
  fs.copyFileSync(srcBin, binTmp);
  fs.chmodSync(binTmp, 0o755);
  fs.writeFileSync(helperTmp, helperScript, { mode: 0o755 });
  fs.writeFileSync(policyTmp, policyXml, { mode: 0o644 });
  fs.writeFileSync(ruleTmp, polkitRule, { mode: 0o644 });

  const installer = `#!/bin/bash
set -e
install -o root -g root -m 0755 "${binTmp}" "${HEV_BIN_SYS}"
install -o root -g root -m 0755 "${helperTmp}" "${TUN_BIN_SYS}"
install -o root -g root -m 0644 "${policyTmp}" "${POLKIT_POLICY_SYS}"
mkdir -p /etc/polkit-1/rules.d
install -o root -g root -m 0644 "${ruleTmp}" "${POLKIT_RULE_SYS}"
`;
  fs.writeFileSync(installSh, installer, { mode: 0o755 });
  logUI("Configuration unique du mode VPN Global (mot de passe demandé une seule fois)...", "info");

  return await new Promise((resolve) => {
    const p = spawn("pkexec", ["/bin/bash", installSh], { stdio: ["ignore", "pipe", "pipe"] });
    let errTxt = "";
    p.stderr.on("data", (d) => { errTxt += d.toString(); });
    p.on("exit", (code) => {
      const ok = code === 0 && isTunHelperInstalled();
      if (!ok && errTxt.trim()) logUI(`Erreur config TUN : ${errTxt.trim().split("\n")[0]}`, "warn");
      resolve(ok);
    });
    p.on("error", (e) => { logUI(`Erreur pkexec : ${e.message}`, "warn"); resolve(false); });
  });
}

async function startTunGlobal(bypassHosts) {
  stopTunGlobal();
  const srcBin = findHevBinary();
  if (!srcBin) return false;
  const okInstall = await ensureTunHelperInstalled(srcBin);
  if (!okInstall) return false;

  const bypassIps = await resolveIpv4List(bypassHosts);
  fs.mkdirSync(TUN_DIR, { recursive: true, mode: 0o755 });
  const ymlDst = path.join(TUN_DIR, "hev.yml");
  const bypassDst = path.join(TUN_DIR, "bypass.ips");
  const stopFile = path.join(TUN_DIR, "stop");
  try { fs.unlinkSync(stopFile); } catch {}

  const hasV2 = isTunHelperV2();
  const yml = [
    "tunnel:",
    "  name: devsvpn0",
    `  mtu: ${hasV2 ? 8500 : 1500}`,
    "  ipv4: 198.18.0.1",
    ...(hasV2 ? ["  ipv6: 'fd00:10:8::2'"] : []),
    "socks5:",
    `  port: ${SOCKS_PORT}`,
    "  address: 127.0.0.1",
    "  udp: 'udp'",
    "  pipeline: true",
    "mapdns:",
    "  address: 198.18.0.2",
    "  port: 53",
    "  network: 198.19.0.0",
    "  netmask: 255.255.0.0",
    "  cache-size: 10000",
    "misc:",
    "  task-stack-size: 81920",
    "  tcp-buffer-size: 524288",
    "  connect-timeout: 6000",
    "  read-write-timeout: 180000",
    "  log-level: error",
    "",
  ].join("\n");
  fs.writeFileSync(ymlDst, yml, { mode: 0o644 });
  fs.writeFileSync(
    bypassDst,
    bypassIps.filter((x) => /^\d{1,3}(\.\d{1,3}){3}$/.test(x)).join("\n") + "\n",
    { mode: 0o644 }
  );

  return await new Promise((resolve) => {
    let settled = false;
    const finish = (ok) => {
      if (!settled) {
        settled = true;
        tunActive = ok;
        resolve(ok);
      }
    };
    const p = spawn("pkexec", [TUN_BIN_SYS, TUN_DIR], {
      stdio: ["pipe", "pipe", "pipe"],
    });
    tunProc = p;
    let tunErr = "";
    p.stderr.on("data", (d) => { tunErr += d.toString(); });
    const timer = setTimeout(() => finish(false), 30000);
    p.stdout.on("data", (d) => {
      if (d.toString().includes("TUN_READY")) {
        clearTimeout(timer);
        finish(true);
      }
    });
    p.on("error", (e) => { clearTimeout(timer); logUI(`Erreur TUN : ${e.message}`, "warn"); finish(false); });
    p.on("exit", (code) => {
      clearTimeout(timer);
      if (tunProc === p) tunProc = null;
      if (!settled && (code !== 0 || tunErr.trim())) {
        logUI(`TUN arrêté (code ${code}${tunErr.trim() ? ": " + tunErr.trim().split("\n")[0] : ""})`, "warn");
      }
      tunActive = false;
      finish(false);
    });
  });
}

function cleanupTunnel(isManual = false) {
  if (isManual) {
    manualDisconnect = true;
    if (reconnectTimer) { clearTimeout(reconnectTimer); reconnectTimer = null; }
  }
  stopTunGlobal();
  if (sshProc) {
    try { sshProc.kill("SIGTERM"); } catch {}
    sshProc = null;
  }
  if (relayServer) {
    try { relayServer.close(); } catch {}
    relayServer = null;
  }
  if (askpassPath) {
    try {
      const sz = fs.statSync(askpassPath).size;
      fs.writeFileSync(askpassPath, Buffer.alloc(sz, 0));
      fs.unlinkSync(askpassPath);
    } catch {}
    askpassPath = null;
  }
  setGnomeProxy(false);
  isConnected = false;
  connectedAt = null;
  activeCid = null;
  rxBytes = 0;
  txBytes = 0;
  lastRx = 0;
  lastTx = 0;
  reportedBytes = 0;
  tunBaseRx = 0;
  tunBaseTx = 0;
  procBaseR = 0;
  procBaseW = 0;
  histRx = [];
  histTx = [];
  sendToUI("tunnel-state", { connected: false, socksPort: SOCKS_PORT });
}

function formatPayload(tpl, host, port, sni) {
  return (tpl || "")
    .replace(/\[crlf\]/gi, "\r\n")
    .replace(/\[lf\]/gi, "\n")
    .replace(/\[cr\]/gi, "\r")
    .replace(/\[host_port\]/gi, `${host}:${port}`)
    .replace(/\[host\]/gi, host)
    .replace(/\[sni\]/gi, sni || host)
    .replace(/\[ua\]/gi, "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36");
}

function startRelay(cfg, setGlobal = true) {
  return new Promise((resolve, reject) => {
    const portNum = Number(cfg.port);
    if (!cfg.host || !Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      return reject(new Error("Hôte ou port invalide"));
    }
    const useTls = cfg.mode !== "tcp" && (portNum === 443 || portNum === 8443) && Boolean(cfg.sni);
    const server = net.createServer({ highWaterMark: SOCKET_HWM }, (clientSock) => {
      clientSock.pause();
      const opts = { host: cfg.host, port: portNum, highWaterMark: SOCKET_HWM };
      const remote = useTls
        ? tls.connect({ ...opts, servername: cfg.sni, rejectUnauthorized: false })
        : net.connect(opts);

      let handshaked = !cfg.payload;
      let headerBuf = Buffer.alloc(0);
      const hsTimer = setTimeout(() => {
        if (!handshaked) {
          logUI(`Timeout relais (${HANDSHAKE_TIMEOUT_MS / 1000}s) : serveur injoignable`, "err");
          remote.destroy();
          clientSock.destroy();
        }
      }, HANDSHAKE_TIMEOUT_MS);

      const finishHandshake = (extra) => {
        clearTimeout(hsTimer);
        handshaked = true;
        headerBuf = null;
        if (extra && extra.length) clientSock.write(extra);
        clientSock.on("data", (buf) => { txBytes += buf.length; });
        remote.on("data", (buf) => { rxBytes += buf.length; });
        pipeline(clientSock, remote, () => { remote.destroy(); });
        pipeline(remote, clientSock, () => { clientSock.destroy(); });
        clientSock.resume();
      };

      remote.on("connect", () => {
        if (typeof remote.setNoDelay === "function") remote.setNoDelay(true);
        if (!cfg.payload) {
          finishHandshake(null);
          return;
        }
        const reqStr = formatPayload(cfg.payload, cfg.host, portNum, cfg.sni);
        const parts = reqStr.split(/(\[(?:delay_)?split\])/i);
        let idx = 0;
        const sendNext = () => {
          if (remote.destroyed || idx >= parts.length) return;
          const part = parts[idx++];
          if (/^\[delay_split\]$/i.test(part)) {
            setTimeout(sendNext, 150);
          } else if (/^\[split\]$/i.test(part)) {
            setTimeout(sendNext, 30);
          } else {
            if (part) remote.write(part);
            sendNext();
          }
        };
        sendNext();

        const onHsData = (chunk) => {
          headerBuf = Buffer.concat([headerBuf, chunk]);
          if (headerBuf.length > MAX_HEADER_BYTES) {
            remote.removeListener("data", onHsData);
            clearTimeout(hsTimer);
            headerBuf.fill(0);
            remote.destroy();
            clientSock.destroy();
            return;
          }
          const sshIdx = headerBuf.indexOf("SSH-");
          if (sshIdx !== -1) {
            remote.removeListener("data", onHsData);
            const pre = headerBuf.subarray(0, sshIdx).toString("utf8");
            const lines = pre.split(/\r?\n/).filter((l) => l.startsWith("HTTP/"));
            if (lines.length) logUI(`Réponse proxy : ${lines[lines.length - 1]}`, "ok");
            finishHandshake(headerBuf.subarray(sshIdx));
            return;
          }
          const str = headerBuf.toString("utf8");
          const endOk = str.match(/HTTP\/1\.[01]\s+(?:101|200)[^\r\n]*[\s\S]*?\r\n\r\n/i);
          if (endOk) {
            remote.removeListener("data", onHsData);
            const matchEnd = Buffer.byteLength(str.slice(0, endOk.index + endOk[0].length), "utf8");
            logUI(`Réponse proxy : ${endOk[0].split(/\r?\n/)[0]}`, "ok");
            finishHandshake(headerBuf.subarray(matchEnd));
          }
        };
        remote.on("data", onHsData);
        remote.once("close", () => {
          if (!handshaked && headerBuf && headerBuf.length) {
            const first = headerBuf.toString("utf8").split(/\r?\n/).find((l) => l.trim());
            if (first && !manualDisconnect) logUI(`Connexion fermée (${first})`, "warn");
          }
        });
      });

      clientSock.setNoDelay(true);
      clientSock.setKeepAlive(true, 5000);
      remote.setNoDelay(true);
      remote.setKeepAlive(true, 5000);

      remote.on("error", (e) => {
        clearTimeout(hsTimer);
        if (!manualDisconnect) logUI(`Erreur relais : ${e.message}`, isConnected ? "warn" : "err");
        clientSock.destroy();
      });
      clientSock.on("error", () => {
        clearTimeout(hsTimer);
        remote.destroy();
      });
    });
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const port = server.address().port;
      if (setGlobal) {
        relayServer = server;
        resolve(port);
      } else {
        resolve({ port, close: () => { try { server.close(); } catch {} } });
      }
    });
  });
}

let preferBackup = false;
let activeIsBackup = false;

async function connectConfig(cid) {
  if (isConnecting) return;
  isConnecting = true;
  manualDisconnect = false;
  if (reconnectTimer) { clearTimeout(reconnectTimer); reconnectTimer = null; }
  try {
    await connectConfigInner(cid);
  } catch (e) {
    const msg = String(e && e.message ? e.message : e);
    const isAuth = /introuvable|expir|révoqu|épuis/i.test(msg);
    if (!manualDisconnect && autoReconnectEnabled && !isAuth && reconnectAttempts < 20) {
      preferBackup = !activeIsBackup;
      const delayMs = Math.min(10000, 1000 * Math.pow(2, Math.min(reconnectAttempts, 3)));
      reconnectAttempts++;
      logUI(`${msg} — nouvel essai (${reconnectAttempts}/20) dans ${Math.round(delayMs / 1000)}s...`, "warn");
      reconnectTimer = setTimeout(() => { connectConfig(cid).catch(() => {}); }, delayMs);
    } else {
      reconnectAttempts = 0;
      throw e;
    }
  } finally {
    isConnecting = false;
  }
}

function scanActiveNetwork() {
  const ipBin = ["/usr/sbin/ip", "/sbin/ip", "ip"].find((p) => p === "ip" || fs.existsSync(p)) || "ip";
  const labelIface = (iface) => {
    if (/^(wl|wlan)/i.test(iface)) return "Wi-Fi";
    if (/^(enx|usb|rndis)/i.test(iface)) return "Partage USB / Modem";
    if (/^(eth|enp|ens|eno|em)/i.test(iface)) return "Ethernet";
    if (/^(wwan|ppp|rmnet|cdc|wwp)/i.test(iface)) return "Cellulaire / Modem 4G";
    if (/^bnep/i.test(iface)) return "Bluetooth";
    return "Réseau";
  };
  try {
    const out = execFileSync(ipBin, ["-4", "route", "get", "1.1.1.1"], { encoding: "utf8", timeout: 2500 }).trim();
    const devM = out.match(/\bdev\s+(\S+)/);
    const srcM = out.match(/\bsrc\s+(\S+)/);
    const viaM = out.match(/\bvia\s+(\S+)/);
    const iface = devM ? devM[1] : "";
    const ip = srcM ? srcM[1] : "—";
    const gw = viaM ? viaM[1] : "direct";
    if (!iface) throw new Error("no-route");
    return `${labelIface(iface)} (${iface}) · IP ${ip} · Passerelle ${gw}`;
  } catch {
    const ifs = os.networkInterfaces();
    for (const [name, addrs] of Object.entries(ifs)) {
      if (name === "lo" || /^(devsvpn|tun|tap|wg|docker|br-|veth|virbr)/i.test(name)) continue;
      for (const a of addrs || []) {
        if ((a.family === "IPv4" || a.family === 4) && !a.internal) {
          return `${labelIface(name)} (${name}) · IP ${a.address}`;
        }
      }
    }
    throw new Error("Aucun réseau actif détecté (Ethernet, Wi-Fi, USB ou Modem déconnecté)");
  }
}

function epKey(ep) {
  const vc = (ep && ep.vless) || {};
  const hh = vc.host_hdr ? String(vc.host_hdr).trim().toLowerCase() : "";
  const pth = vc.path ? String(vc.path).trim() : "";
  const sni = (ep && ep.sni) ? String(ep.sni).trim().toLowerCase() : "";
  return `${ep.protocol || "ssh"}:${ep.host || ""}:${Number(ep.port) || 22}:${ep.user || ""}:${hh}:${pth}:${sni}`;
}

async function probeWsTlsFast(ep, timeoutMs = 4500) {
  const vc = (ep && ep.vless) || {};
  const netType = String(vc.transport || "tcp").toLowerCase();
  const secType = String(vc.security || (Number(ep.port) === 443 ? "tls" : "none")).toLowerCase();
  if (netType !== "ws" && netType !== "httpupgrade") return null;
  if (secType !== "tls" && secType !== "none") return null;
  const host = String((ep && ep.host) || "").trim();
  if (!host) return null;
  const resolvedIps = await resolveIpv4List([host]);
  const dialHost = (resolvedIps && resolvedIps.length) ? resolvedIps[0] : host;
  return new Promise((resolve) => {
    const port = Number(ep.port) || 443;
    const sni = String(ep.sni || host).trim();
    const hostHdr = String(vc.host_hdr || sni).trim();
    const wsPath = String(vc.path || "/").trim() || "/";
    const t0 = Date.now();
    let settled = false;
    let sock = null;
    const done = (val) => {
      if (settled) return;
      settled = true;
      clearTimeout(tm);
      try { if (sock) sock.destroy(); } catch {}
      resolve(val);
    };
    const tm = setTimeout(() => done(null), timeoutMs);
    const sendUpgrade = () => {
      try {
        const wsKey = crypto.randomBytes(16).toString("base64");
        sock.write(
          `GET ${wsPath} HTTP/1.1\r\nHost: ${hostHdr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ${wsKey}\r\nSec-WebSocket-Version: 13\r\n\r\n`
        );
      } catch {
        done(null);
      }
    };
    try {
      sock = secType === "tls"
        ? tls.connect({ host: dialHost, port, servername: sni, rejectUnauthorized: false, ALPNProtocols: ["http/1.1"] }, sendUpgrade)
        : net.connect({ host: dialHost, port }, sendUpgrade);
      sock.setNoDelay(true);
      sock.once("data", (chunk) => {
        const head = chunk.toString("latin1", 0, Math.min(chunk.length, 256));
        done(head.includes(" 101 ") ? (Date.now() - t0) : null);
      });
      sock.once("error", () => done(null));
      sock.once("close", () => done(null));
    } catch {
      done(null);
    }
  });
}

async function probeOneEndpoint(ep, probePort) {
  const t0 = Date.now();
  let tmpRelay = null;
  let tmpSsh = null;
  let askpassPath = null;
  let xrayCfgPath = null;
  try {
    if (isXrayProto(ep.protocol)) {
      const fastMs = await probeWsTlsFast(ep, 4500);
      if (fastMs !== null) return { ep, ms: fastMs };
      const trFast = String((ep.vless && ep.vless.transport) || "tcp").toLowerCase();
      if (trFast === "ws" || trFast === "httpupgrade") return null;
      const xrayBin = findXrayBinary();
      if (!xrayBin) return null;
      let probeEp = ep;
      if (ep.host && !/^\d{1,3}(\.\d{1,3}){3}$/.test(String(ep.host).trim())) {
        const ips = await resolveIpv4List([ep.host]);
        if (ips && ips.length) {
          const origHost = String(ep.host).trim();
          const vcOrig = (ep.vless && typeof ep.vless === "object") ? ep.vless : {};
          probeEp = {
            ...ep,
            host: ips[0],
            sni: (ep.sni || origHost).trim(),
            vless: {
              ...vcOrig,
              host_hdr: (vcOrig.host_hdr || ep.sni || origHost).trim(),
              verifyCertName: (vcOrig.verifyCertName || ((ep.sni && ep.sni.trim().toLowerCase() !== origHost.toLowerCase()) ? origHost : "")).trim(),
            },
          };
        }
      }
      xrayCfgPath = path.join(os.tmpdir(), `dvp-xray-${process.pid}-${probePort}.json`);
      fs.writeFileSync(xrayCfgPath, JSON.stringify(buildXrayConfig(probeEp, probePort)), { mode: 0o600 });
      await new Promise((resolve, reject) => {
        if (ep.protocol === "openvpn") {
          let done = false;
          const deadline = Date.now() + 25000;
          const checkOvpn = () => {
            if (done || sshProc !== curProc || curProc.exitCode !== null) {
              if (!done) { done = true; reject(new Error("OpenVPN arrêté")); }
              return;
            }
            if (Date.now() > deadline) { done = true; reject(new Error("Délai OpenVPN dépassé")); return; }
            setTimeout(checkOvpn, 400);
          };
          curProc.stdout.on("data", (d) => {
            if (!done && /Initialization Sequence Completed/i.test(d.toString())) { done = true; resolve(); }
          });
          setTimeout(checkOvpn, 400);
          return;
        }
        let done = false;
        const deadline = Date.now() + 10000;
        tmpSsh = spawn(xrayBin, ["run", "-c", xrayCfgPath], {
          env: { ...process.env, GOGC: "40", GOMEMLIMIT: "48MiB", GODEBUG: "tlsmlkem=0" },
          stdio: ["ignore", "pipe", "pipe"],
        });
        tmpSsh.on("exit", () => { if (!done) { done = true; reject(new Error("exit")); } });
        tmpSsh.on("error", (e) => { if (!done) { done = true; reject(e); } });
        const check = () => {
          if (done || manualDisconnect) { if (!done) { done = true; reject(new Error("abort")); } return; }
          const s = net.connect({ host: "127.0.0.1", port: probePort }, () => {
            s.destroy();
            if (!done) { done = true; resolve(); }
          });
          s.on("error", () => {
            s.destroy();
            if (Date.now() > deadline) {
              if (!done) { done = true; reject(new Error("timeout")); }
            } else {
              setTimeout(check, 200);
            }
          });
        };
        setTimeout(check, 250);
      });
      const remoteOk = await probeSocksInternet(probePort, 7000);
      if (!remoteOk) return null;
      return { ep, ms: Date.now() - t0 };
    }
    let targetHost = ep.host;
    let targetPort = Number(ep.port) || 22;
    if (ep.payload || ep.sni || ep.mode === "tcp") {
      tmpRelay = await startRelay(ep, false);
      targetPort = tmpRelay.port;
      targetHost = "127.0.0.1";
    }
    askpassPath = path.join(os.tmpdir(), `dvp-probe-${process.pid}-${probePort}.sh`);
    fs.writeFileSync(askpassPath, `#!/bin/sh\nprintf '%s\\n' ${JSON.stringify(ep.pass || "")}\n`, { mode: 0o700 });
    const args = [
      "-o", "StrictHostKeyChecking=no",
      "-o", "UserKnownHostsFile=/dev/null",
      "-o", "ExitOnForwardFailure=yes",
      "-o", "LogLevel=ERROR",
      "-o", "Compression=no",
      "-o", "ConnectTimeout=8",
      "-N", "-D", `127.0.0.1:${probePort}`,
      "-p", String(targetPort),
      `${ep.user}@${targetHost}`,
    ];
    await new Promise((resolve, reject) => {
      let done = false;
      const deadline = Date.now() + 10000;
      const sshBin = findSshBinary();
      if (!sshBin) { reject(new Error("openssh-client absent")); return; }
      tmpSsh = spawn(sshBin, args, {
        env: { ...process.env, DISPLAY: "dummy:0", SSH_ASKPASS: askpassPath, SSH_ASKPASS_REQUIRE: "force" },
        stdio: ["ignore", "pipe", "pipe"],
      });
      tmpSsh.on("exit", () => { if (!done) { done = true; reject(new Error("exit")); } });
      tmpSsh.on("error", (e) => { if (!done) { done = true; reject(e); } });
      const check = () => {
        if (done || manualDisconnect) { if (!done) { done = true; reject(new Error("abort")); } return; }
        const s = net.connect({ host: "127.0.0.1", port: probePort }, () => {
          s.destroy();
          if (!done) { done = true; resolve(); }
        });
        s.on("error", () => {
          s.destroy();
          if (Date.now() > deadline) {
            if (!done) { done = true; reject(new Error("timeout")); }
          } else {
            setTimeout(check, 200);
          }
        });
      };
      setTimeout(check, 250);
    });
    return { ep, ms: Date.now() - t0 };
  } catch {
    return null;
  } finally {
    if (tmpSsh) { try { tmpSsh.kill("SIGTERM"); } catch {} }
    if (tmpRelay) { try { tmpRelay.close(); } catch {} }
    if (askpassPath) { try { fs.unlinkSync(askpassPath); } catch {} }
    if (xrayCfgPath) { try { fs.unlinkSync(xrayCfgPath); } catch {} }
  }
}

async function rankAllEndpoints(endpoints) {
  if (!endpoints.length || manualDisconnect) return [];
  const goBin = findGoCoreBin();
  if (goBin) {
    logUI(`⚡ Moteur Go : scan parallèle de ${endpoints.length} serveur(s)...`, "info");
    const ranked = await goProbeRoutes(endpoints);
    if (Array.isArray(ranked) && ranked.length > 0) {
      const seen = new Set();
      const ordered = [];
      for (const r of ranked) {
        if (r && typeof r.id === "number" && endpoints[r.id] && !seen.has(r.id)) {
          seen.add(r.id);
          ordered.push(endpoints[r.id].ep);
        }
      }
      // Append any SSH endpoints after ranked Xray routes
      for (const item of endpoints) {
        const proto = String((item.ep && item.ep.protocol) || "ssh").toLowerCase();
        if (!["vless", "vmess", "trojan", "shadowsocks"].includes(proto)) {
          ordered.push(item.ep);
        }
      }
      if (ordered.length > 0) {
        logUI(`⚡ Moteur Go : ${ordered.length}/${endpoints.length} serveur(s) prêt(s) (meilleure : ${ranked[0].ms} ms)`, "ok");
        return ordered;
      }
    }
  }
  logUI(`🔍 Test de tous les serveurs (${endpoints.length})...`, "info");
  const res = await Promise.all(endpoints.map(({ ep }, i) => probeOneEndpoint(ep, 10820 + i)));
  const passed = res.filter(Boolean).sort((a, b) => a.ms - b.ms).map((x) => x.ep);
  logUI(`📊 Classement : ${passed.length}/${endpoints.length} serveur(s) actif(s)`, passed.length ? "ok" : "warn");
  return passed;
}

async function connectConfigInner(cid) {
  cleanupTunnel(false);
  scanActiveNetwork();
  const store = loadStore();
  const entry = store.configs.find((c) => String(c.cid) === String(cid));
  if (!entry) throw new Error("Configuration introuvable");
  if (["revoque", "srvdel", "deleted"].includes(entry.state)) throw new Error("Configuration révoquée ou supprimée");
  if (entry.state === "quota") throw new Error("Quota épuisé pour cette configuration");
  const cfg = decryptBlob(entry.blob);
  if (cfg.exp && cfg.exp > 0 && Math.floor(Date.now() / 1000) > Number(cfg.exp)) {
    throw new Error("Configuration expirée");
  }
  const gbLim = Number(entry.gb || cfg.gb || 0);
  if (gbLim > 0 && Number(entry.used || 0) >= gbLim * 1073741824) {
    throw new Error("Quota épuisé pour cette configuration");
  }

  logUI("Connexion en cours...");
  const endpoints = [];
  if (Array.isArray(cfg.servers) && cfg.servers.length) {
    cfg.servers.forEach((ep, i) => {
      if (ep && ep.host) endpoints.push({ isBackup: i > 0, ep });
    });
  } else {
    endpoints.push({ isBackup: false, ep: cfg });
    if (cfg.backup && cfg.backup.host) {
      endpoints.push({ isBackup: true, ep: cfg.backup });
    }
  }
function detectCarrier() {
  try {
    let info = Object.keys(os.networkInterfaces()).join(" ");
    try {
      info += " " + execFileSync("nmcli", ["-t", "-f", "NAME,DEVICE", "con", "show", "--active"], { timeout: 1000, encoding: "utf8" });
    } catch {}
    const low = info.toLowerCase();
    if (low.includes("orange")) return "orange";
    if (/\bmtn\b/.test(low) || low.includes("momo")) return "mtn";
    if (low.includes("camtel")) return "camtel";
  } catch {}
  return "all";
}

  const eng = engineMode;
  let engEps = endpoints;
  if (eng === "ssh" || eng === "vless") {
    engEps = endpoints.filter(({ ep }) => eng === "vless" ? isXrayProto(ep.protocol) : !isXrayProto(ep.protocol));
    if (!engEps.length) throw new Error(eng === "vless" ? "Aucun serveur Xray-core (V2Ray/VLESS) disponible" : "Aucun serveur SSH disponible");
    logUI(`⚙️ Moteur : ${eng === "vless" ? "Xray-core" : "SSH"} (${engEps.length} serveur(s))`, "info");
  }
  const detectedCarrier = detectCarrier();
  let poolEps = engEps;
  if (detectedCarrier !== "all") {
    const matched = engEps.filter(({ ep }) => {
      const c = String(ep.carrier || "all").toLowerCase();
      return c === detectedCarrier || c === "all" || !c;
    });
    if (matched.length) {
      logUI(`📡 Opérateur détecté : ${detectedCarrier.toUpperCase()} (${matched.length} serveur(s))`, "info");
      poolEps = matched;
    }
  }
  let activeEps = [];
  if (Array.isArray(entry.rankedEps) && entry.rankedEps.length) {
    const byKey = new Map(poolEps.map(({ ep }) => [epKey(ep), ep]));
    for (const k of entry.rankedEps) {
      const found = byKey.get(k);
      if (found) activeEps.push({ isBackup: activeEps.length > 0, ep: found });
    }
  }
  if (!activeEps.length && poolEps.length > 1) {
    const ranked = await rankAllEndpoints(poolEps);
    if (manualDisconnect) throw new Error("Connexion annulée");
    if (ranked.length) {
      entry.rankedEps = ranked.map(epKey);
      saveStore(store);
      activeEps = ranked.map((ep, i) => ({ isBackup: i > 0, ep }));
    }
  }
  if (!activeEps.length) activeEps = poolEps.slice();
  if (preferBackup && activeEps.length > 1) {
    const first = activeEps[0];
    activeEps[0] = activeEps[1];
    activeEps[1] = first;
  }

  let connectedEp = false;
  let connectedEpObj = null;
  let lastEpErr = null;
  let attemptList = activeEps;
  let didReRank = !Array.isArray(entry.rankedEps) || !entry.rankedEps.length;
  while (true) {
    for (let idx = 0; idx < attemptList.length; idx++) {
      const { isBackup, ep } = attemptList[idx];
    if (idx > 0) {
      logUI("🔄 Basculement sur le serveur de secours...", "warn");
    }
    try {
      cleanupTunnel(false);
      let sshAuthDenied = false;
      let lastXrayLog = "";
      let curProc = null;

      if (ep.protocol === "openvpn") {
        askpassPath = path.join(os.tmpdir(), `dvp-ovpn-${process.pid}.ovpn`);
        fs.writeFileSync(askpassPath, String(ep.ovpn || ""), { mode: 0o600 });
        logUI("🔐 Lancement d'OpenVPN (mot de passe système requis)...", "info");
        curProc = spawn("pkexec", ["/usr/sbin/openvpn", "--config", askpassPath], { stdio: ["ignore", "pipe", "pipe"] });
        sshProc = curProc;
        curProc.stdout.on("data", (d) => {
          const txt = d.toString().trim();
          if (/Initialization Sequence Completed/i.test(txt)) logUI("✅ OpenVPN connecté !", "ok");
        });
        curProc.stderr.on("data", (d) => {
          const txt = d.toString().trim();
          if (/error|failed|dismissed/i.test(txt)) logUI(`OpenVPN : ${txt.slice(0, 120)}`, "warn");
        });
      } else if (isXrayProto(ep.protocol)) {
        const xrayBin = findXrayBinary();
        if (!xrayBin) throw new Error("Binaire Xray-core introuvable");
        // Resolve ep.host to real IPv4 BEFORE TUN/mapdns can hijack DNS with 198.19.x.x fake IPs
        let dialEp = ep;
        if (ep.host && !/^\d{1,3}(\.\d{1,3}){3}$/.test(String(ep.host).trim())) {
          const ips = await resolveIpv4List([ep.host]);
          if (ips && ips.length) {
            const origHost = String(ep.host).trim();
            const vcOrig = (ep.vless && typeof ep.vless === "object") ? ep.vless : {};
            dialEp = {
              ...ep,
              host: ips[0],
              sni: (ep.sni || origHost).trim(),
              vless: {
                ...vcOrig,
                host_hdr: (vcOrig.host_hdr || ep.sni || origHost).trim(),
                verifyCertName: (vcOrig.verifyCertName || ((ep.sni && ep.sni.trim().toLowerCase() !== origHost.toLowerCase()) ? origHost : "")).trim(),
              },
            };
            ep._resolvedIp = ips[0];
          }
        }
        askpassPath = path.join(os.tmpdir(), `dvp-xray-${process.pid}.json`);
        fs.writeFileSync(askpassPath, JSON.stringify(buildXrayConfig(dialEp, SOCKS_PORT)), { mode: 0o600 });
        curProc = spawn(xrayBin, ["run", "-c", askpassPath], {
          env: { ...process.env, GOGC: "80", GOMEMLIMIT: "96MiB", GODEBUG: "tlsmlkem=0" },
          stdio: ["ignore", "pipe", "pipe"],
        });
        sshProc = curProc;
        const onXrayOut = (d) => {
          const lines = d.toString().split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
          for (const txt of lines) {
            if (/\[Warning\]|deprecated/i.test(txt)) continue;
            if (/failed|error|rejected|invalid/i.test(txt)) {
              lastXrayLog = txt;
              logUI(`Xray : ${txt.slice(0, 140)}`, "warn");
            }
          }
        };
        curProc.stdout.on("data", onXrayOut);
        curProc.stderr.on("data", onXrayOut);
      } else {
        let targetHost = ep.host;
        let targetPort = Number(ep.port) || 22;

        if (ep.payload || ep.sni || ep.mode === "tcp") {
          targetPort = await startRelay(ep);
          targetHost = "127.0.0.1";
        }

        askpassPath = path.join(os.tmpdir(), `devsvpn-ask-${process.pid}.sh`);
        const escapedPass = String(ep.pass || "").replace(/'/g, "'\\''");
        fs.writeFileSync(askpassPath, `#!/bin/sh\nprintf '%s\\n' '${escapedPass}'\n`, { mode: 0o700 });

        const args = [
          "-o", "StrictHostKeyChecking=no",
          "-o", "UserKnownHostsFile=/dev/null",
          "-o", "ExitOnForwardFailure=yes",
          "-o", "LogLevel=ERROR",
          "-o", "Compression=no",
          "-c", "aes128-gcm@openssh.com,chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-ctr",
          "-o", "ConnectTimeout=12",
          "-o", "IPQoS=lowdelay",
          "-o", "TCPKeepAlive=yes",
          "-4",
          "-o", "AddressFamily=inet",
          "-o", "ServerAliveInterval=20",
          "-o", "ServerAliveCountMax=4",
          "-N", "-D", `127.0.0.1:${SOCKS_PORT}`,
          "-p", String(targetPort),
          `${ep.user}@${targetHost}`,
        ];

        const sshBin = findSshBinary();
        if (!sshBin) throw new Error("Client SSH absent sur ce Linux — installez : sudo apt install -y openssh-client");
        curProc = spawn(sshBin, args, {
          env: { ...process.env, DISPLAY: ":0", SSH_ASKPASS: askpassPath, SSH_ASKPASS_REQUIRE: "force" },
          stdio: ["ignore", "pipe", "pipe"],
        });
        sshProc = curProc;

        curProc.stderr.on("data", (d) => {
          const txt = d.toString().trim();
          if (/permission denied|authentication failed/i.test(txt)) sshAuthDenied = true;
        });
      }

      curProc.on("exit", () => {
        if (sshProc !== curProc) return;
        const wasCid = activeCid;
        const wasConnected = isConnected;
        if (wasConnected || wasCid === cid) {
          cleanupTunnel(false);
          if (!manualDisconnect && autoReconnectEnabled && wasConnected && wasCid) {
            preferBackup = !activeIsBackup;
            const delayMs = Math.min(15000, 2000 * Math.pow(2, Math.min(reconnectAttempts, 3)));
            reconnectAttempts++;
            logUI(`Coupure détectée — reconnexion automatique dans ${Math.round(delayMs / 1000)}s...`, "warn");
            reconnectTimer = setTimeout(() => { connectConfig(wasCid).catch(() => {}); }, delayMs);
          }
        }
      });

      activeCid = cid;

      await new Promise((resolve, reject) => {
        if (ep.protocol === "openvpn") {
          let done = false;
          const deadline = Date.now() + 25000;
          const checkOvpn = () => {
            if (done || sshProc !== curProc || curProc.exitCode !== null) {
              if (!done) { done = true; reject(new Error("OpenVPN arrêté")); }
              return;
            }
            if (Date.now() > deadline) { done = true; reject(new Error("Délai OpenVPN dépassé")); return; }
            setTimeout(checkOvpn, 400);
          };
          curProc.stdout.on("data", (d) => {
            if (!done && /Initialization Sequence Completed/i.test(d.toString())) { done = true; resolve(); }
          });
          setTimeout(checkOvpn, 400);
          return;
        }
        let done = false;
        const deadline = Date.now() + 20000;
        const probe = () => {
          if (done || sshProc !== curProc || curProc.exitCode !== null) {
            if (!done) { done = true; reject(new Error(sshAuthDenied ? "Permission denied (identifiants SSH)" : "Connexion SSH interrompue")); }
            return;
          }
          const s = net.connect({ host: "127.0.0.1", port: SOCKS_PORT }, () => {
            s.destroy();
            if (!done) { done = true; resolve(); }
          });
          s.on("error", () => {
            s.destroy();
            if (Date.now() > deadline) {
              if (!done) { done = true; reject(new Error("Délai de connexion dépassé")); }
            } else {
              setTimeout(probe, 250);
            }
          });
        };
        setTimeout(probe, 300);
      });

      if (manualDisconnect) {
        cleanupTunnel(false);
        throw new Error("Connexion annulée");
      }
      if (isXrayProto(ep.protocol)) {
        const probeOk = await probeSocksInternet(SOCKS_PORT, 12000);
        if (!probeOk) {
          throw new Error(lastXrayLog ? `Tunnel inaccessible (${lastXrayLog.slice(0, 120)})` : "Tunnel inaccessible (aucune réponse HTTP 204)");
        }
      }
      activeIsBackup = isBackup;
      connectedEp = true;
      connectedEpObj = ep;
      break;
    } catch (epErr) {
      lastEpErr = epErr;
      const lbl = (ep.vless && ep.vless.host_hdr) || ep.sni || ep.host;
      logUI(`⚠️ Route ${lbl} : ${(epErr && epErr.message) || epErr}`, "warn");
      cleanupTunnel(false);
      if (manualDisconnect) throw epErr;
    }
  }
  if (!connectedEp && !didReRank && endpoints.length > 1 && !manualDisconnect) {
    didReRank = true;
    logUI("🔄 Serveurs du classement indisponibles — nouveau test complet...", "warn");
    const freshRanked = await rankAllEndpoints(endpoints);
    if (manualDisconnect) throw new Error("Connexion annulée");
    if (freshRanked.length) {
      entry.rankedEps = freshRanked.map(epKey);
      saveStore(store);
      attemptList = freshRanked.map((ep, i) => ({ isBackup: i > 0, ep }));
      continue;
    }
  }
  break;
  }
  if (manualDisconnect) {
    cleanupTunnel(false);
    throw new Error("Connexion annulée");
  }
  if (!connectedEp) throw (lastEpErr || new Error("Impossible de joindre les serveurs"));

  activeGbLimit = gbLim;
  activeBaseUsed = Number(entry.used || 0);
  reconnectAttempts = 0;
  if (connectedEpObj) {
    const winKey = epKey(connectedEpObj);
    const others = (Array.isArray(attemptList) ? attemptList : []).map((x) => epKey(x.ep)).filter((k) => k && k !== winKey);
    entry.rankedEps = [winKey, ...others];
  }
  store.activeCid = cid;
  saveStore(store);

  let modeLabel = "Proxy GNOME";
  if (tunModeEnabled) {
    logUI("Activation du mode VPN Global (TUN)...", "info");
    const bypass = [
      connectedEpObj && connectedEpObj._resolvedIp,
      cfg.host,
      cfg.backup && cfg.backup.host,
      ...((Array.isArray(cfg.servers) ? cfg.servers : []).map((s) => s && s.host)),
      ...((Array.isArray(endpoints) ? endpoints : []).flatMap((e) => [e && e.ep && e.ep.host, e && e.ep && e.ep._resolvedIp])),
    ].filter(Boolean);
    const okTun = await startTunGlobal(bypass);
    if (manualDisconnect) {
      cleanupTunnel(false);
      throw new Error("Connexion annulée");
    }
    if (okTun) {
      setGnomeProxy(false);
      modeLabel = "VPN Global (TUN)";
      logUI("✅ Connecté (VPN Global — toutes les applications)", "ok");
    } else {
      setGnomeProxy(true);
      logUI("Mode TUN annulé — connecté via proxy système", "warn");
    }
  } else {
    setGnomeProxy(true);
    logUI("✅ Connecté", "ok");
  }

  // Reset counters & capture clean baseline AFTER TUN/proxy is up (avoids /proc/io startup pollution)
  rxBytes = 0;
  txBytes = 0;
  lastRx = 0;
  lastTx = 0;
  reportedBytes = 0;
  tunBaseRx = 0;
  tunBaseTx = 0;
  procBaseR = 0;
  procBaseW = 0;
  histRx = [];
  histTx = [];
  if (tunActive) {
    try {
      const bRx = parseInt(fs.readFileSync("/sys/class/net/devsvpn0/statistics/rx_bytes", "utf8").trim(), 10);
      const bTx = parseInt(fs.readFileSync("/sys/class/net/devsvpn0/statistics/tx_bytes", "utf8").trim(), 10);
      if (Number.isFinite(bRx) && bRx >= 0) tunBaseRx = bRx;
      if (Number.isFinite(bTx) && bTx >= 0) tunBaseTx = bTx;
    } catch {}
  } else if (sshProc && sshProc.pid) {
    try {
      const io = fs.readFileSync(`/proc/${sshProc.pid}/io`, "utf8");
      const rm = io.match(/rchar:\s*(\d+)/);
      const wm = io.match(/wchar:\s*(\d+)/);
      if (rm) procBaseR = parseInt(rm[1], 10) || 0;
      if (wm) procBaseW = parseInt(wm[1], 10) || 0;
    } catch {}
  }
  isConnected = true;
  connectedAt = Date.now();
  sendToUI("tunnel-state", { connected: true, cid, socksPort: SOCKS_PORT, name: cfg.name, tun: tunActive, modeLabel, connectedAt });
}

async function doHello() {
  try {
    const { status, data } = await apiPost("/api/hello", {
      hwid: HWID,
      platform: "ubuntu",
      version: APP_VERSION,
    });
    if (status === 403 && (data.banned || data.suspended)) {
      cleanupTunnel(true);
      sendToUI("panel-status", { blocked: true, ...data });
      return data;
    }
    if (data.ok) {
      if (Array.isArray(data.assigned_configs)) {
        for (const item of data.assigned_configs) {
          upsertConfig(item.blob, item);
        }
      }
      if (data.socials || Array.isArray(data.ads) || Array.isArray(data.ad_plans)) {
        const st = loadStore();
        if (data.socials) st.socials = data.socials;
        if (Array.isArray(data.ads)) st.ads = data.ads;
        if (Array.isArray(data.ad_plans)) st.ad_plans = data.ad_plans;
        saveStore(st);
      }
      const curSt = loadStore();
      sendToUI("panel-status", {
        blocked: false,
        update: data.update || null,
        announcement: data.announcement || "",
        device_message: data.device_message || "",
        socials: data.socials || curSt.socials || {},
        ads: Array.isArray(data.ads) ? data.ads : (curSt.ads || []),
        ad_plans: Array.isArray(data.ad_plans) ? data.ad_plans : (curSt.ad_plans || []),
        total_bytes: data.total_bytes || 0,
        left_bytes: data.left_bytes || 0,
        configs: curSt.configs,
      });
    }
    return data;
  } catch (err) {
    logUI(`Serveur injoignable : ${err.message}`, "warn");
    return { ok: false, error: err.message };
  }
}

let isDownloadingConfigs = false;
async function doSync(forceRefresh = false) {
  if (isDownloadingConfigs || isSyncing) return;
  isSyncing = true;
  const store = loadStore();
  const cids = store.configs.map((c) => c.cid);
  const revs = {};
  for (const c of store.configs) revs[String(c.cid)] = c.rev || 1;
  const totalNow = rxBytes + txBytes;
  if (totalNow < reportedBytes) reportedBytes = 0;
  const delta = Math.max(0, totalNow - reportedBytes);

  try {
    const { status, data } = await apiPost("/api/sync", {
      hwid: HWID,
      platform: "ubuntu",
      version: APP_VERSION,
      cid: activeCid || 0,
      cids,
      revs,
      used: delta,
      connected: isConnected,
      device: os.hostname(),
      include_assigned: true,
      ...(forceRefresh ? { refresh: true } : {}),
    });
    if (status === 200 && data && data.ok) {
      reportedBytes = totalNow;
    }
    if (status === 403 || data.force_disconnect) {
      if (isConnected) {
        logUI(data.error || "Déconnexion demandée par le serveur", "warn");
        cleanupTunnel(true);
      }
      if (status === 403) sendToUI("panel-status", { blocked: true, ...data });
      return;
    }
    if (!data.ok) return;

    if (Array.isArray(data.assigned_configs)) {
      for (const item of data.assigned_configs) upsertConfig(item.blob, item);
    }
    let hotReloadCid = null;
    if (data.codes) {
      for (const [k, blob] of Object.entries(data.codes)) {
        const cidNum = Number(k);
        upsertConfig(blob, { rev: (data.revs && data.revs[k]) || 1 });
        // Silent 60s sync: never disconnect active tunnel on config update
      }
    }
    const fresh = loadStore();
    const keptCfgs = [];
    for (const c of fresh.configs) {
      if (data.states && data.states[String(c.cid)]) c.state = data.states[String(c.cid)];
      if (data.quotas && data.quotas[String(c.cid)]) {
        const q = data.quotas[String(c.cid)];
        c.used = typeof q.used_bytes === "number" ? q.used_bytes : Math.max(0, (q.total_bytes || 0) - (q.left_bytes || 0));
      }
      const isLoc = Boolean(c.isLocal) || Number(c.cid || 0) <= 0;
      if (!isLoc && ["expire", "deleted", "srvdel", "revoque"].includes(String(c.state || "").toLowerCase())) {
        continue;
      }
      keptCfgs.push(c);
    }
    fresh.configs = keptCfgs;
    if (fresh.activeCid && !keptCfgs.some((x) => x.cid === fresh.activeCid)) {
      fresh.activeCid = keptCfgs.length ? keptCfgs[0].cid : null;
    }
    if (data.socials) fresh.socials = data.socials;
    if (Array.isArray(data.ads)) fresh.ads = data.ads;
    if (Array.isArray(data.ad_plans)) fresh.ad_plans = data.ad_plans;
    saveStore(fresh);
    sendToUI("panel-status", {
      blocked: false,
      update: data.update || null,
      announcement: data.announcement || "",
      device_message: data.device_message || "",
      socials: fresh.socials || {},
      ads: fresh.ads || [],
      ad_plans: fresh.ad_plans || [],
      total_bytes: data.total_bytes || 0,
      left_bytes: data.left_bytes || 0,
      configs: fresh.configs,
    });
    if (hotReloadCid) {
      logUI("Nouvelle configuration serveur reçue — bascule automatique...", "ok");
      await connectConfig(hotReloadCid);
    }
  } catch {
  } finally {
    isSyncing = false;
  }
}

function createWindow() {
  win = new BrowserWindow({
    width: 980,
    height: 680,
    minWidth: 820,
    minHeight: 560,
    backgroundColor: "#060911",
    title: "Devs-Vpn",
    icon: path.join(__dirname, "renderer", "dragon-logo.png"),
    webPreferences: {
      preload: path.join(__dirname, "preload.js"),
      contextIsolation: true,
      nodeIntegration: false,
    },
  });
  win.setMenuBarVisibility(false);
  win.loadFile(path.join(__dirname, "renderer", "index.html"));
  let lastFocusSync = 0;
  const syncLiveToUI = () => {
    if (isConnected && win && !win.isDestroyed()) {
      sendToUI("speed-tick", {
        downBps: histRx.length ? histRx[histRx.length - 1] : 0,
        upBps: histTx.length ? histTx[histTx.length - 1] : 0,
        rxBytes,
        txBytes,
        totalBytes: rxBytes + txBytes,
        connectedAt,
        histRx: histRx.slice(),
        histTx: histTx.slice(),
      });
    }
    const nowMs = Date.now();
    if (nowMs - lastFocusSync > 5000) {
      lastFocusSync = nowMs;
      doSync();
    }
  };
  win.on("show", syncLiveToUI);
  win.on("restore", syncLiveToUI);
  win.on("focus", syncLiveToUI);
}

app.whenReady().then(() => {
  createWindow();
  syncTimer = setInterval(() => doSync(), 60000);
  speedTimer = setInterval(() => {
    if (isConnected) {
      if (tunActive) {
        try {
          const kRx = parseInt(fs.readFileSync("/sys/class/net/devsvpn0/statistics/rx_bytes", "utf8").trim(), 10);
          const kTx = parseInt(fs.readFileSync("/sys/class/net/devsvpn0/statistics/tx_bytes", "utf8").trim(), 10);
          if (Number.isFinite(kRx) && kRx >= tunBaseRx) rxBytes = kRx - tunBaseRx;
          if (Number.isFinite(kTx) && kTx >= tunBaseTx) txBytes = kTx - tunBaseTx;
        } catch {}
      } else if (sshProc && sshProc.pid) {
        try {
          const io = fs.readFileSync(`/proc/${sshProc.pid}/io`, "utf8");
          const rm = io.match(/rchar:\s*(\d+)/);
          const wm = io.match(/wchar:\s*(\d+)/);
          if (rm) {
            const dr = Math.max(0, (parseInt(rm[1], 10) || 0) - procBaseR);
            rxBytes = Math.max(rxBytes, Math.floor(dr / 2));
          }
          if (wm) {
            const dw = Math.max(0, (parseInt(wm[1], 10) || 0) - procBaseW);
            txBytes = Math.max(txBytes, Math.floor(dw / 2));
          }
        } catch {}
      }
    }
    const downBps = Math.max(0, rxBytes - lastRx);
    const upBps = Math.max(0, txBytes - lastTx);
    lastRx = rxBytes;
    lastTx = txBytes;
    const totalNow = rxBytes + txBytes;
    if (isConnected) {
      histRx.push(downBps);
      histTx.push(upBps);
      if (histRx.length > 60) { histRx.shift(); histTx.shift(); }
    }
    if (isConnected && activeGbLimit > 0 && (activeBaseUsed + totalNow) >= activeGbLimit * 1073741824) {
      const cidDone = activeCid;
      logUI("⛔ Quota épuisé — déconnexion et blocage automatique", "err");
      if (cidDone) {
        const st = loadStore();
        const c = st.configs.find((x) => String(x.cid) === String(cidDone));
        if (c) { c.used = activeBaseUsed + totalNow; c.state = "quota"; saveStore(st); }
      }
      doSync().catch(() => {});
      cleanupTunnel(true);
      return;
    }
    if (isConnected && win && !win.isDestroyed() && win.isVisible() && !win.isMinimized()) {
      sendToUI("speed-tick", { downBps, upBps, rxBytes, txBytes, totalBytes: totalNow, connectedAt });
    }
  }, 1000);
});

app.on("before-quit", () => {
  clearInterval(syncTimer);
  clearInterval(speedTimer);
  cleanupTunnel(true);
});
process.on("SIGINT", () => { cleanupTunnel(true); process.exit(0); });
process.on("SIGTERM", () => { cleanupTunnel(true); process.exit(0); });

ipcMain.handle("get-init", async () => {
  const store = loadStore();
  return { hwid: HWID, hostname: os.hostname(), version: APP_VERSION, configs: store.configs, activeCid: store.activeCid, socials: store.socials || {}, ads: store.ads || [], ad_plans: store.ad_plans || [], connected: isConnected, connectedAt, socksPort: SOCKS_PORT, rxBytes, txBytes, histRx: histRx.slice(), histTx: histTx.slice() };
});

ipcMain.handle("hello", () => doHello());

ipcMain.handle("sync-now", async () => {
  await doSync();
  const res = await doHello();
  try {
    const store = loadStore();
    const cids = (store.configs || []).map((c) => Number(c.cid)).filter((n) => Number.isFinite(n) && n > 0);
    if (cids.length) {
      await apiPost("/api/ack-config", { hwid: HWID, cids, platform: "ubuntu" });
    }
  } catch {}
  return res;
});

ipcMain.handle("download-configs", async () => {
  if (isDownloadingConfigs) return { ok: false, error: "Téléchargement déjà en cours…" };
  isDownloadingConfigs = true;
  try {
    // 1. Arrêt propre du tunnel actif + attente libération route réseau
    let sw = 0;
    while (isSyncing && sw < 4000) {
      await new Promise((r) => setTimeout(r, 100));
      sw += 100;
    }
    if (isConnected || isConnecting) {
      try { cleanupTunnel(true); } catch (_) {}
      let waited = 0;
      while ((isConnected || isConnecting) && waited < 3000) {
        await new Promise((r) => setTimeout(r, 150));
        waited += 150;
      }
      await new Promise((r) => setTimeout(r, 350));
    }
    reportedBytes = 0;
    const payload = {
      hwid: HWID,
      platform: "ubuntu",
      version: APP_VERSION,
      cid: 0,
      cids: [],
      revs: {},
      used: 0,
      connected: false,
      device: os.hostname(),
      include_assigned: true,
      refresh: true,
    };

    // 2. 3 tentatives automatiques avec backoff progressif
    let status = 0;
    let data = {};
    for (const waitMs of [0, 1200, 2500]) {
      if (waitMs > 0) await new Promise((r) => setTimeout(r, waitMs));
      try {
        const res = await apiPost("/api/sync", payload);
        status = res.status;
        data = res.data || {};
        if (status === 200 || status === 403) break;
      } catch (ex) {
        status = 0;
        data = { error: (ex && ex.message) || "Réseau indisponible" };
      }
    }
    if (status === 403 && (data.banned || data.suspended)) {
      return { ok: false, error: data.error || "Appareil bloqué" };
    }
    if (status !== 200 || !data || !data.ok) {
      return { ok: false, error: (data && data.error) || "Impossible de joindre le serveur. Vérifiez votre connexion Internet." };
    }

    // 3. Validation & déchiffrement EN MÉMOIRE avant remplacement atomique (zéro perte!)
    const prev = loadStore();
    const newEntries = [];
    const seenCids = new Set();
    if (Array.isArray(data.assigned_configs)) {
      for (const item of data.assigned_configs) {
        if (!item || !item.blob) continue;
        try {
          const cfg = decryptBlob(item.blob);
          const cid = Number(cfg.cid);
          if (!cid || seenCids.has(cid)) continue;
          seenCids.add(cid);
          const cSet = new Set();
          const topCar = String(cfg.carrier || "").trim().toLowerCase();
          if (topCar) cSet.add(topCar);
          if (Array.isArray(cfg.servers)) {
            for (const s of cfg.servers) {
              const sc = String((s && s.carrier) || "").trim().toLowerCase();
              if (sc) cSet.add(sc);
            }
          }
          const carriers = Array.from(cSet);
          newEntries.push({
            cid,
            name: cfg.name || "Devs-Vpn",
            exp: Number(cfg.exp || 0),
            gb: Number(cfg.gb || 0),
            down_mbps: Number(cfg.down_mbps || 0),
            up_mbps: Number(cfg.up_mbps || 0),
            plan: cfg.plan || "",
            carrier: topCar || carriers[0] || "all",
            carriers,
            group_name: cfg.group_name || "",
            mode: cfg.mode || "tcp",
            hasSni: Boolean(cfg.sni),
            rev: Number(item.rev || 1),
            state: item.state || "actif",
            used: Number(item.used || 0),
            blob: item.blob,
          });
        } catch (_) {}
      }
    }

    // 4. Remplacement atomique propre (préserve les configs locales/importées)
    const localKeep = (prev.configs || []).filter((c) => {
      const s = String((c && c.cid) || "");
      return Boolean(c && c.isLocal) || Number(c && c.cid || 0) <= 0 || s.startsWith("LOCAL-") || s.startsWith("OVPN-");
    });
    const mergedEntries = [...newEntries, ...localKeep];
    const fresh = {
      configs: mergedEntries,
      activeCid: mergedEntries.length > 0 ? mergedEntries[0].cid : null,
      socials: data.socials || prev.socials || {},
      ads: Array.isArray(data.ads) ? data.ads : (prev.ads || []),
      ad_plans: Array.isArray(data.ad_plans) ? data.ad_plans : (prev.ad_plans || []),
    };
    saveStore(fresh);

    try { await doHello(); } catch (_) {}
    const st = loadStore();
    const count = (st.configs || []).length;
    sendToUI("panel-status", { blocked: false, configs: st.configs || [], socials: st.socials || {}, ads: st.ads || [], ad_plans: st.ad_plans || [] });
    return { ok: true, count, configs: st.configs || [], activeCid: st.activeCid || null };
  } catch (e) {
    return { ok: false, error: (e && e.message) || "Erreur réseau — vérifiez votre connexion Internet." };
  } finally {
    isDownloadingConfigs = false;
  }
});

ipcMain.handle("copy-text", (_e, txt) => {
  try {
    clipboard.writeText(String(txt || ""));
    return { ok: true };
  } catch (e) {
    return { ok: false, error: e.message };
  }
});

ipcMain.handle("redeem", async (_e, code) => {
  const raw = String(code || "").trim();
  if (raw.startsWith("devsvpn://")) {
    try {
      return importDevsvpnUri(raw);
    } catch (err) {
      return { ok: false, error: err.message };
    }
  }
  const { status, data } = await apiPost("/api/redeem", { hwid: HWID, platform: "ubuntu", code: raw });
  if (!data.ok) return { ok: false, error: data.error || `Erreur ${status}` };
  if (data.blob) {
    const entry = upsertConfig(data.blob);
    return { ok: true, entry, configs: loadStore().configs };
  }
  return { ok: true, recharge: true, total_bytes: data.total_bytes, left_bytes: data.left_bytes };
});

ipcMain.handle("import-file", async () => {
  const r = await dialog.showOpenDialog(win, {
    title: "Importer une config (.devsvpn / .ovpn)",
    filters: [
      { name: "Configs VPN", extensions: ["devsvpn", "ovpn", "txt"] },
      { name: "Tous les fichiers", extensions: ["*"] },
    ],
    properties: ["openFile"],
  });
  if (r.canceled || !r.filePaths.length) return { canceled: true };
  try {
    const content = fs.readFileSync(r.filePaths[0], "utf8");
    return importDevsvpnUri(content, path.basename(r.filePaths[0]));
  } catch (err) {
    return { ok: false, error: err.message };
  }
});

ipcMain.handle("import-text", async (_e, content) => {
  try {
    return importDevsvpnUri(content);
  } catch (err) {
    return { ok: false, error: err.message };
  }
});

ipcMain.handle("save-local-config", async (_e, p) => {
  try {
    const proto = String((p && p.protocol) || "ssh").toLowerCase();
    if (proto === "openvpn") {
      const ovpnTxt = String((p && p.ovpn) || "").trim();
      if (!ovpnTxt) return { ok: false, error: "Contenu .ovpn requis" };
      return importOvpnContent(ovpnTxt, String((p && p.name) || "").trim());
    }
    const host = String((p && p.host) || "").trim();
    const port = Number(p && p.port);
    if (!host || !port || port < 1 || port > 65535) {
      return { ok: false, error: "Hôte et port valides requis" };
    }
    const cid = String((p && p.cid) || ("LOCAL-" + crypto.randomBytes(4).toString("hex").toUpperCase()));
    const cfg = {
      cid,
      name: String((p && p.name) || "").trim() || `${proto.toUpperCase()} · ${host}`,
      plan: "Locale",
      gb: 0,
      exp: 0,
      down_mbps: 0,
      up_mbps: 0,
      protocol: proto,
      host,
      port,
      user: String((p && (p.user || p.uuid)) || "").trim(),
      pass: String((p && p.pass) || "").trim(),
      sni: String((p && p.sni) || "").trim(),
      payload: String((p && p.payload) || "").trim(),
      mode: String((p && p.mode) || (proto === "ssh" ? "" : "tcp")).trim(),
      carrier: String((p && p.carrier) || "all").toLowerCase(),
      dns: String((p && p.dns) || "").trim(),
      vless: isXrayProto(proto) ? {
        uuid: String((p && p.uuid) || "").trim(),
        security: String((p && p.security) || "tls").toLowerCase(),
        transport: String((p && p.transport) || "tcp").toLowerCase(),
        path: String((p && p.path) || "/").trim(),
        host_hdr: String((p && (p.host_hdr || p.sni)) || "").trim(),
        encryption: String((p && p.encryption) || (proto === "vmess" ? "auto" : "none")).trim(),
        method: String((p && p.method) || "aes-256-gcm").trim(),
        password: String((p && p.pass) || "").trim(),
        flow: String((p && p.flow) || "").trim(),
        fp: String((p && p.fp) || "chrome").trim(),
        alpn: String((p && p.alpn) || "").trim(),
        allowInsecure: Boolean(p && p.allowInsecure),
        pinnedSha256: String((p && p.pinnedSha256) || "").trim(),
        verifyCertName: String((p && p.verifyCertName) || "").trim(),
        pbk: String((p && p.pbk) || "").trim(),
        sid: String((p && p.sid) || "").trim(),
        spx: String((p && p.spx) || "/").trim(),
        wgPriv: String((p && p.wgPriv) || "").trim(),
        wgPub: String((p && p.wgPub) || "").trim(),
        wgAddr: String((p && p.wgAddr) || "10.0.0.2/32").trim(),
        antiDpi: Boolean(p && p.antiDpi),
        dns: String((p && p.dns) || "").trim(),
      } : undefined,
    };
    const blob = lockLocalBlob(cfg);
    const entry = upsertConfig(blob, { state: "actif" });
    const store = loadStore();
    store.activeCid = entry.cid;
    saveStore(store);
    return { ok: true, entry, configs: store.configs, activeCid: entry.cid };
  } catch (err) {
    return { ok: false, error: err.message };
  }
});

ipcMain.handle("connect", async (_e, cid) => {
  try {
    await connectConfig(cid);
    return { ok: true };
  } catch (err) {
    cleanupTunnel();
    return { ok: false, error: err.message };
  }
});

ipcMain.handle("disconnect", async () => {
  cleanupTunnel(true);
  logUI("Déconnecté", "info");
  return { ok: true };
});

ipcMain.handle("set-proxy-mode", (_e, val) => {
  systemProxyEnabled = Boolean(val);
  return systemProxyEnabled;
});

ipcMain.handle("set-tun-mode", (_e, val) => {
  tunModeEnabled = Boolean(val);
  return tunModeEnabled;
});

ipcMain.handle("set-auto-reconnect", (_e, val) => {
  autoReconnectEnabled = Boolean(val);
  return autoReconnectEnabled;
});

ipcMain.handle("set-engine-mode", (_e, val) => {
  const m = String(val || "auto").toLowerCase();
  engineMode = ["auto", "ssh", "vless"].includes(m) ? m : "auto";
  return engineMode;
});

ipcMain.handle("delete-config", (_e, cid) => {
  const store = loadStore();
  store.configs = store.configs.filter((c) => String(c.cid) !== String(cid));
  if (String(store.activeCid) === String(cid)) store.activeCid = store.configs[0] ? store.configs[0].cid : null;
  saveStore(store);
  return { ok: true, configs: store.configs, activeCid: store.activeCid };
});

ipcMain.handle("set-active-cid", (_e, cid) => {
  const store = loadStore();
  const found = store.configs.find((c) => String(c.cid) === String(cid));
  if (found) {
    store.activeCid = found.cid;
    saveStore(store);
    return { ok: true, activeCid: found.cid };
  }
  return { ok: false, activeCid: store.activeCid };
});

ipcMain.handle("ping-server", async (_e, cid) => {
  const store = loadStore();
  const entry = store.configs.find((c) => String(c.cid) === String(cid));
  if (!entry) return { ok: false, error: "Config introuvable" };
  let host = entry.host || "", port = Number(entry.port) || 0;
  if (entry.blob) {
    try { const cfg = decryptBlob(entry.blob); host = cfg.host; port = Number(cfg.port); } catch {}
  }
  if (!host || !port) return { ok: false, error: "Serveur invalide" };
  if (isConnected) {
    const t0 = Date.now();
    const ok = await probeSocksInternet(SOCKS_PORT, 5000);
    const ms = Date.now() - t0;
    if (ok) return { ok: true, ms };
    return { ok: false, error: "Tunnel injoignable" };
  }
  const t0 = Date.now();
  return new Promise((resolve) => {
    const s = net.connect({ host, port }, () => {
      const ms = Date.now() - t0;
      s.destroy();
      resolve({ ok: true, ms });
    });
    s.setTimeout(3500, () => { s.destroy(); resolve({ ok: false, error: "Timeout" }); });
    s.on("error", (err) => { s.destroy(); resolve({ ok: false, error: err.message }); });
  });
});

ipcMain.handle("get-vpn-ip", async () => {
  if (!isConnected) return { ok: false };
  const r = await socksHttpGet(SOCKS_PORT, "api.ipify.org", "/", 6000);
  if (r.ok && /^\d{1,3}(\.\d{1,3}){3}$/.test(r.body)) return { ok: true, ip: r.body };
  return { ok: false };
});

ipcMain.handle("run-diagnostic", async () => {
  if (!isConnected) return { ok: false, error: "VPN non connecté" };
  const t0 = Date.now();
  const r = await socksHttpGet(SOCKS_PORT, "connectivitycheck.gstatic.com", "/generate_204", 12000);
  const ms = Date.now() - t0;
  if (!r.ok) return { ok: false, http: r.code, ms, error: "Tunnel injoignable" };
  let ip = "";
  try {
    const ri = await socksHttpGet(SOCKS_PORT, "api.ipify.org", "/", 8000);
    if (ri.ok && /^\d{1,3}(\.\d{1,3}){3}$/.test(ri.body)) ip = ri.body;
  } catch {}
  return { ok: true, http: r.code || 204, ms, ip };
});

ipcMain.handle("get-app-signature", () => {
  try {
    const data = fs.readFileSync(__filename);
    const sha256 = crypto.createHash("sha256").update(data).digest("hex").toUpperCase();
    return { ok: true, pkg: "com.devsdylan.devsvpn.linux", version: APP_VERSION, sha256, shortCode: sha256.slice(0, 6) };
  } catch (e) {
    return { ok: false, error: e.message };
  }
});

function stopShareBridge() {
  if (shareBridge) {
    try { shareBridge.close(); } catch {}
    shareBridge = null;
  }
}

function startShareBridge() {
  return new Promise((resolve) => {
    stopShareBridge();
    if (!shareEnabled) return resolve({ ok: true, enabled: false, active: false, sharePort });
    const srv = net.createServer({ highWaterMark: SOCKET_HWM }, (clientSock) => {
      const upstream = net.connect({ host: "127.0.0.1", port: SOCKS_PORT, highWaterMark: SOCKET_HWM });
      clientSock.setNoDelay(true);
      upstream.setNoDelay(true);
      pipeline(clientSock, upstream, () => { upstream.destroy(); });
      pipeline(upstream, clientSock, () => { clientSock.destroy(); });
      clientSock.on("error", () => upstream.destroy());
      upstream.on("error", () => clientSock.destroy());
    });
    srv.once("error", (err) => {
      shareBridge = null;
      logUI(`Partage LAN erreur (port ${sharePort}) : ${err.message}`, "err");
      resolve({ ok: false, error: err.message, enabled: shareEnabled, active: false, sharePort });
    });
    srv.listen(sharePort, "0.0.0.0", () => {
      shareBridge = srv;
      logUI(`Partage LAN actif à chaud sur 0.0.0.0:${sharePort} → SOCKS5 :${SOCKS_PORT}`, "ok");
      resolve({ ok: true, enabled: true, active: true, sharePort });
    });
  });
}

ipcMain.handle("set-share-enabled", async (_e, val) => {
  shareEnabled = Boolean(val);
  if (shareEnabled) {
    return await startShareBridge();
  }
  stopShareBridge();
  logUI("Partage LAN désactivé", "info");
  return { ok: true, enabled: false, active: false, sharePort };
});

ipcMain.handle("set-share-port", async (_e, port) => {
  const p = Number(port);
  if (!Number.isInteger(p) || p < 1024 || p > 65535) {
    return { ok: false, error: "Port invalide (1024–65535)" };
  }
  if (p === SOCKS_PORT) {
    return { ok: false, error: `Le port ${SOCKS_PORT} est réservé au moteur interne — choisissez ex. 10809` };
  }
  sharePort = p;
  if (shareEnabled) {
    return await startShareBridge();
  }
  return { ok: true, enabled: false, active: false, sharePort };
});

ipcMain.handle("get-share-info", () => {
  const ips = [];
  const nets = os.networkInterfaces();
  for (const [iface, list] of Object.entries(nets)) {
    if (/^(lo|devsvpn|tun|docker|br-|veth)/i.test(iface)) continue;
    for (const a of (list || [])) {
      if (a.family === "IPv4" && !a.internal) ips.push({ iface, ip: a.address });
    }
  }
  return { enabled: shareEnabled, active: Boolean(shareBridge), sharePort, socksPort: SOCKS_PORT, httpPort: SHARE_HTTP_PORT, ips };
});

ipcMain.handle("read-clipboard", () => {
  try { return clipboard.readText() || ""; } catch { return ""; }
});

ipcMain.handle("get-plans", async () => {
  try {
    const { data } = await apiGet("/api/plans");
    return data;
  } catch (e) {
    return { ok: false, error: e.message };
  }
});

ipcMain.handle("get-my-orders", async () => {
  try {
    const { data } = await apiGet(`/api/orders/my?hwid=${encodeURIComponent(HWID)}`);
    return data;
  } catch (e) {
    return { ok: false, error: e.message };
  }
});

ipcMain.handle("get-referral", async () => {
  try {
    const { data } = await apiGet(`/api/referral/status?hwid=${encodeURIComponent(HWID)}`);
    return data;
  } catch (e) {
    return { ok: false, error: e.message };
  }
});

ipcMain.handle("apply-referral", async (_e, promo) => {
  try {
    const { data } = await apiPost("/api/referral/apply", {
      hwid: HWID,
      promo: String(promo || "").trim().toUpperCase(),
    });
    return data;
  } catch (e) {
    return { ok: false, error: e.message };
  }
});

ipcMain.handle("get-account", async () => {
  try {
    const { data } = await apiGet(`/api/account/me?hwid=${encodeURIComponent(HWID)}`);
    return data;
  } catch (e) {
    return { ok: false, error: e.message };
  }
});

ipcMain.handle("send-account-request", async (_e, payload) => {
  try {
    const { data } = await apiPost("/api/account/request", { ...(payload || {}), hwid: HWID });
    return data;
  } catch (e) {
    return { ok: false, error: e.message };
  }
});

ipcMain.handle("submit-reseller-request", async (_e, payload) => {
  try {
    const { data } = await apiPost("/api/reseller-apply", { ...(payload || {}), hwid: HWID });
    return data;
  } catch (e) {
    return { ok: false, error: e.message };
  }
});

ipcMain.handle("run-speedtest", async () => {
  try {
    const t0 = Date.now();
    await apiGet(`/api/ping?t=${t0}`);
    const pingMs = Math.max(1, Date.now() - t0);
    const t1 = Date.now();
    const res = await new Promise((resolve, reject) => {
      const u = new URL(`${PANEL_URL.replace(/\/$/, "")}/api/speedtest?kb=1536&t=${t1}`);
      const mod = u.protocol === "https:" ? require("https") : require("http");
      const req = mod.get(u, { timeout: 25000 }, (r) => {
        let total = 0;
        r.on("data", (c) => { total += c.length; });
        r.on("end", () => resolve({ total, ms: Math.max(1, Date.now() - t1) }));
      });
      req.on("error", reject);
      req.on("timeout", () => { req.destroy(new Error("Timeout")); });
    });
    const secs = res.ms / 1000;
    const downMbps = Math.round(((res.total * 8) / (secs * 1_000_000)) * 100) / 100;
    const downMBs = Math.round((res.total / (secs * 1_048_576)) * 100) / 100;
    return { ok: true, pingMs, downMbps, downMBs, bytes: res.total, ms: res.ms };
  } catch (e) {
    return { ok: false, error: e.message };
  }
});

ipcMain.handle("submit-order", async (_e, payload) => {
  try {
    const { data } = await apiPost("/api/orders", {
      hwid: HWID,
      plan_id: payload.plan_id,
      payment_method: payload.payment_method,
      sender_phone: payload.sender_phone || "",
      proof_b64: payload.proof_b64 || "",
    });
    return data;
  } catch (e) {
    return { ok: false, error: e.message };
  }
});

ipcMain.handle("get-my-ads", async () => {
  try {
    const { data } = await apiGet(`/api/ads/my?hwid=${encodeURIComponent(HWID)}`);
    return data;
  } catch (e) {
    return { ok: false, error: e.message };
  }
});

ipcMain.handle("submit-ad", async (_e, payload) => {
  try {
    const { data } = await apiPost("/api/ads/submit", { ...(payload || {}), hwid: HWID });
    return data;
  } catch (e) {
    return { ok: false, error: e.message };
  }
});

ipcMain.handle("track-ad-event", async (_e, adId, evType) => {
  try {
    await apiPost(`/api/ads/${Number(adId)}/event`, { type: String(evType || "view") });
  } catch {}
  return { ok: true };
});

ipcMain.handle("open-url", (_e, url) => {
  if (/^https?:\/\//i.test(String(url || ""))) shell.openExternal(url);
});

ipcMain.handle("install-update", async (_e, url) => {
  let targetUrl = String(url || `${PANEL_URL}/telecharger`).trim();
  const gdM = targetUrl.match(/drive\.google\.com\/file\/d\/([a-zA-Z0-9_-]+)/)
    || (targetUrl.includes("drive.google.com") && targetUrl.match(/[?&]id=([a-zA-Z0-9_-]+)/));
  if (gdM && gdM[1]) {
    targetUrl = `https://drive.usercontent.google.com/download?id=${gdM[1]}&export=download&confirm=t`;
  }
  const appImg = process.env.APPIMAGE;
  if (appImg && (/\.AppImage(\?|$)/i.test(targetUrl) || targetUrl.includes("drive.usercontent.google.com"))) {
    try {
      logUI("Téléchargement de la mise à jour en cours...", "info");
      const res = await fetch(targetUrl, { redirect: "follow" });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const buf = Buffer.from(await res.arrayBuffer());
      if (buf.length < 1024 * 1024 || buf[0] !== 0x7f || buf[1] !== 0x45 || buf[2] !== 0x4c || buf[3] !== 0x46) {
        throw new Error("Fichier AppImage invalide");
      }
      const tmp = `${appImg}.new`;
      fs.writeFileSync(tmp, buf, { mode: 0o755 });
      fs.renameSync(tmp, appImg);
      logUI("✅ Mise à jour installée — redémarrage...", "ok");
      cleanupTunnel(true);
      app.relaunch({ execPath: appImg });
      app.exit(0);
      return { ok: true };
    } catch (err) {
      logUI("Mise à jour auto impossible — ouverture du lien...", "warn");
    }
  }
  if (/^https?:\/\//i.test(targetUrl)) shell.openExternal(targetUrl);
  return { ok: true, opened: true };
});
