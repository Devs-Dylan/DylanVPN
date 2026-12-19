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

const PANEL_URL = process.env.DEVS_VPN_URL || "https://devs-vpn-panel.vercel.app";
const CODE_PEPPER = process.env.CODE_PEPPER || "DevsVpn_2026_Pepper_9xK4mQ2z";
const APP_VERSION = app.getVersion() || "1.3.0";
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
let tunProc = null;
let tunActive = false;
const TUN_DIR = path.join(os.tmpdir(), `devsvpn-tun-${typeof process.getuid === "function" ? process.getuid() : "u"}`);

let rxBytes = 0;
let txBytes = 0;
let lastRx = 0;
let lastTx = 0;
let reportedBytes = 0;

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
  fs.writeFileSync(storePath(), JSON.stringify(data, null, 2), { encoding: "utf8", mode: 0o600 });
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

function importDevsvpnUri(uri) {
  const cleanUri = extractDevsvpnUri(uri);
  const cfg = decryptV2(cleanUri);
  const blob = lockLocalBlob(cfg);
  const entry = upsertConfig(blob, { state: "actif" });
  return { ok: true, entry, configs: loadStore().configs };
}

function upsertConfig(blob, extra = {}) {
  const cfg = decryptBlob(blob);
  const store = loadStore();
  const prev = store.configs.find((c) => c.cid === cfg.cid);
  const entry = {
    cid: cfg.cid,
    name: cfg.name || "Devs-Vpn",
    exp: cfg.exp || 0,
    gb: cfg.gb || 0,
    down_mbps: cfg.down_mbps || 0,
    up_mbps: cfg.up_mbps || 0,
    plan: cfg.plan || "",
    mode: cfg.mode || "tcp",
    hasSni: Boolean(cfg.sni),
    hasPayload: Boolean(cfg.payload),
    rev: extra.rev || (prev && prev.rev) || 1,
    state: extra.state || (prev && prev.state) || "actif",
    used: typeof extra.used === "number" ? extra.used : ((prev && prev.used) || 0),
    blob,
  };
  const idx = store.configs.findIndex((c) => c.cid === cfg.cid);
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
    sock.setTimeout(10000, () => { sock.destroy(); reject(new Error("SOCKS5 timeout")); });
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
        tlsSock.setTimeout(10000, () => { tlsSock.destroy(); reject(new Error("HTTPS timeout")); });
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
    signal: AbortSignal.timeout(10000),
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
    signal: AbortSignal.timeout(10000),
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

function buildXrayConfig(ep, socksPort) {
  const vc = (ep && ep.vless) || {};
  const uuid = (vc.uuid || ep.user || "").trim();
  const security = (vc.security || (Number(ep.port) === 443 ? "tls" : "none")).toLowerCase();
  const transport = (vc.transport || "tcp").toLowerCase();
  const sni = (ep.sni || ep.host || "").trim();
  const streamSettings = {
    network: ["tcp", "ws", "grpc"].includes(transport) ? transport : "tcp",
    security: security === "tls" ? "tls" : "none",
  };
  if (streamSettings.security === "tls") {
    const tlsObj = {
      serverName: sni,
      allowInsecure: true,
    };
    const alpnList = String(vc.alpn || "").split(",").map((s) => s.trim()).filter(Boolean);
    if (alpnList.length) tlsObj.alpn = alpnList;
    else if (streamSettings.network === "ws" || streamSettings.network === "httpupgrade") tlsObj.alpn = ["http/1.1"];
    streamSettings.tlsSettings = tlsObj;
  }
  if (streamSettings.network === "ws") {
    streamSettings.wsSettings = {
      path: vc.path || "/",
      headers: { Host: vc.host_hdr || sni },
    };
  } else if (streamSettings.network === "grpc") {
    streamSettings.grpcSettings = {
      serviceName: vc.path || "",
    };
  }
  return {
    log: { loglevel: "warning" },
    inbounds: [{
      listen: "127.0.0.1",
      port: Number(socksPort),
      protocol: "socks",
      settings: { udp: true },
    }],
    outbounds: [{
      protocol: "vless",
      settings: {
        vnext: [{
          address: String(ep.host || "").trim(),
          port: Number(ep.port) || 443,
          users: [{
            id: uuid,
            encryption: vc.encryption || "none",
          }],
        }],
      },
      streamSettings,
    }],
  };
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

async function resolveIpv4List(hosts) {
  const ips = new Set();
  for (const h of hosts) {
    if (!h) continue;
    const s = String(h).trim();
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(s)) {
      ips.add(s);
      continue;
    }
    try {
      const res = await dns.promises.lookup(s, { family: 4, all: true });
      for (const r of res) if (r && r.address) ips.add(r.address);
    } catch {}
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
    return content.includes("DEVS_VPN_TUN_V1");
  } catch {
    return false;
  }
}

async function ensureTunHelperInstalled(srcBin) {
  if (isTunHelperInstalled()) return true;
  fs.mkdirSync(TUN_DIR, { recursive: true, mode: 0o755 });
  const installSh = path.join(TUN_DIR, "install-tun.sh");
  const helperScript = `#!/bin/bash
# DEVS_VPN_TUN_V1
set -u
TUN_DIR="\${1:-}"
if [ -z "$TUN_DIR" ] || [ ! -d "$TUN_DIR" ]; then exit 1; fi
DEV="devsvpn0"
STOP_FILE="$TUN_DIR/stop"
YML_FILE="$TUN_DIR/hev.yml"
BYPASS_FILE="$TUN_DIR/bypass.ips"
HEV_PID=""

if [ ! -f "$YML_FILE" ]; then exit 1; fi

BYPASS_IPS=""
if [ -f "$BYPASS_FILE" ]; then
  while IFS= read -r ip; do
    if printf '%s' "$ip" | grep -Eq '^[0-9]{1,3}(\\.[0-9]{1,3}){3}$'; then
      BYPASS_IPS="$BYPASS_IPS $ip"
    fi
  done < "$BYPASS_FILE"
fi

ROUTE_LINE=$(ip route get 1.1.1.1 2>/dev/null | head -n1)
GW=$(printf '%s' "$ROUTE_LINE" | sed -n 's/.* via \\([^ ]*\\).*/\\1/p')
IFACE=$(printf '%s' "$ROUTE_LINE" | sed -n 's/.* dev \\([^ ]*\\).*/\\1/p')

cleanup() {
  [ -n "$HEV_PID" ] && kill "$HEV_PID" 2>/dev/null || true
  ip route del 0.0.0.0/1 dev "$DEV" 2>/dev/null || true
  ip route del 128.0.0.0/1 dev "$DEV" 2>/dev/null || true
  for ip in $BYPASS_IPS; do
    ip route del "$ip/32" 2>/dev/null || true
  done
  if command -v resolvectl >/dev/null 2>&1; then
    resolvectl revert "$DEV" 2>/dev/null || true
  fi
  ip link set dev "$DEV" down 2>/dev/null || true
  ip link del "$DEV" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

ip link del "$DEV" 2>/dev/null || true
ip tuntap add mode tun dev "$DEV" || exit 1
ip addr add 198.18.0.1/24 dev "$DEV" || exit 1
ip link set dev "$DEV" mtu 1500 up || exit 1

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
sleep 0.3
if ! kill -0 "$HEV_PID" 2>/dev/null; then
  exit 2
fi

ip route replace 0.0.0.0/1 dev "$DEV" || exit 3
ip route replace 128.0.0.0/1 dev "$DEV" || exit 3

if command -v resolvectl >/dev/null 2>&1; then
  resolvectl dns "$DEV" 198.18.0.2 2>/dev/null || true
  resolvectl domain "$DEV" '~.' 2>/dev/null || true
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

  const yml = [
    "tunnel:",
    "  name: devsvpn0",
    "  mtu: 1500",
    "  ipv4: 198.18.0.1",
    "socks5:",
    `  port: ${SOCKS_PORT}`,
    "  address: 127.0.0.1",
    "  udp: 'tcp'",
    "mapdns:",
    "  address: 198.18.0.2",
    "  port: 53",
    "  network: 198.19.0.0",
    "  netmask: 255.255.0.0",
    "  cache-size: 10000",
    "misc:",
    "  task-stack-size: 81920",
    "  tcp-buffer-size: 65536",
    "  connect-timeout: 5000",
    "  read-write-timeout: 60000",
    "  log-level: warn",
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
    const timer = setTimeout(() => finish(false), 30000);
    p.stdout.on("data", (d) => {
      if (d.toString().includes("TUN_READY")) {
        clearTimeout(timer);
        finish(true);
      }
    });
    p.on("error", () => { clearTimeout(timer); finish(false); });
    p.on("exit", () => {
      clearTimeout(timer);
      if (tunProc === p) tunProc = null;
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
  try {
    const out = execFileSync("ip", ["route", "get", "1.1.1.1"], { encoding: "utf8", timeout: 2500 }).trim();
    const devM = out.match(/\bdev\s+(\S+)/);
    const srcM = out.match(/\bsrc\s+(\S+)/);
    const viaM = out.match(/\bvia\s+(\S+)/);
    const iface = devM ? devM[1] : "";
    const ip = srcM ? srcM[1] : "—";
    const gw = viaM ? viaM[1] : "—";
    if (!iface) throw new Error("no-route");
    let kind = "Modem / Ethernet";
    if (/^(wl|wlan)/i.test(iface)) kind = "Wi-Fi / Modem";
    else if (/^(wwan|usb|ppp|rmnet)/i.test(iface)) kind = "Cellulaire / Modem USB";
    return `${kind} (${iface}) · IP ${ip} · Passerelle ${gw}`;
  } catch {
    const ifs = os.networkInterfaces();
    for (const [name, addrs] of Object.entries(ifs)) {
      if (name === "lo" || /^(tun|tap|wg|docker|br-)/i.test(name)) continue;
      for (const a of addrs || []) {
        if (a.family === "IPv4" && !a.internal) {
          const kind = /^(wl|wlan)/i.test(name) ? "Wi-Fi / Modem" : /^(wwan|usb|ppp)/i.test(name) ? "Cellulaire / Modem USB" : "Modem / Ethernet";
          return `${kind} (${name}) · IP ${a.address}`;
        }
      }
    }
    throw new Error("Aucun réseau actif détecté (Wi-Fi, Ethernet ou Modem déconnecté)");
  }
}

function epKey(ep) {
  return `${ep.host || ""}:${Number(ep.port) || 22}:${ep.user || ""}`;
}

async function probeOneEndpoint(ep, probePort) {
  const t0 = Date.now();
  let tmpRelay = null;
  let tmpSsh = null;
  let askpassPath = null;
  let xrayCfgPath = null;
  try {
    if (ep.protocol === "vless") {
      const xrayBin = findXrayBinary();
      if (!xrayBin) return null;
      xrayCfgPath = path.join(os.tmpdir(), `dvp-xray-${process.pid}-${probePort}.json`);
      fs.writeFileSync(xrayCfgPath, JSON.stringify(buildXrayConfig(ep, probePort)), { mode: 0o600 });
      await new Promise((resolve, reject) => {
        let done = false;
        const deadline = Date.now() + 10000;
        tmpSsh = spawn(xrayBin, ["run", "-c", xrayCfgPath], { stdio: ["ignore", "pipe", "pipe"] });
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
      tmpSsh = spawn("/usr/bin/ssh", args, {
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
  const entry = store.configs.find((c) => c.cid === cid);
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
    engEps = endpoints.filter(({ ep }) => String(ep.protocol || "ssh").toLowerCase() === eng);
    if (!engEps.length) throw new Error(eng === "vless" ? "Aucun serveur Xray-core (VLESS) disponible" : "Aucun serveur SSH disponible");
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
      let curProc = null;

      if (ep.protocol === "vless") {
        const xrayBin = findXrayBinary();
        if (!xrayBin) throw new Error("Binaire Xray-core introuvable");
        askpassPath = path.join(os.tmpdir(), `dvp-xray-${process.pid}.json`);
        fs.writeFileSync(askpassPath, JSON.stringify(buildXrayConfig(ep, SOCKS_PORT)), { mode: 0o600 });
        curProc = spawn(xrayBin, ["run", "-c", askpassPath], { stdio: ["ignore", "pipe", "pipe"] });
        sshProc = curProc;
        curProc.stderr.on("data", (d) => {
          const txt = d.toString().trim();
          if (/failed|error/i.test(txt)) logUI(`Xray : ${txt.slice(0, 120)}`, "warn");
        });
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
          "-o", "ServerAliveInterval=10",
          "-o", "ServerAliveCountMax=3",
          "-N", "-D", `127.0.0.1:${SOCKS_PORT}`,
          "-p", String(targetPort),
          `${ep.user}@${targetHost}`,
        ];

        curProc = spawn("/usr/bin/ssh", args, {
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
      activeIsBackup = isBackup;
      connectedEp = true;
      break;
    } catch (epErr) {
      lastEpErr = epErr;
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

  isConnected = true;
  connectedAt = Date.now();
  activeGbLimit = gbLim;
  activeBaseUsed = Number(entry.used || 0);
  reconnectAttempts = 0;
  store.activeCid = cid;
  saveStore(store);

  let modeLabel = "Proxy GNOME";
  if (tunModeEnabled) {
    logUI("Activation du mode VPN Global (TUN)...", "info");
    const bypass = [cfg.host, cfg.backup && cfg.backup.host, ...((Array.isArray(cfg.servers) ? cfg.servers : []).map((s) => s && s.host))].filter(Boolean);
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
  sendToUI("tunnel-state", { connected: true, cid, socksPort: SOCKS_PORT, name: cfg.name, tun: tunActive, modeLabel });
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
      if (data.socials) {
        const st = loadStore();
        st.socials = data.socials;
        saveStore(st);
      }
      sendToUI("panel-status", {
        blocked: false,
        update: data.update || null,
        announcement: data.announcement || "",
        device_message: data.device_message || "",
        socials: data.socials || loadStore().socials || {},
        total_bytes: data.total_bytes || 0,
        left_bytes: data.left_bytes || 0,
        configs: loadStore().configs,
      });
    }
    return data;
  } catch (err) {
    logUI(`Serveur injoignable : ${err.message}`, "warn");
    return { ok: false, error: err.message };
  }
}

async function doSync() {
  if (isSyncing) return;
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
        if (isConnected && activeCid === cidNum) hotReloadCid = cidNum;
      }
    }
    const fresh = loadStore();
    for (const c of fresh.configs) {
      if (data.states && data.states[String(c.cid)]) c.state = data.states[String(c.cid)];
      if (data.quotas && data.quotas[String(c.cid)]) {
        const q = data.quotas[String(c.cid)];
        c.used = typeof q.used_bytes === "number" ? q.used_bytes : Math.max(0, (q.total_bytes || 0) - (q.left_bytes || 0));
      }
    }
    if (data.socials) fresh.socials = data.socials;
    saveStore(fresh);
    sendToUI("panel-status", {
      blocked: false,
      update: data.update || null,
      announcement: data.announcement || "",
      device_message: data.device_message || "",
      socials: fresh.socials || {},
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
    icon: path.join(__dirname, "build", "icon.png"),
    webPreferences: {
      preload: path.join(__dirname, "preload.js"),
      contextIsolation: true,
      nodeIntegration: false,
    },
  });
  win.setMenuBarVisibility(false);
  win.loadFile(path.join(__dirname, "renderer", "index.html"));
}

app.whenReady().then(() => {
  createWindow();
  syncTimer = setInterval(doSync, 120000);
  speedTimer = setInterval(() => {
    const downBps = Math.max(0, rxBytes - lastRx);
    const upBps = Math.max(0, txBytes - lastTx);
    lastRx = rxBytes;
    lastTx = txBytes;
    const totalNow = rxBytes + txBytes;
    if (isConnected && activeGbLimit > 0 && (activeBaseUsed + totalNow) >= activeGbLimit * 1073741824) {
      const cidDone = activeCid;
      logUI("⛔ Quota épuisé — déconnexion et blocage automatique", "err");
      if (cidDone) {
        const st = loadStore();
        const c = st.configs.find((x) => x.cid === cidDone);
        if (c) { c.used = activeBaseUsed + totalNow; c.state = "quota"; saveStore(st); }
      }
      doSync().catch(() => {});
      cleanupTunnel(true);
      return;
    }
    sendToUI("speed-tick", { downBps, upBps, rxBytes, txBytes, totalBytes: totalNow, connectedAt });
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
  return { hwid: HWID, hostname: os.hostname(), version: APP_VERSION, configs: store.configs, activeCid: store.activeCid, socials: store.socials || {}, connected: isConnected, connectedAt, socksPort: SOCKS_PORT };
});

ipcMain.handle("hello", () => doHello());

ipcMain.handle("sync-now", async () => {
  await doSync();
  return await doHello();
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
    title: "Importer un fichier .devsvpn",
    filters: [
      { name: "Config Devs-Vpn", extensions: ["devsvpn", "txt"] },
      { name: "Tous les fichiers", extensions: ["*"] },
    ],
    properties: ["openFile"],
  });
  if (r.canceled || !r.filePaths.length) return { canceled: true };
  try {
    const content = fs.readFileSync(r.filePaths[0], "utf8");
    return importDevsvpnUri(content);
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
  store.configs = store.configs.filter((c) => c.cid !== Number(cid));
  if (store.activeCid === Number(cid)) store.activeCid = store.configs[0] ? store.configs[0].cid : null;
  saveStore(store);
  return { ok: true, configs: store.configs, activeCid: store.activeCid };
});

ipcMain.handle("ping-server", async (_e, cid) => {
  const store = loadStore();
  const entry = store.configs.find((c) => c.cid === Number(cid));
  if (!entry) return { ok: false, error: "Config introuvable" };
  let host = entry.host || "", port = Number(entry.port) || 0;
  if (entry.blob) {
    try { const cfg = decryptBlob(entry.blob); host = cfg.host; port = Number(cfg.port); } catch {}
  }
  if (!host || !port) return { ok: false, error: "Serveur invalide" };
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
  return new Promise((resolve) => {
    execFile("curl", ["--socks5-hostname", `127.0.0.1:${SOCKS_PORT}`, "-m", "6", "-s", "https://api.ipify.org"], (err, stdout) => {
      if (err || !stdout.trim()) resolve({ ok: false });
      else resolve({ ok: true, ip: stdout.trim() });
    });
  });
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
