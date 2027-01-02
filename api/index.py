import base64
import calendar
import csv
import hashlib
import hmac
import io
import json
import math
import os
import re
import secrets
import socket
import sqlite3
import ssl
import time
import uuid
import zlib
from datetime import datetime, timedelta, timezone
from functools import wraps
from urllib.parse import quote as url_quote

import psycopg
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from flask import Flask, Response, g, jsonify, redirect, render_template, request, session, url_for
from psycopg.rows import dict_row

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
ADMIN_USER = os.environ.get("ADMIN_USER", "Devs-Dylan")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD")
if not ADMIN_PASSWORD:
    raise RuntimeError("Définissez la variable d'environnement ADMIN_PASSWORD")

DATABASE_URL = os.environ.get("DATABASE_URL")
if not DATABASE_URL:
    raise RuntimeError("Définissez la variable d'environnement DATABASE_URL")

PEPPER = os.environ.get("CODE_PEPPER")
if not PEPPER:
    raise RuntimeError("Définissez la variable d'environnement CODE_PEPPER")

BRAND_NAME = os.environ.get("BRAND_NAME", "Devs-Vpn")
GITHUB_REPO = os.environ.get("GITHUB_REPO", "Devs-Dylan/Devs-Vpn")
CODE_PREFIX = os.environ.get("CODE_PREFIX", "BLK-USER-")
BLOB_PREFIX = os.environ.get("BLOB_PREFIX", "BLKX1.")

app = Flask(__name__, template_folder="templates", static_folder="static")
app.secret_key = os.environ.get("SECRET_KEY") or hashlib.sha256(f"secret:{ADMIN_PASSWORD}".encode()).hexdigest()
app.config.update(
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=os.environ.get("VERCEL") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(days=90),
    SESSION_REFRESH_EACH_REQUEST=True,
)

SITE_VERSION = "1.4.2"
START_TS = time.time()
MB = 1024 * 1024
SRV_MSG = "Le serveur a été supprimé. Contactez l'administrateur."
HWID_RE = re.compile(r"^[0-9A-F]{4}(-[0-9A-F]{4}){3}$")
CODE_ALPHA = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


# ---------------------------------------------------------------------------
# Base de données (Supabase PostgreSQL + adaptateur SQLite pour aperçu local)
# ---------------------------------------------------------------------------
_SQLITE_SCHEMA = """
CREATE TABLE IF NOT EXISTS vps_nodes (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, ip TEXT NOT NULL DEFAULT '',
  region TEXT NOT NULL DEFAULT 'Europe', specs TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 1, created TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS servers (
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, country TEXT NOT NULL,
  host TEXT NOT NULL, port INTEGER NOT NULL DEFAULT 22, ssh_user TEXT NOT NULL,
  ssh_pass TEXT NOT NULL, payload TEXT NOT NULL DEFAULT '', sni TEXT NOT NULL DEFAULT '',
  mode TEXT NOT NULL DEFAULT '', enabled INTEGER NOT NULL DEFAULT 1,
  allow_failover INTEGER NOT NULL DEFAULT 1, last_ok INTEGER NOT NULL DEFAULT 1,
  last_ms REAL NOT NULL DEFAULT 9999,
  last_check_ts INTEGER NOT NULL DEFAULT 0, fail_streak INTEGER NOT NULL DEFAULT 0,
  protocol TEXT NOT NULL DEFAULT 'ssh', vless_cfg TEXT NOT NULL DEFAULT '',
  carrier TEXT NOT NULL DEFAULT 'all',
  admin_id INTEGER NOT NULL DEFAULT 0,
  vps_id INTEGER NOT NULL DEFAULT 1,
  rev INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS devices (
  hwid TEXT PRIMARY KEY, promo TEXT NOT NULL, total INTEGER NOT NULL DEFAULT 0,
  "left" INTEGER NOT NULL DEFAULT 0, used_bytes INTEGER NOT NULL DEFAULT 0, created TEXT NOT NULL, referred_by TEXT,
  banned INTEGER NOT NULL DEFAULT 0, suspend_until TEXT NOT NULL DEFAULT '',
  device_message TEXT NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '',
  force_kick INTEGER NOT NULL DEFAULT 0,
  last_ip TEXT NOT NULL DEFAULT '', last_country TEXT NOT NULL DEFAULT '',
  last_city TEXT NOT NULL DEFAULT '', last_region TEXT NOT NULL DEFAULT '',
  last_lat REAL, last_lon REAL
);
CREATE TABLE IF NOT EXISTS plans (
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, price TEXT NOT NULL DEFAULT '',
  badge_color TEXT NOT NULL DEFAULT '#00e5ff', description TEXT NOT NULL DEFAULT '',
  duration_days INTEGER NOT NULL DEFAULT 30, duration_hours INTEGER NOT NULL DEFAULT 0,
  duration_minutes INTEGER NOT NULL DEFAULT 0, duration_seconds INTEGER NOT NULL DEFAULT 0,
  gb REAL NOT NULL DEFAULT 0, down_mbps REAL NOT NULL DEFAULT 0, up_mbps REAL NOT NULL DEFAULT 0,
  max_users INTEGER NOT NULL DEFAULT 1, server_id INTEGER REFERENCES servers(id) ON DELETE SET NULL,
  protocols TEXT NOT NULL DEFAULT 'SSH,WS,TLS,UDP', block_p2p INTEGER NOT NULL DEFAULT 1,
  carrier TEXT NOT NULL DEFAULT 'all',
  image_b64 TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 1, created TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS resellers (
  id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL, display_name TEXT NOT NULL DEFAULT '',
  credit_gb REAL NOT NULL DEFAULT 0, used_gb REAL NOT NULL DEFAULT 0,
  max_codes INTEGER NOT NULL DEFAULT 100, enabled INTEGER NOT NULL DEFAULT 1,
  note TEXT NOT NULL DEFAULT '', admin_id INTEGER NOT NULL DEFAULT 0, vps_id INTEGER NOT NULL DEFAULT 1, created TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS admins (
  id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL, display_name TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 1, note TEXT NOT NULL DEFAULT '',
  vps_id INTEGER NOT NULL DEFAULT 1,
  last_login TEXT NOT NULL DEFAULT '', created TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS admin_servers (
  admin_id INTEGER NOT NULL, server_id INTEGER NOT NULL,
  PRIMARY KEY (admin_id, server_id)
);
CREATE TABLE IF NOT EXISTS configs (
  id INTEGER PRIMARY KEY AUTOINCREMENT, hwid TEXT NOT NULL DEFAULT '',
  server_id INTEGER REFERENCES servers(id) ON DELETE SET NULL,
  server_name TEXT NOT NULL DEFAULT '',
  backup_server_id INTEGER REFERENCES servers(id) ON DELETE SET NULL,
  backup_server_name TEXT NOT NULL DEFAULT '', created TEXT NOT NULL, expires TEXT,
  revoked INTEGER NOT NULL DEFAULT 0, code TEXT, gb REAL NOT NULL DEFAULT 0,
  down_mbps REAL NOT NULL DEFAULT 0, up_mbps REAL NOT NULL DEFAULT 0,
  plan_name TEXT NOT NULL DEFAULT '',
  client TEXT NOT NULL DEFAULT '', code9 TEXT UNIQUE, state TEXT NOT NULL DEFAULT 'actif',
  used INTEGER NOT NULL DEFAULT 0, quota_mode TEXT NOT NULL DEFAULT 'common', max_users INTEGER NOT NULL DEFAULT 1,
  online_ts INTEGER NOT NULL DEFAULT 0, rev INTEGER NOT NULL DEFAULT 1,
  is_broadcast INTEGER NOT NULL DEFAULT 0,
  group_id INTEGER,
  group_name TEXT NOT NULL DEFAULT '',
  carrier TEXT NOT NULL DEFAULT '',
  client_uuid TEXT NOT NULL DEFAULT '',
  admin_id INTEGER NOT NULL DEFAULT 0,
  reseller_id INTEGER REFERENCES resellers(id) ON DELETE SET NULL,
  link_token TEXT UNIQUE, npvs BLOB, npvs_name TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS groups (
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
  note TEXT NOT NULL DEFAULT '', admin_id INTEGER NOT NULL DEFAULT 0, vps_id INTEGER NOT NULL DEFAULT 1, created TEXT NOT NULL,
  UNIQUE(admin_id, name)
);
CREATE TABLE IF NOT EXISTS group_members (
  group_id INTEGER NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
  hwid TEXT NOT NULL, added_at TEXT NOT NULL,
  PRIMARY KEY (group_id, hwid)
);
CREATE TABLE IF NOT EXISTS config_online (
  config_id INTEGER NOT NULL, hwid TEXT NOT NULL, model TEXT NOT NULL DEFAULT '',
  online_ts INTEGER NOT NULL DEFAULT 0, last_seen TEXT NOT NULL DEFAULT '',
  ip TEXT NOT NULL DEFAULT '', country TEXT NOT NULL DEFAULT '',
  city TEXT NOT NULL DEFAULT '', region TEXT NOT NULL DEFAULT '',
  lat REAL, lon REAL,
  PRIMARY KEY (config_id, hwid)
);
CREATE TABLE IF NOT EXISTS config_devices (
  config_id INTEGER NOT NULL, hwid TEXT NOT NULL, created TEXT NOT NULL,
  device_type TEXT NOT NULL DEFAULT 'unknown',
  used INTEGER NOT NULL DEFAULT 0,
  blob_base_used INTEGER NOT NULL DEFAULT 0,
  blob_rev INTEGER NOT NULL DEFAULT 0,
  delivered_at TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (config_id, hwid)
);
CREATE TABLE IF NOT EXISTS codes (
  code TEXT PRIMARY KEY, hwid TEXT NOT NULL, mb INTEGER NOT NULL,
  note TEXT NOT NULL DEFAULT '', admin_id INTEGER NOT NULL DEFAULT 0, created TEXT NOT NULL, expires TEXT, used_at TEXT
);
CREATE TABLE IF NOT EXISTS rate_limits (
  key TEXT PRIMARY KEY, hits TEXT NOT NULL DEFAULT '[]',
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS traffic_logs (
  bucket TEXT PRIMARY KEY, day TEXT NOT NULL, hour INTEGER NOT NULL,
  bytes_used INTEGER NOT NULL DEFAULT 0, sync_count INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS audit_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT, action TEXT NOT NULL,
  target TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '', admin_id INTEGER NOT NULL DEFAULT 0, created TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS orders (
  id INTEGER PRIMARY KEY AUTOINCREMENT, hwid TEXT NOT NULL,
  plan_id INTEGER REFERENCES plans(id) ON DELETE SET NULL,
  plan_name TEXT NOT NULL DEFAULT '', amount TEXT NOT NULL DEFAULT '',
  payment_method TEXT NOT NULL DEFAULT 'OM', sender_phone TEXT NOT NULL DEFAULT '',
  proof_b64 TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'pending',
  admin_note TEXT NOT NULL DEFAULT '', config_id INTEGER REFERENCES configs(id) ON DELETE SET NULL,
  created TEXT NOT NULL, reviewed_at TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS app_updates (
  platform TEXT PRIMARY KEY, latest_version TEXT NOT NULL DEFAULT '1.0.0',
  min_version TEXT NOT NULL DEFAULT '1.0.0', force_update INTEGER NOT NULL DEFAULT 0,
  deadline_at INTEGER NOT NULL DEFAULT 0,
  download_url TEXT NOT NULL DEFAULT '', changelog TEXT NOT NULL DEFAULT '',
  sha256 TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS app_settings (
  key TEXT PRIMARY KEY, value TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS ads (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  hwid TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL,
  body TEXT NOT NULL DEFAULT '',
  cta_label TEXT NOT NULL DEFAULT 'Voir l''offre',
  cta_url TEXT NOT NULL DEFAULT '',
  image_b64 TEXT NOT NULL DEFAULT '',
  duration_days INTEGER NOT NULL DEFAULT 7,
  payment_method TEXT NOT NULL DEFAULT 'OM',
  sender_phone TEXT NOT NULL DEFAULT '',
  proof_b64 TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'pending',
  admin_note TEXT NOT NULL DEFAULT '',
  views INTEGER NOT NULL DEFAULT 0,
  clicks INTEGER NOT NULL DEFAULT 0,
  starts_at INTEGER NOT NULL DEFAULT 0,
  expires_at INTEGER NOT NULL DEFAULT 0,
  created TEXT NOT NULL DEFAULT ''
);
"""


class _SQLiteCompatConn:
    """Adaptateur SQLite pour prévisualisation locale sans serveur PostgreSQL."""

    def __init__(self, path):
        self._conn = sqlite3.connect(path)
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(_SQLITE_SCHEMA)
        self._conn.executemany(
            "INSERT OR IGNORE INTO app_updates(platform,latest_version,min_version,force_update,download_url,changelog,updated_at) VALUES(?,?,?,0,'','','')",
            [("android", "1.0.0", "1.0.0"), ("ubuntu", "1.0.0", "1.0.0"), ("windows", "1.0.0", "1.0.0")],
        )
        self._conn.commit()

    def execute(self, sql, params=()):
        q = (
            sql.replace("%s", "?")
            .replace("::jsonb", "")
            .replace("GREATEST(", "MAX(")
            .replace("NOW()", "CURRENT_TIMESTAMP")
            .replace("=TRUE", "=1")
            .replace("=FALSE", "=0")
            .replace("TRUE", "1")
            .replace("FALSE", "0")
        )
        return self._conn.execute(q, params)

    def commit(self):
        self._conn.commit()

    def rollback(self):
        self._conn.rollback()

    def close(self):
        self._conn.close()


def db():
    if "db" not in g:
        if DATABASE_URL.startswith("sqlite:///"):
            g.db = _SQLiteCompatConn(DATABASE_URL[len("sqlite:///"):])
        else:
            g.db = psycopg.connect(DATABASE_URL, row_factory=dict_row, prepare_threshold=None)
            g.db.execute("SET search_path TO devs_vpn")
    return g.db


@app.teardown_appcontext
def close_db(exc):
    conn = g.pop("db", None)
    if conn is not None:
        if exc is not None:
            conn.rollback()
        conn.close()


def query_one(sql, params=()):
    return db().execute(sql, params).fetchone()


def query_all(sql, params=()):
    return db().execute(sql, params).fetchall()


TZ_CMR = timezone(timedelta(hours=1))


def to_cmr(val):
    """Convertit un timestamp ou une date UTC (stockée en base) en heure du Cameroun (WAT, UTC+1)."""
    if val is None:
        return ""
    s = str(val).strip()
    if not s or s in ("Illimitée", "—", "-"):
        return s
    if isinstance(val, (int, float)) or (s.isdigit() and len(s) >= 9):
        try:
            return datetime.fromtimestamp(int(float(val)), tz=TZ_CMR).strftime("%Y-%m-%d %H:%M")
        except Exception:
            return s
    clean_s = s.split(".")[0].replace("T", " ").replace("+00:00", "").replace("+00", "").rstrip("Z").strip()
    for fmt_in, fmt_out in (
        ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M:%S"),
        ("%Y-%m-%d %H:%M", "%Y-%m-%d %H:%M"),
    ):
        try:
            dt = datetime.strptime(clean_s, fmt_in).replace(tzinfo=timezone.utc).astimezone(TZ_CMR)
            return dt.strftime(fmt_out)
        except ValueError:
            continue
    return s


app.jinja_env.filters["cmr"] = to_cmr


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")


def now_sec():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def ts_of(txt):
    if not txt:
        return 0
    for fmt_s in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M"):
        try:
            return calendar.timegm(datetime.strptime(txt, fmt_s).timetuple())
        except ValueError:
            continue
    return 0


def calc_expires(days=0, hours=0, minutes=0, seconds=0, base_ts=None):
    total_sec = days * 86400 + hours * 3600 + minutes * 60 + seconds
    if total_sec <= 0:
        return None
    ref = base_ts if base_ts is not None else int(time.time())
    return datetime.fromtimestamp(ref + total_sec, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def parse_int(val, default=0, min_val=None, max_val=None):
    try:
        n = int(val)
    except (TypeError, ValueError):
        return default
    if min_val is not None:
        n = max(min_val, n)
    if max_val is not None:
        n = min(max_val, n)
    return n


def parse_float(val, default=-1.0):
    try:
        return float(str(val or "0").replace(",", "."))
    except (TypeError, ValueError):
        return default


def audit(action, target="", detail=""):
    aid = 0
    try:
        if session.get("a") and session.get("a_role", "super") != "super":
            aid = int(session.get("a_id") or 0)
    except Exception:
        aid = 0
    db().execute(
        "INSERT INTO audit_logs(action,target,detail,admin_id,created) VALUES(%s,%s,%s,%s,%s)",
        (action, target[:80], detail[:160], aid, now()),
    )


def get_setting(key, default=""):
    r = query_one("SELECT value FROM app_settings WHERE key=%s", (key,))
    return r["value"] if r else default


def set_setting(key, value):
    db().execute(
        "INSERT INTO app_settings(key,value) VALUES(%s,%s) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value",
        (key, value),
    )


# ---------------------------------------------------------------------------
# Sécurité : Rate-limit persistant, IP Vercel, CSRF
# ---------------------------------------------------------------------------
def ip():
    return (
        request.headers.get("X-Vercel-Forwarded-For")
        or request.headers.get("X-Real-IP")
        or request.headers.get("X-Forwarded-For", "").split(",")[0]
        or request.remote_addr
        or "unknown"
    ).strip()


def limited(key, n=10, per=60):
    t = time.time()
    cutoff = t - per
    conn = db()
    row = conn.execute("SELECT hits FROM rate_limits WHERE key=%s", (key,)).fetchone()
    raw_hits = row["hits"] if row else []
    if isinstance(raw_hits, str):
        try:
            raw_hits = json.loads(raw_hits)
        except Exception:
            raw_hits = []
    recent = [x for x in (raw_hits if isinstance(raw_hits, list) else []) if isinstance(x, (int, float)) and x > cutoff]
    if len(recent) >= n:
        conn.execute(
            "INSERT INTO rate_limits(key, hits, updated_at) VALUES(%s, %s::jsonb, NOW()) "
            "ON CONFLICT(key) DO UPDATE SET hits=EXCLUDED.hits, updated_at=NOW()",
            (key, json.dumps(recent)),
        )
        conn.commit()
        return True
    recent.append(t)
    conn.execute(
        "INSERT INTO rate_limits(key, hits, updated_at) VALUES(%s, %s::jsonb, NOW()) "
        "ON CONFLICT(key) DO UPDATE SET hits=EXCLUDED.hits, updated_at=NOW()",
        (key, json.dumps(recent)),
    )
    conn.commit()
    return False


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(24)
    return session["csrf"]


def verify_csrf():
    expected = session.get("csrf", "")
    sent = request.form.get("_csrf", "")
    return bool(expected and sent and secrets.compare_digest(expected, sent))


_ADMINS_TBL_OK = False
_RES_ADMIN_COL_OK = False


def _ensure_admins_table():
    global _ADMINS_TBL_OK
    if _ADMINS_TBL_OK:
        return None
    try:
        if not DATABASE_URL.startswith("sqlite:///"):
            # Fast read-only probe so restricted app role (devs_vpn_user) skips DDL when table exists
            try:
                db().execute("SELECT 1 FROM devs_vpn.admins LIMIT 0")
                _ADMINS_TBL_OK = True
                return None
            except Exception:
                try:
                    db().rollback()
                except Exception:
                    pass
        if DATABASE_URL.startswith("sqlite:///"):
            db().execute(
                "CREATE TABLE IF NOT EXISTS admins ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE, "
                "password_hash TEXT NOT NULL, display_name TEXT NOT NULL DEFAULT '', "
                "enabled INTEGER NOT NULL DEFAULT 1, note TEXT NOT NULL DEFAULT '', "
                "last_login TEXT NOT NULL DEFAULT '', created TEXT NOT NULL)"
            )
        else:
            db().execute(
                "CREATE TABLE IF NOT EXISTS devs_vpn.admins ("
                "id BIGSERIAL PRIMARY KEY, username TEXT NOT NULL UNIQUE, "
                "password_hash TEXT NOT NULL, display_name TEXT NOT NULL DEFAULT '', "
                "enabled BOOLEAN NOT NULL DEFAULT TRUE, note TEXT NOT NULL DEFAULT '', "
                "last_login TEXT NOT NULL DEFAULT '', created TEXT NOT NULL)"
            )
        db().commit()
        _ADMINS_TBL_OK = True
        return None
    except Exception as ex:
        try:
            db().rollback()
        except Exception:
            pass
        return f"{type(ex).__name__}: {ex}"


def _ensure_reseller_admin_col():
    global _RES_ADMIN_COL_OK
    if _RES_ADMIN_COL_OK:
        return None
    try:
        if not DATABASE_URL.startswith("sqlite:///"):
            try:
                db().execute("SELECT admin_id FROM devs_vpn.resellers LIMIT 0")
                _RES_ADMIN_COL_OK = True
                return None
            except Exception:
                try:
                    db().rollback()
                except Exception:
                    pass
        if DATABASE_URL.startswith("sqlite:///"):
            cols = [r["name"] for r in query_all("PRAGMA table_info(resellers)")]
            if "admin_id" not in cols:
                db().execute("ALTER TABLE resellers ADD COLUMN admin_id INTEGER NOT NULL DEFAULT 0")
                db().commit()
        else:
            db().execute("ALTER TABLE devs_vpn.resellers ADD COLUMN IF NOT EXISTS admin_id BIGINT NOT NULL DEFAULT 0")
            db().commit()
        _RES_ADMIN_COL_OK = True
        return None
    except Exception as ex:
        try:
            db().rollback()
        except Exception:
            pass
        return f"{type(ex).__name__}: {ex}"


def _ensure_config_admin_col():
    global _CFG_ADMIN_COL_OK
    if globals().get("_CFG_ADMIN_COL_OK"):
        return None
    try:
        if not DATABASE_URL.startswith("sqlite:///"):
            try:
                db().execute("SELECT admin_id, client_uuid, relay_host, npv_id, share_alert FROM devs_vpn.configs LIMIT 0")
                db().execute("SELECT blob_base_used, blob_rev, delivered_at FROM devs_vpn.config_devices LIMIT 0")
                _CFG_ADMIN_COL_OK = True
                return None
            except Exception:
                try:
                    db().rollback()
                except Exception:
                    pass
        if DATABASE_URL.startswith("sqlite:///"):
            cols = [r["name"] for r in query_all("PRAGMA table_info(configs)")]
            if "admin_id" not in cols:
                db().execute("ALTER TABLE configs ADD COLUMN admin_id INTEGER NOT NULL DEFAULT 0")
            if "client_uuid" not in cols:
                db().execute("ALTER TABLE configs ADD COLUMN client_uuid TEXT NOT NULL DEFAULT ''")
            if "relay_host" not in cols:
                db().execute("ALTER TABLE configs ADD COLUMN relay_host TEXT NOT NULL DEFAULT ''")
            if "npv_id" not in cols:
                db().execute("ALTER TABLE configs ADD COLUMN npv_id TEXT NOT NULL DEFAULT ''")
            if "share_alert" not in cols:
                db().execute("ALTER TABLE configs ADD COLUMN share_alert TEXT NOT NULL DEFAULT ''")
            cd_cols = [r["name"] for r in query_all("PRAGMA table_info(config_devices)")]
            if "blob_base_used" not in cd_cols:
                db().execute("ALTER TABLE config_devices ADD COLUMN blob_base_used INTEGER NOT NULL DEFAULT 0")
            if "blob_rev" not in cd_cols:
                db().execute("ALTER TABLE config_devices ADD COLUMN blob_rev INTEGER NOT NULL DEFAULT 0")
            if "delivered_at" not in cd_cols:
                db().execute("ALTER TABLE config_devices ADD COLUMN delivered_at TEXT NOT NULL DEFAULT ''")
            db().commit()
        else:
            db().execute("ALTER TABLE devs_vpn.configs ADD COLUMN IF NOT EXISTS admin_id BIGINT NOT NULL DEFAULT 0")
            db().execute("ALTER TABLE devs_vpn.configs ADD COLUMN IF NOT EXISTS client_uuid TEXT NOT NULL DEFAULT ''")
            db().execute("ALTER TABLE devs_vpn.configs ADD COLUMN IF NOT EXISTS relay_host TEXT NOT NULL DEFAULT ''")
            db().execute("ALTER TABLE devs_vpn.configs ADD COLUMN IF NOT EXISTS npv_id TEXT NOT NULL DEFAULT ''")
            db().execute("ALTER TABLE devs_vpn.configs ADD COLUMN IF NOT EXISTS share_alert TEXT NOT NULL DEFAULT ''")
            db().execute("ALTER TABLE devs_vpn.config_devices ADD COLUMN IF NOT EXISTS delivered_at TEXT NOT NULL DEFAULT ''")
            db().execute("ALTER TABLE devs_vpn.config_devices ADD COLUMN IF NOT EXISTS blob_base_used BIGINT NOT NULL DEFAULT 0")
            db().execute("ALTER TABLE devs_vpn.config_devices ADD COLUMN IF NOT EXISTS blob_rev INTEGER NOT NULL DEFAULT 0")
            db().commit()
        _CFG_ADMIN_COL_OK = True
        return None
    except Exception as ex:
        try:
            db().rollback()
        except Exception:
            pass
        return f"{type(ex).__name__}: {ex}"


def get_vps_sync_secret():
    sec = (get_setting("vps_sync_secret", "") or "").strip()
    if not sec:
        sec = secrets.token_hex(24)
        set_setting("vps_sync_secret", sec)
        db().commit()
    return sec


def _resolve_owner_sni_host(cid=0):
    """Retourne (custom_sni, custom_host) pour le revendeur, l'admin ou le super admin."""
    csni, chost = "", ""
    try:
        if cid and int(cid) > 0:
            crow = query_one("SELECT COALESCE(reseller_id,0) AS rid, COALESCE(admin_id,0) AS aid FROM configs WHERE id=%s", (int(cid),))
            if crow:
                rid = int(crow["rid"] or 0)
                aid = int(crow["aid"] or 0)
                if rid > 0:
                    rrow = query_one("SELECT COALESCE(custom_sni,'') AS s, COALESCE(custom_host,'') AS h FROM resellers WHERE id=%s", (rid,))
                    if rrow:
                        csni = (rrow["s"] or "").strip()
                        chost = (rrow["h"] or "").strip()
                if (not csni and not chost) and aid > 0:
                    arow = query_one("SELECT COALESCE(custom_sni,'') AS s, COALESCE(custom_host,'') AS h FROM admins WHERE id=%s", (aid,))
                    if arow:
                        csni = (arow["s"] or "").strip()
                        chost = (arow["h"] or "").strip()
        if not csni:
            srow = query_one("SELECT COALESCE(value,'') AS v FROM app_settings WHERE key='super_custom_sni'")
            if srow:
                csni = (srow["v"] or "").strip()
        if not chost:
            hrow = query_one("SELECT COALESCE(value,'') AS v FROM app_settings WHERE key='super_custom_host'")
            if hrow:
                chost = (hrow["v"] or "").strip()
    except Exception:
        pass
    return csni, chost


def build_npv_vless_uri(srv, client_uuid, cid=0, label="", relay_host="", custom_sni="", custom_host=""):
    if not srv or not client_uuid:
        return ""
    proto = ((srv["protocol"] if "protocol" in srv.keys() else None) or "ssh").lower()
    if proto != "vless":
        return ""
    try:
        vc = json.loads((srv["vless_cfg"] if "vless_cfg" in srv.keys() else "") or "{}")
    except Exception:
        vc = {}
    relays = _srv_relay_hosts(srv)
    forced_rh = _clean_relay_host(relay_host or "")
    if forced_rh:
        ws_host = forced_rh
    elif relays:
        ws_host = relays[abs(int(cid or 0)) % len(relays)]
    else:
        ws_host = vc.get("host_hdr") or srv["sni"] or srv["host"]
    ws_path = vc.get("path") or "/vless"
    sec = vc.get("security") or "tls"
    tr = vc.get("transport") or "ws"
    _osni, _ohost = _resolve_owner_sni_host(cid)
    eff_sni = (custom_sni or _osni or "").strip()
    eff_host = (custom_host or _ohost or "").strip()
    sni = (eff_sni or srv["sni"] or ws_host or srv["host"]).strip()
    fp = vc.get("fp") or "chrome"
    alpn = vc.get("alpn") or "http/1.1"
    tag = url_quote((label or f"DevsVpn-NPV-{cid}").strip())
    srv_host = (eff_host or str(srv["host"] or "")).strip()
    vcn = str(vc.get("verifyCertName") or "").strip()
    if not vcn and sec == "tls" and srv_host and sni.lower() != srv_host.lower() and not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", srv_host):
        vcn = srv_host
    vcn_q = f"&verifyPeerCertByName={url_quote(vcn)}" if vcn else ""
    return (
        f"vless://{client_uuid}@{srv_host}:{srv['port']}"
        f"?encryption=none&security={url_quote(sec)}&sni={url_quote(sni)}"
        f"&fp={url_quote(fp)}&alpn={url_quote(alpn)}&allowInsecure=1{vcn_q}"
        f"&type={url_quote(tr)}&host={url_quote(ws_host)}&path={url_quote(ws_path)}#{tag}"
    )


def _pick_balanced_server_across_vps(npv_mode=False, carrier="", batch_counts=None):
    """Répartit automatiquement les nouveaux clients (NPV et App Devs-Vpn) sur tous les VPS actifs
    ayant un serveur compatible, en choisissant toujours le VPS le moins chargé (puis le plus rapide).
    Retourne (srv_principal, srv_secours).
    """
    car = _clean_carrier(carrier, allow_empty=True)
    if npv_mode:
        cands = query_all(
            "SELECT * FROM servers WHERE enabled=TRUE AND LOWER(COALESCE(protocol,''))='vless' "
            "AND LOWER(COALESCE(carrier,''))<>'mtn' "
            "ORDER BY last_ok DESC, last_ms ASC, id ASC"
        )
        if not cands:
            cands = query_all(
                "SELECT * FROM servers WHERE enabled=TRUE AND LOWER(COALESCE(protocol,''))='vless' "
                "ORDER BY last_ok DESC, last_ms ASC, id ASC"
            )
    elif car == "mtn":
        cands = query_all(
            "SELECT * FROM servers WHERE enabled=TRUE AND LOWER(COALESCE(carrier,''))='mtn' "
            "ORDER BY last_ok DESC, last_ms ASC, id ASC"
        )
    else:
        cands = query_all(
            "SELECT * FROM servers WHERE enabled=TRUE AND LOWER(COALESCE(carrier,''))<>'mtn' "
            "ORDER BY last_ok DESC, last_ms ASC, id ASC"
        )
        if not cands:
            cands = query_all("SELECT * FROM servers WHERE enabled=TRUE ORDER BY last_ok DESC, last_ms ASC, id ASC")

    if not cands:
        return None, None

    # Exclure automatiquement les serveurs VLESS sans aucun relai configuré (ex: VPS #1 sans relais)
    if npv_mode or car != "mtn":
        with_relays = [
            srv for srv in cands
            if ((srv["protocol"] if "protocol" in srv.keys() else "") or "").lower() == "vless"
            and len(_srv_relay_hosts(srv)) > 0
        ]
        if with_relays:
            cands = with_relays

    # Meilleur serveur par VPS (VPS #1, VPS #2, VPS #3...)
    best_per_vps = {}
    for srv in cands:
        vid = int((srv["vps_id"] if "vps_id" in srv.keys() else 1) or 1)
        if vid not in best_per_vps:
            best_per_vps[vid] = srv

    # Compte les configs actives par VPS (par type NPV/App + total en tie-breaker)
    type_counts = {}
    total_counts = {}
    try:
        now_s = now_sec()
        rows_cnt = query_all(
            "SELECT COALESCE(s.vps_id, 1) AS vid, "
            "SUM(CASE WHEN c.client_uuid IS NOT NULL AND c.client_uuid != '' THEN 1 ELSE 0 END) AS npv_cnt, "
            "SUM(CASE WHEN c.client_uuid IS NULL OR c.client_uuid = '' THEN 1 ELSE 0 END) AS app_cnt, "
            "COUNT(*) AS tot_cnt "
            "FROM configs c JOIN servers s ON s.id = c.server_id "
            "WHERE c.revoked=FALSE AND c.state='actif' AND (c.expires IS NULL OR c.expires='' OR c.expires > %s) "
            "GROUP BY COALESCE(s.vps_id, 1)",
            (now_s,),
        )
        for r in rows_cnt:
            v = int(r["vid"] or 1)
            type_counts[v] = int((r["npv_cnt"] if npv_mode else r["app_cnt"]) or 0)
            total_counts[v] = int(r["tot_cnt"] or 0)
    except Exception:
        pass

    bc = batch_counts if isinstance(batch_counts, dict) else {}

    def _vps_score(vid):
        srv = best_per_vps[vid]
        ok_pen = 0 if bool(srv["last_ok"]) else 1
        ms_val = float(srv["last_ms"] or 9999.0)
        b_add = int(bc.get(vid, 0) or 0)
        return (
            ok_pen,
            int(type_counts.get(vid, 0)) + b_add,
            int(total_counts.get(vid, 0)) + b_add,
            ms_val,
            vid,
        )

    ranked_vids = sorted(best_per_vps.keys(), key=_vps_score)
    chosen_vid = ranked_vids[0]
    if isinstance(batch_counts, dict):
        batch_counts[chosen_vid] = int(batch_counts.get(chosen_vid, 0) or 0) + 1
    primary = best_per_vps[chosen_vid]
    backup = best_per_vps[ranked_vids[1]] if len(ranked_vids) > 1 else None
    if backup is None:
        for srv in cands:
            if srv["id"] != primary["id"]:
                backup = srv
                break
    return primary, backup


def _pick_vps3_npv_server(batch_counts=None):
    """Retourne le serveur VLESS NPV le moins chargé sur l'ensemble des VPS actifs (1, 2, 3)."""
    srv, _ = _pick_balanced_server_across_vps(npv_mode=True, batch_counts=batch_counts)
    return srv


def _find_duplicate_active_client(cname, hwid="", npv_only=False):
    """Autorise plusieurs configs avec le même nom client (chaque revendeur a son espace).
    Vérifie uniquement les doublons sur le HWID lorsqu'il est fourni."""
    hw = (hwid or "").strip().upper()
    npv_sql = " AND COALESCE(client_uuid, '') <> ''" if npv_only else ""
    if hw:
        row = query_one(
            f"SELECT id, client, server_name, state FROM configs "
            f"WHERE revoked=FALSE AND state IN ('actif','pause') "
            f"AND UPPER(TRIM(COALESCE(hwid,''))) = %s{npv_sql} "
            f"ORDER BY id DESC LIMIT 1",
            (hw,),
        )
        if row:
            return row
    return None


def current_admin_id():
    if is_superadmin():
        return 0
    return int(session.get("a_id") or 0)


def _admin_quota_info(aid=None):
    """Retourne None pour Super Admin / Catégorie A (illimité), ou le dict quota pour un Admin Catégorie B."""
    target = current_admin_id() if aid is None else int(aid or 0)
    if target <= 0:
        return None
    try:
        r = query_one("SELECT COALESCE(admin_cat,'A') AS admin_cat, COALESCE(quota_gb,0) AS quota_gb, COALESCE(used_gb,0) AS used_gb FROM admins WHERE id=%s", (target,))
        if not r or (r["admin_cat"] or "A").upper() != "B":
            return None
        q = max(0.0, float(r["quota_gb"] or 0.0))
        u = max(0.0, float(r["used_gb"] or 0.0))
        return {"cat": "B", "quota_gb": q, "used_gb": u, "rem_gb": max(0.0, q - u)}
    except Exception:
        return None


def _admin_spend_gb(aid, amount):
    """Débite atomiquement le quota Go d'un Admin Catégorie B. Retourne True si OK (ou si illimité)."""
    info = _admin_quota_info(aid)
    if info is None:
        return True
    amt = max(0.0, float(amount or 0.0))
    if amt <= 0:
        return True
    cur = db().execute(
        "UPDATE admins SET used_gb = COALESCE(used_gb,0) + %s "
        "WHERE id=%s AND COALESCE(admin_cat,'A')='B' AND (COALESCE(quota_gb,0) - COALESCE(used_gb,0)) >= %s - 1e-6",
        (amt, int(aid), amt),
    )
    return bool(cur and (getattr(cur, "rowcount", 0) or 0) == 1)


def _admin_refund_gb(aid, amount):
    """Rembourse du quota Go à un Admin Catégorie B."""
    info = _admin_quota_info(aid)
    if info is None:
        return
    amt = max(0.0, float(amount or 0.0))
    if amt <= 0:
        return
    db().execute(
        "UPDATE admins SET used_gb = GREATEST(0, COALESCE(used_gb,0) - %s) WHERE id=%s AND COALESCE(admin_cat,'A')='B'",
        (amt, int(aid)),
    )


def disabled_admin_ids():
    """Retourne les IDs des administrateurs secondaires désactivés (mis en cache sur la requête)."""
    cached = getattr(g, "_disabled_admin_ids", None)
    if cached is not None:
        return cached
    try:
        rows = query_all("SELECT id FROM admins WHERE enabled=FALSE")
        res = {int(r["id"]) for r in rows}
    except Exception:
        try:
            db().rollback()
        except Exception:
            pass
        res = set()
    g._disabled_admin_ids = res
    return res


def reseller_admin_map():
    """Retourne {reseller_id: admin_id} (mis en cache sur la requête)."""
    cached = getattr(g, "_reseller_admin_map", None)
    if cached is not None:
        return cached
    try:
        rows = query_all("SELECT id, admin_id FROM resellers")
        res = {int(r["id"]): int((r["admin_id"] if "admin_id" in r.keys() else 0) or 0) for r in rows}
    except Exception:
        try:
            db().rollback()
        except Exception:
            pass
        res = {}
    g._reseller_admin_map = res
    return res


def config_owner_admin_id(r):
    """Retourne l'admin_id propriétaire d'une config (direct ou via son revendeur)."""
    if not r:
        return 0
    aid = int((r["admin_id"] if "admin_id" in r.keys() else 0) or 0)
    if aid > 0:
        return aid
    rid = int((r["reseller_id"] if "reseller_id" in r.keys() else 0) or 0)
    if rid > 0:
        return reseller_admin_map().get(rid, 0)
    return 0


def is_cfg_admin_disabled(r):
    """True si la config a été désactivée parce que son administrateur est désactivé."""
    if not r:
        return False
    if (r["state"] if "state" in r.keys() else "") == "admin_off":
        return True
    owner_aid = config_owner_admin_id(r)
    if owner_aid > 0 and owner_aid in disabled_admin_ids():
        return True
    return False


def admin_scope(aid=None):
    """Retourne le périmètre strictement isolé d'un administrateur secondaire (mis en cache par requête)."""
    if aid is None:
        aid = current_admin_id()
    aid = int(aid or 0)
    cache = getattr(g, "_admin_scope_cache", None)
    if cache is None:
        cache = {}
        g._admin_scope_cache = cache
    if aid in cache:
        return cache[aid]
    res_ids = {int(x["id"]) for x in query_all("SELECT id FROM resellers WHERE admin_id=%s", (aid,))}
    srv_ids = {int(x["id"]) for x in query_all("SELECT id FROM servers WHERE admin_id=%s", (aid,))}
    grp_ids = {int(x["id"]) for x in query_all("SELECT id FROM groups WHERE admin_id=%s", (aid,))}
    cfg_ids = set()
    hwids = set()
    for c in query_all("SELECT id, hwid, admin_id, reseller_id, server_id FROM configs"):
        c_aid = int((c["admin_id"] if "admin_id" in c.keys() else 0) or 0)
        c_rid = int((c["reseller_id"] if "reseller_id" in c.keys() else 0) or 0)
        c_sid = int((c["server_id"] if "server_id" in c.keys() else 0) or 0)
        if c_aid == aid or (c_rid and c_rid in res_ids) or (c_sid and c_sid in srv_ids):
            cfg_ids.add(int(c["id"]))
            hw = (c["hwid"] or "").strip().upper()
            if hw:
                hwids.add(hw)
    if cfg_ids:
        for cd in query_all("SELECT config_id, hwid FROM config_devices"):
            if int(cd["config_id"]) in cfg_ids and cd["hwid"]:
                hwids.add(cd["hwid"].strip().upper())
        for co in query_all("SELECT config_id, hwid FROM config_online"):
            if int(co["config_id"]) in cfg_ids and co["hwid"]:
                hwids.add(co["hwid"].strip().upper())
    if grp_ids:
        for gm in query_all("SELECT group_id, hwid FROM group_members"):
            if int(gm["group_id"]) in grp_ids and gm["hwid"]:
                hwids.add(gm["hwid"].strip().upper())
    for tc in query_all("SELECT hwid FROM codes WHERE admin_id=%s", (aid,)):
        if tc["hwid"]:
            hwids.add(tc["hwid"].strip().upper())
    out = {"res_ids": res_ids, "srv_ids": srv_ids, "grp_ids": grp_ids, "cfg_ids": cfg_ids, "hwids": hwids}
    cache[aid] = out
    return out


def can_admin_access_cfg(cid_or_row):
    """Vérifie si l'admin connecté a accès à cette configuration (Super Admin = tout, Admin = uniquement les siennes)."""
    if is_superadmin():
        return True
    cid = int(cid_or_row["id"]) if hasattr(cid_or_row, "keys") else int(cid_or_row or 0)
    return cid in admin_scope(current_admin_id())["cfg_ids"]


def can_admin_access_hwid(hwid):
    if is_superadmin():
        return True
    return (hwid or "").strip().upper() in admin_scope(current_admin_id())["hwids"]


def allowed_server_ids_for_admin(aid):
    try:
        rows = query_all("SELECT server_id FROM admin_servers WHERE admin_id=%s", (int(aid or 0),))
        return {int(r["server_id"]) for r in rows}
    except Exception:
        try:
            db().rollback()
        except Exception:
            pass
        return set()


def is_superadmin():
    return bool(session.get("a")) and session.get("a_role", "super") == "super"


def get_vps_nodes():
    try:
        rows = query_all("SELECT id, name, ip, region, specs, enabled FROM vps_nodes WHERE enabled=TRUE ORDER BY id ASC")
        if rows:
            return [dict(r) for r in rows]
    except Exception:
        try:
            db().rollback()
        except Exception:
            pass
    return [
        {"id": 1, "name": "VPS #1 · DevsVpn1", "ip": "77.216.180.202", "region": "Europe", "specs": "4 vCPU · 8 Go RAM", "enabled": True},
        {"id": 2, "name": "VPS #2 · DevsVpn2", "ip": "109.199.123.171", "region": "Europe", "specs": "6 vCPU · 12 Go RAM · 205 Mbps", "enabled": True},
        {"id": 3, "name": "VPS #3 · DevsVpn3 (NPV)", "ip": "85.190.233.224", "region": "Portsmouth (GB)", "specs": "6 vCPU · 12 Go RAM · 262 Mbps", "enabled": True},
    ]


def current_vps_id():
    try:
        v = parse_int(session.get("a_vps_id"), 0)
        if v > 0:
            return v
    except Exception:
        pass
    return 1


def current_vps():
    vid = current_vps_id()
    for n in get_vps_nodes():
        if int(n["id"]) == vid:
            return n
    return {"id": vid, "name": f"VPS #{vid}", "ip": "", "region": "Europe", "specs": ""}


def vps_server_ids(vid=None):
    target_v = int(vid) if vid is not None else current_vps_id()
    try:
        rows = query_all("SELECT id FROM servers WHERE COALESCE(vps_id, 1)=%s", (target_v,))
        return {int(r["id"]) for r in rows}
    except Exception:
        try:
            db().rollback()
        except Exception:
            pass
        return set()


def is_cfg_in_vps(r, vid=None, sids_cache=None):
    if not r:
        return False
    target_v = int(vid) if vid is not None else current_vps_id()
    sids = sids_cache if sids_cache is not None else vps_server_ids(target_v)
    sid = r["server_id"] if isinstance(r, dict) else (r["server_id"] if "server_id" in r.keys() else None)
    if sid and int(sid) in sids:
        return True
    # Configs sans serveur rattachées par défaut au VPS #1
    if not sid and target_v == 1:
        return True
    return False


def npv_global_block_key(vid=None):
    target_v = int(vid) if vid is not None else current_vps_id()
    return "npv_global_blocked" if target_v == 1 else f"npv_global_blocked_{target_v}"


def vps_sync_ts_key(vid=None):
    target_v = int(vid) if vid is not None else current_vps_id()
    return "vps_last_sync_ts" if target_v == 1 else f"vps_last_sync_ts_{target_v}"


def vps_metrics_key(vid=None):
    target_v = int(vid) if vid is not None else current_vps_id()
    return f"vps_metrics_{target_v}"


def get_vps_metrics(vid=None):
    try:
        raw = get_setting(vps_metrics_key(vid), "")
        if not raw:
            return None
        d = json.loads(raw)
        if not isinstance(d, dict):
            return None
        now_t = int(time.time())
        ts = parse_int(d.get("ts"), 0)
        d["age_sec"] = max(0, now_t - ts) if ts > 0 else 9999
        d["stale"] = d["age_sec"] > 120
        return d
    except Exception:
        return None


def admin(f):
    @wraps(f)
    def w(*a, **k):
        if not session.get("a"):
            return redirect(url_for("login"))
        if not is_superadmin() and not session.get("impersonated_by"):
            aid = int(session.get("a_id") or 0)
            if aid > 0 and aid in disabled_admin_ids():
                session.clear()
                return redirect(url_for("login"))
        return f(*a, **k)
    return w


def superadmin(f):
    @wraps(f)
    def w(*a, **k):
        if not session.get("a"):
            return redirect(url_for("login"))
        if not is_superadmin():
            return redirect(url_for("home"))
        return f(*a, **k)
    return w


def base_url():
    u = request.url_root
    if u.startswith("http://") and not re.match(r"http://(localhost|127\.|192\.168\.)", u):
        u = "https://" + u[7:]
    return u


# ---------------------------------------------------------------------------
# Helpers métier & chiffrement
# ---------------------------------------------------------------------------
def promo_of(hwid):
    d = hashlib.sha256(hwid.encode()).digest()
    return "".join(CODE_ALPHA[d[i] % 32] for i in range(5))


def device(hwid):
    d = query_one("SELECT * FROM devices WHERE hwid=%s", (hwid,))
    if not d:
        try:
            welcome_mb = max(0, parse_int(get_setting("welcome_mb", "100"), 100, 0, 10240))
        except Exception:
            welcome_mb = 100
        welcome_b = welcome_mb * MB
        db().execute(
            'INSERT INTO devices(hwid, promo, total, "left", created, referred_by) '
            "VALUES(%s,%s,%s,%s,%s,NULL) ON CONFLICT(hwid) DO NOTHING",
            (hwid, promo_of(hwid), welcome_b, welcome_b, now()),
        )
        db().commit()
        d = query_one("SELECT * FROM devices WHERE hwid=%s", (hwid,))
    return d


def device_kind(platform):
    plat = (platform or "").strip().lower()
    if plat in ("android", "ios", "mobile"):
        return "mobile"
    return "desktop"


def is_shared(r):
    return not (r["hwid"] or "").strip()


def _linked_android_for_pc(pc_hwid, platform=""):
    """Si l'appareil est un PC (Windows/Linux) lié à un compte Android, retourne le HWID Android propriétaire."""
    if device_kind(platform) != "desktop":
        return ""
    try:
        row = query_one(
            "SELECT android_hwid FROM user_accounts WHERE linked_pc_hwid=%s AND android_hwid<>'' LIMIT 1",
            ((pc_hwid or "").strip().upper(),),
        )
        return (row["android_hwid"] or "").strip().upper() if row else ""
    except Exception:
        return ""


def _resolve_owner_hwids(hwid, platform=""):
    hw = (hwid or "").strip().upper()
    out = [hw] if hw else []
    linked = _linked_android_for_pc(hw, platform)
    if linked and linked not in out:
        out.append(linked)
    return out


def get_cfg(cid, hwid, platform=""):
    r = query_one("SELECT * FROM configs WHERE id=%s", (cid,))
    if not r:
        return None
    if r["is_broadcast"]:
        return r
    owners = _resolve_owner_hwids(hwid, platform)
    gid = r["group_id"] if "group_id" in r.keys() else None
    if gid:
        for oh in owners:
            if query_one("SELECT 1 FROM group_members WHERE group_id=%s AND hwid=%s", (gid, oh)):
                return r
        return None
    if is_shared(r):
        for oh in owners:
            if query_one("SELECT 1 FROM config_devices WHERE config_id=%s AND hwid=%s", (cid, oh)):
                return r
        return None
    return r if r["hwid"] in owners else None


def dj(d):
    return {"total_bytes": d["total"], "left_bytes": d["left"]}


def cfg_used_for(r, hwid=None):
    """Retourne la consommation applicable selon quota_mode ('common' ou 'individual').
    Durci : pour une config personnelle verrouillée sur 1 HWID, prend max(configs.used, config_devices.used)
    afin qu'aucune désynchronisation ne puisse offrir de data gratuite.
    """
    if not r:
        return 0
    qmode = (r.get("quota_mode") or "common") if isinstance(r, dict) else (r["quota_mode"] if "quota_mode" in r.keys() else "common")
    cfg_u = max(0, int(r["used"] or 0))
    hw = (hwid or "").strip().upper()
    if qmode == "individual" and hw:
        row = query_one("SELECT used FROM config_devices WHERE config_id=%s AND hwid=%s", (r["id"], hw))
        dev_u = max(0, int(row["used"] or 0)) if row else 0
        r_hw = ((r.get("hwid") if isinstance(r, dict) else r["hwid"]) or "").strip().upper()
        r_gid = r.get("group_id") if isinstance(r, dict) else (r["group_id"] if "group_id" in r.keys() else None)
        r_bc = r.get("is_broadcast") if isinstance(r, dict) else (r["is_broadcast"] if "is_broadcast" in r.keys() else False)
        if r_hw == hw and not r_gid and not r_bc:
            return max(cfg_u, dev_u)
        return dev_u
    return cfg_u


def _remaining_gb_from_bytes(left_bytes):
    """Convertit des octets restants en Go arrondis par défaut à 4 décimales (ne donne jamais plus que le reste réel)."""
    lb = max(0, int(left_bytes or 0))
    if lb <= 0:
        return 0.0
    rem = math.floor((lb / float(1024**3)) * 10000.0) / 10000.0
    return max(0.0001, rem)


def _device_blob_state(cid, hwid):
    """Retourne (blob_base_used, blob_rev) mémorisés pour ce couple (config_id, hwid)."""
    hw = (hwid or "").strip().upper()
    if not cid or not hw:
        return 0, 0
    _ensure_config_admin_col()
    row = query_one("SELECT blob_base_used, blob_rev FROM config_devices WHERE config_id=%s AND hwid=%s", (int(cid), hw))
    if not row:
        return 0, 0
    return max(0, int(row["blob_base_used"] or 0)), max(0, int(row["blob_rev"] or 0))


def _rebase_device_blob(r, hwid, u_val, platform=""):
    """Fixe la base de quota du fichier renvoyé à cet appareil = consommation actuelle serveur.
    Ainsi tout fichier renvoyé (sync, hello, redeem, export) contient UNIQUEMENT la connexion restante,
    et blob_rev est incrémenté pour invalider tout ancien fichier .devsvpn sauvegardé avant consommation.
    """
    hw = (hwid or "").strip().upper()
    if not r or not hw:
        return 0, 0
    orig_gb = float(r["gb"] or 0)
    if orig_gb <= 0:
        return 0, 0
    _ensure_config_admin_col()
    cid = int(r["id"])
    new_base = max(0, int(u_val or 0))
    row = query_one("SELECT used, blob_base_used, blob_rev FROM config_devices WHERE config_id=%s AND hwid=%s", (cid, hw))
    if row:
        old_base = max(0, int(row["blob_base_used"] or 0))
        old_rev = max(0, int(row["blob_rev"] or 0))
        old_used = max(0, int(row["used"] or 0))
        if new_base != old_base or (new_base > old_used):
            new_rev = old_rev + 1 if new_base != old_base else old_rev
            db().execute(
                "UPDATE config_devices SET blob_base_used=%s, blob_rev=%s, used=%s WHERE config_id=%s AND hwid=%s",
                (new_base, new_rev, max(old_used, new_base), cid, hw),
            )
            return new_base, new_rev
        return old_base, old_rev
    init_rev = 1 if new_base > 0 else 0
    db().execute(
        "INSERT INTO config_devices(config_id,hwid,created,device_type,used,blob_base_used,blob_rev) "
        "VALUES(%s,%s,%s,%s,%s,%s,%s) ON CONFLICT(config_id,hwid) DO UPDATE SET "
        "used=GREATEST(COALESCE(config_devices.used,0), EXCLUDED.used), "
        "blob_base_used=EXCLUDED.blob_base_used, "
        "blob_rev=CASE WHEN COALESCE(config_devices.blob_base_used,0)!=EXCLUDED.blob_base_used "
        "THEN COALESCE(config_devices.blob_rev,0)+1 ELSE COALESCE(config_devices.blob_rev,0) END",
        (cid, hw, now(), device_kind(platform), new_base, new_base, init_rev),
    )
    return new_base, init_rev


def _client_quota_view(r, u_val, base_used=0):
    """Calcule le quota cohérent à envoyer au client (blob_gb + compteurs relatifs à base_used).
    Garantit qu'il n'y a jamais de double déduction ni de remise à zéro gratuite sur Android/Linux/Windows.
    """
    orig_gb = float(r["gb"] or 0)
    u = max(0, int(u_val or 0))
    if orig_gb <= 0:
        return {
            "blob_gb": 0.0,
            "total_bytes": 0,
            "used_bytes": u,
            "left_bytes": 0,
            "real_total_bytes": 0,
            "real_used_bytes": u,
            "unlimited": True,
            "assigned_used": u,
        }
    tot = int(orig_gb * 1024**3)
    left = max(0, tot - u)
    base = min(max(0, int(base_used or 0)), u)
    eff_tot = max(0, tot - base)
    blob_gb = _remaining_gb_from_bytes(eff_tot)
    blob_tot_bytes = int(blob_gb * 1024**3)
    client_used = max(0, u - base)
    if left <= 0:
        client_used = max(client_used, blob_tot_bytes)
    # Garde Android (DevsCrypto.kt:200) : si used==0 après un rebase alors que u>0,
    # passer 1 octet évite qu'Android ne recopie l'ancien prev.used par-dessus le nouveau blob_gb réduit.
    safe_used = 1 if (base > 0 and client_used == 0 and left > 0) else client_used
    return {
        "blob_gb": blob_gb,
        "total_bytes": blob_tot_bytes,
        "used_bytes": safe_used,
        "left_bytes": left,
        "real_total_bytes": tot,
        "real_used_bytes": u,
        "unlimited": False,
        "assigned_used": safe_used,
    }


def cstatus(r):
    if r["revoked"] or r["state"] == "revoque":
        return "revoque"
    if is_cfg_admin_disabled(r):
        return "admin_off"
    if r["state"] == "srvdel":
        return "srvdel"
    if r["state"] == "pause":
        return "pause"
    if r["expires"] and ts_of(r["expires"]) < int(time.time()):
        return "expire"
    return "actif"


def lock(payload, hwid):
    key = hashlib.sha256(f"{PEPPER}:{hwid}".encode()).digest()
    nonce = secrets.token_bytes(12)
    ct = AESGCM(key).encrypt(nonce, json.dumps(payload, separators=(",", ":")).encode(), None)
    return BLOB_PREFIX + base64.urlsafe_b64encode(nonce + ct).decode().rstrip("=")


def lock_v2(payload):
    """Chiffrement multicouche propriétaire : zlib(9) -> AES-256-GCM (inner) -> AES-256-GCM (outer) avec clés HMAC-SHA512."""
    salt = secrets.token_bytes(16)
    nonce1 = secrets.token_bytes(12)
    nonce2 = secrets.token_bytes(12)
    k_inner = hmac.new(PEPPER.encode(), salt + b":INNER256", hashlib.sha512).digest()[:32]
    k_outer = hmac.new(PEPPER.encode(), salt + b":OUTER256", hashlib.sha512).digest()[:32]
    raw = json.dumps(payload, separators=(",", ":")).encode()
    comp = zlib.compress(raw, 9)
    inner_ct = AESGCM(k_inner).encrypt(nonce1, comp, b"DV2-INNER")
    outer_ct = AESGCM(k_outer).encrypt(nonce2, inner_ct, b"DV2-OUTER")
    packet = b"DV2" + salt + nonce1 + nonce2 + outer_ct
    return "devsvpn://" + base64.urlsafe_b64encode(packet).decode().rstrip("=")


def pick_best_servers(limit=50, exclude_id=None, ensure_fresh=False):
    """Retourne les meilleurs serveurs actifs et sains (last_ok=TRUE d'abord), dédupliqués par host:port:user."""
    if ensure_fresh:
        now_s = int(time.time())
        last_s = parse_int(get_setting("srv_health_last", "0"), 0)
        if (now_s - last_s) > 300:
            try:
                maybe_auto_failover(force=True)
            except Exception:
                pass
    if exclude_id is not None:
        rows = query_all(
            "SELECT * FROM servers WHERE enabled=TRUE AND id!=%s "
            "ORDER BY last_ok DESC, fail_streak ASC, last_ms ASC, id ASC",
            (exclude_id,),
        )
    else:
        rows = query_all(
            "SELECT * FROM servers WHERE enabled=TRUE "
            "ORDER BY last_ok DESC, fail_streak ASC, last_ms ASC, id ASC",
        )
    deduped = []
    seen_ep = set()
    for r in rows:
        _r_hh = ""
        try:
            _r_hh = str((json.loads((r["vless_cfg"] if "vless_cfg" in r.keys() else "") or "{}") or {}).get("host_hdr") or "").strip().lower()
        except Exception:
            _r_hh = ""
        key = ((r["protocol"] if "protocol" in r.keys() else None) or "ssh", (r["host"] or "").strip().lower(), int(r["port"] or 22), (r["ssh_user"] or "").strip(), _r_hh)
        if key in seen_ep:
            continue
        seen_ep.add(key)
        deduped.append(r)
        if len(deduped) >= limit:
            break
    return deduped


def resolve_backup_server(r, primary_s, srv_map=None):
    """Résout le serveur de secours d'une config (explicite ou 2ème meilleur serveur actif automatiquement)."""
    if not primary_s:
        return None
    b_id = r["backup_server_id"] if (r and "backup_server_id" in r.keys()) else None
    if b_id and b_id != primary_s["id"]:
        bs = srv_map.get(b_id) if srv_map is not None else query_one("SELECT * FROM servers WHERE id=%s", (b_id,))
        if bs and bs["enabled"]:
            return bs
    if srv_map is not None:
        cands = [s for s in srv_map.values() if s["enabled"] and s["id"] != primary_s["id"]]
        cands.sort(key=lambda s: (0 if s["last_ok"] else 1, int(s["fail_streak"] or 0), float(s["last_ms"] or 9999), s["id"]))
        return cands[0] if cands else None
    best = pick_best_servers(limit=1, exclude_id=primary_s["id"], ensure_fresh=False)
    return best[0] if best else None


XRAY_PROTOCOLS = ("vless", "vmess", "trojan", "shadowsocks", "socks", "http", "wireguard", "hysteria2", "hysteria")
_DEFAULT_PROTO_PORTS = {"ssh": 22, "shadowsocks": 8388, "wireguard": 51820, "socks": 1080, "http": 8080}


_CARRIER_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,23}$")
_BUILTIN_CARRIERS = [
    {"key": "orange", "label": "Orange", "icon": "🟠"},
    {"key": "mtn", "label": "MTN", "icon": "🟡"},
    {"key": "camtel", "label": "Camtel", "icon": "🔵"},
]


def _clean_carrier(raw, allow_empty=False):
    s = re.sub(r"[^a-z0-9_-]+", "-", (raw or "").strip().lower()).strip("-_")[:24]
    if not s:
        return "" if allow_empty else "all"
    if s in ("all", "tous"):
        return "" if allow_empty else "all"
    return s if _CARRIER_SLUG_RE.match(s) else ("" if allow_empty else "all")


def get_carrier_tabs():
    tabs = [dict(x) for x in _BUILTIN_CARRIERS]
    seen = {x["key"] for x in tabs}
    try:
        raw = get_setting("custom_carriers", "") or ""
        for part in re.split(r"[,;\r\n]+", raw):
            lbl = part.strip()[:24]
            if not lbl:
                continue
            key = _clean_carrier(lbl, allow_empty=True)
            if key and key not in seen:
                seen.add(key)
                tabs.append({"key": key, "label": lbl, "icon": "🏷️", "custom": True})
    except Exception:
        pass
    return tabs


def _clean_relay_host(raw):
    h = (raw or "").strip()
    h = re.sub(r"^https?://", "", h, flags=re.IGNORECASE)
    h = h.split("/", 1)[0].strip().lower()
    return h


def _parse_relay_hosts(primary_host, raw_extra):
    prim = _clean_relay_host(primary_host)
    seen = {prim} if prim else set()
    extras = []
    for tok in re.split(r"[\r\n,;|\s]+", raw_extra or ""):
        h = _clean_relay_host(tok)
        if h and h not in seen:
            seen.add(h)
            extras.append(h)
    return extras


def _clean_npv_id(raw):
    s = re.sub(r"\s+", "", str(raw or "").strip())
    s = re.sub(r"[^A-Za-z0-9_\-+=/.]", "", s)
    return s[:120]


def _srv_relay_hosts(s):
    """Retourne tous les hosts relais configurés sur un serveur (principal + extra_hosts)."""
    if not s:
        return []
    try:
        vcfg = json.loads((s["vless_cfg"] if "vless_cfg" in s.keys() else "") or "{}")
    except Exception:
        vcfg = {}
    if not isinstance(vcfg, dict):
        return []
    prim = _clean_relay_host(vcfg.get("host_hdr") or "")
    out = []
    seen = set()
    if prim:
        out.append(prim)
        seen.add(prim)
    raw_ex = vcfg.get("extra_hosts") or []
    if isinstance(raw_ex, str):
        raw_ex = re.split(r"[\r\n,;|\s]+", raw_ex)
    for x in raw_ex:
        h = _clean_relay_host(x)
        if h and h not in seen:
            seen.add(h)
            out.append(h)
    return out


def _probe_single_relay(host, path="/vless", timeout=3.2):
    """Teste un relai WS+TLS en direct (/health + WebSocket Upgrade 101 vers le VPS)."""
    h = _clean_relay_host(host)
    p = (path or "/vless").strip()
    if not p.startswith("/"):
        p = "/" + p
    res = {
        "host": h,
        "ok": False,
        "status": 0,
        "ms": 9999.0,
        "engine": "",
        "active": None,
        "rss_mb": None,
        "rx_mb": None,
        "tx_mb": None,
        "uptime_s": None,
        "err": "",
    }
    if not h:
        res["err"] = "host vide"
        return res

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    # 1) /health (optionnel, rapide pour Turbo v3 / Go)
    try:
        raw_h = socket.create_connection((h, 443), timeout=min(2.2, timeout))
        try:
            sh = ctx.wrap_socket(raw_h, server_hostname=h)
            sh.settimeout(min(2.2, timeout))
            sh.sendall(f"GET /health HTTP/1.1\r\nHost: {h}\r\nConnection: close\r\n\r\n".encode("ascii"))
            chunks = []
            while True:
                c = sh.recv(2048)
                if not c:
                    break
                chunks.append(c)
                if sum(len(x) for x in chunks) > 8192:
                    break
            sh.close()
            raw_resp = b"".join(chunks)
            head_b, _, body_b = raw_resp.partition(b"\r\n\r\n")
            if b" 200 " in head_b.split(b"\r\n", 1)[0]:
                bt = body_b.decode("utf-8", "ignore").strip()
                j_start = bt.find("{")
                j_end = bt.rfind("}")
                if j_start >= 0 and j_end > j_start:
                    hj = json.loads(bt[j_start:j_end + 1])
                    if isinstance(hj, dict) and hj.get("engine"):
                        res["engine"] = str(hj.get("engine") or "")[:32]
                        if hj.get("active") is not None:
                            res["active"] = int(hj.get("active") or 0)
                        if hj.get("rss_mb") is not None:
                            res["rss_mb"] = round(float(hj.get("rss_mb") or 0), 1)
                        elif hj.get("ram_mb") is not None:
                            res["rss_mb"] = round(float(hj.get("ram_mb") or 0), 1)
                        if hj.get("rx_mb") is not None:
                            res["rx_mb"] = round(float(hj.get("rx_mb") or 0), 2)
                        if hj.get("tx_mb") is not None:
                            res["tx_mb"] = round(float(hj.get("tx_mb") or 0), 2)
                        if "real_ip_pp" in hj:
                            res["real_ip_pp"] = bool(hj.get("real_ip_pp"))
                        if hj.get("uptime_s") is not None:
                            res["uptime_s"] = int(hj.get("uptime_s") or 0)
        except Exception:
            try:
                raw_h.close()
            except Exception:
                pass
    except Exception:
        pass

    # 2) Vrai test WebSocket Upgrade /vless -> 101 Switching Protocols (valide aussi le VPS 8081)
    t0 = time.monotonic()
    try:
        raw = socket.create_connection((h, 443), timeout=timeout)
        try:
            s = ctx.wrap_socket(raw, server_hostname=h)
            s.settimeout(timeout)
            req = (
                f"GET {p} HTTP/1.1\r\n"
                f"Host: {h}\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                "Sec-WebSocket-Version: 13\r\n\r\n"
            ).encode("ascii")
            s.sendall(req)
            resp_b = s.recv(512)
            ms = round((time.monotonic() - t0) * 1000.0, 1)
            s.close()
            first_line = resp_b.decode("latin1", "replace").splitlines()[0] if resp_b else ""
            parts = first_line.split()
            code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
            res["status"] = code
            res["ms"] = ms
            if code == 101:
                res["ok"] = True
            else:
                res["err"] = first_line[:80] or "Aucune réponse WS"
        except Exception as ex:
            res["ms"] = round((time.monotonic() - t0) * 1000.0, 1)
            res["err"] = str(ex)[:80]
            try:
                raw.close()
            except Exception:
                pass
    except Exception as ex:
        res["ms"] = round((time.monotonic() - t0) * 1000.0, 1)
        res["err"] = str(ex)[:80]
    return res


def rank_all_relays(force=False, server_id=0, vps_id=0):
    """Teste en parallèle tous les relais VLESS actifs (filtrés par server_id ou vps_id) et retourne le classement."""
    from concurrent.futures import ThreadPoolExecutor

    now_t = int(time.time())
    if not force:
        try:
            cached_raw = get_setting("relay_ranking_cache", "")
            if cached_raw:
                cached = json.loads(cached_raw)
                if isinstance(cached, dict) and (now_t - int(cached.get("checked_at") or 0)) < 20:
                    items = cached.get("relays") or []
                    if server_id:
                        items = [x for x in items if int(x.get("server_id") or 0) == int(server_id)]
                    elif vps_id:
                        items = [x for x in items if int(x.get("vps_id") or 1) == int(vps_id)]
                    best_item = next((x for x in items if x.get("ok")), (items[0] if items else None))
                    return {
                        "ok": True,
                        "cached": True,
                        "checked_at": int(cached.get("checked_at") or now_t),
                        "best": best_item["host"] if best_item else "",
                        "best_info": best_item,
                        "relays": items,
                    }
        except Exception:
            pass

    srvs = query_all("SELECT id, name, country, protocol, vless_cfg, enabled, vps_id FROM servers WHERE enabled=TRUE AND LOWER(COALESCE(protocol,''))='vless' ORDER BY id ASC")
    tasks = []
    seen_pairs = set()
    for s in srvs:
        try:
            vc = json.loads((s["vless_cfg"] or "") or "{}")
        except Exception:
            vc = {}
        wpath = (vc.get("path") or "/vless") if isinstance(vc, dict) else "/vless"
        s_vid = int((s["vps_id"] if "vps_id" in s.keys() else 1) or 1)
        hosts = _srv_relay_hosts(s)
        for idx_h, rh in enumerate(hosts):
            key = (int(s["id"]), rh.lower())
            if key in seen_pairs:
                continue
            seen_pairs.add(key)
            tasks.append((int(s["id"]), s["name"] or f"Serveur #{s['id']}", rh, wpath, idx_h == 0, s_vid))

    if not tasks:
        return {"ok": True, "cached": False, "checked_at": now_t, "best": "", "best_info": None, "relays": []}

    unique_probes = {}
    for _, _, rh, wpath, _, _ in tasks:
        k = (rh.lower(), wpath)
        if k not in unique_probes:
            unique_probes[k] = (rh, wpath)

    probe_results = {}
    with ThreadPoolExecutor(max_workers=min(16, max(1, len(unique_probes)))) as ex:
        futs = {k: ex.submit(_probe_single_relay, rh, wpath, 3.2) for k, (rh, wpath) in unique_probes.items()}
        for k, fut in futs.items():
            try:
                probe_results[k] = fut.result(timeout=6.0)
            except Exception as ex_e:
                probe_results[k] = {"host": unique_probes[k][0], "ok": False, "status": 0, "ms": 9999.0, "engine": "", "active": None, "rss_mb": None, "rx_mb": None, "tx_mb": None, "uptime_s": None, "err": str(ex_e)[:80]}

    ranked = []
    for sid, sname, rh, wpath, is_prim, s_vid in tasks:
        pr = dict(probe_results.get((rh.lower(), wpath)) or {})
        pr["server_id"] = sid
        pr["server_name"] = sname
        pr["is_primary"] = is_prim
        pr["vps_id"] = s_vid
        if pr.get("ok"):
            ms = float(pr.get("ms") or 999.0)
            act = pr.get("active")
            eng = pr.get("engine") or ""
            # Pénalité légère et réaliste sur la charge ; forte pénalité si relais ancien sans télémétrie
            load_pen = (int(act) * 1.5) if act is not None else 800.0
            pp_pen = 120.0 if (eng == "node-turbo-v4" and pr.get("real_ip_pp") is False) else 0.0
            eng_bonus = -150.0 if eng == "node-turbo-v4" else (-60.0 if eng in ("node-turbo-v3", "go-native") else 0.0)
            pr["score"] = max(1.0, round(ms + load_pen + pp_pen + eng_bonus, 1))
            pr["grade"] = "fast" if ms < 400 else ("medium" if ms < 850 else "slow")
        else:
            pr["score"] = 99999.0
            pr["grade"] = "down"
        ranked.append(pr)

    ranked.sort(key=lambda x: (0 if x["ok"] else 1, x["score"], x["ms"], x["host"]))
    for i, item in enumerate(ranked, 1):
        item["rank"] = i

    try:
        set_setting("relay_ranking_cache", json.dumps({"checked_at": now_t, "relays": ranked}))
        db().commit()
    except Exception:
        try:
            db().rollback()
        except Exception:
            pass

    out_items = [
        dict(x) for x in ranked
        if (not server_id or int(x["server_id"]) == int(server_id))
        and (server_id or not vps_id or int(x.get("vps_id") or 1) == int(vps_id))
    ]
    for i, item in enumerate(out_items, 1):
        item["rank"] = i
    best_item = next((x for x in out_items if x.get("ok")), (out_items[0] if out_items else None))
    return {
        "ok": True,
        "cached": False,
        "checked_at": now_t,
        "best": best_item["host"] if best_item else "",
        "best_info": best_item,
        "relays": out_items,
    }


@app.get("/api/relays/rank")
def api_relays_rank():
    if not session.get("a") and not session.get("reseller_id"):
        return jsonify(ok=False, error="Authentification requise"), 401
    force = request.args.get("fresh") in ("1", "true", "yes")
    sid = parse_int(request.args.get("server_id"), 0)
    vid = parse_int(request.args.get("vps_id"), 0)
    if not vid and not sid:
        if session.get("a"):
            vid = current_vps_id()
        elif session.get("reseller_id"):
            r_row = query_one("SELECT vps_id FROM resellers WHERE id=%s", (session.get("reseller_id"),))
            vid = int((r_row["vps_id"] if r_row and "vps_id" in r_row.keys() else 1) or 1)
    data = rank_all_relays(force=force, server_id=sid, vps_id=vid)
    return jsonify(data)


def _parse_server_form(f):
    proto_raw = (f.get("protocol") or "ssh").strip().lower()
    proto = proto_raw if proto_raw in XRAY_PROTOCOLS else "ssh"
    is_xray = proto in XRAY_PROTOCOLS
    car_raw = (f.get("carrier_custom") or "").strip() or (f.get("carrier") or "all").strip()
    car = _clean_carrier(car_raw, allow_empty=False)
    default_port = _DEFAULT_PROTO_PORTS.get(proto, 443)
    port = parse_int(f.get("port"), default_port, 1, 65535)
    if proto in ("vless", "vmess"):
        u_val = (f.get("uuid") or f.get("user") or "").strip()
        p_val = ""
    elif proto == "wireguard":
        u_val = (f.get("wg_pub") or f.get("user") or "").strip()
        p_val = (f.get("wg_priv") or f.get("pass") or "").strip()
    elif proto in ("trojan", "shadowsocks", "hysteria2", "hysteria"):
        u_val = (f.get("user") or "").strip()
        p_val = (f.get("v2_pass") or f.get("pass") or "").strip()
    else:
        u_val = (f.get("user") or "").strip()
        p_val = f.get("pass") or ""
    vcfg = ""
    if is_xray:
        prim_host = _clean_relay_host(f.get("vless_host") or "")
        extra_hosts = _parse_relay_hosts(prim_host, f.get("vless_relays") or "")
        vcfg = json.dumps({
            "uuid": u_val if proto in ("vless", "vmess") else (f.get("uuid") or "").strip(),
            "alterId": parse_int(f.get("vmess_alter_id"), 0, 0, 65535),
            "security": (f.get("vless_security") or "tls").strip().lower(),
            "transport": (f.get("vless_transport") or "tcp").strip().lower(),
            "path": (f.get("vless_path") or "").strip(),
            "host_hdr": prim_host,
            "extra_hosts": extra_hosts,
            "encryption": (f.get("vless_enc") or ("auto" if proto == "vmess" else "none")).strip(),
            "flow": (f.get("vless_flow") or "").strip(),
            "fp": (f.get("vless_fp") or "").strip(),
            "alpn": (f.get("vless_alpn") or "").strip() or (
                "http/1.1" if (f.get("vless_transport") or "tcp").strip().lower() in ("ws", "httpupgrade")
                and (f.get("vless_security") or "tls").strip().lower() == "tls"
                else ""
            ),
            "allowInsecure": bool(f.get("allow_insecure")),
            "pinnedSha256": (f.get("pinned_sha256") or "").strip(),
            "verifyCertName": (f.get("verify_cert_name") or "").strip(),
            "finalmask": (f.get("finalmask") or "").strip(),
            "pbk": (f.get("vless_pbk") or "").strip(),
            "sid": (f.get("vless_sid") or "").strip(),
            "spx": (f.get("vless_spx") or "/").strip(),
            "method": (f.get("ss_method") or "aes-256-gcm").strip(),
            "password": p_val,
            "wgPriv": p_val if proto == "wireguard" else (f.get("wg_priv") or "").strip(),
            "wgPub": u_val if proto == "wireguard" else (f.get("wg_pub") or "").strip(),
            "wgAddr": (f.get("wg_addr") or "10.0.0.2/32").strip(),
            "antiDpi": bool(f.get("anti_dpi")),
            "dns": (f.get("vless_dns") or "").strip(),
        })
    return proto, car, u_val, p_val, port, vcfg


def _srv_ep(s, host_override=None):
    proto = ((s["protocol"] if "protocol" in s.keys() else None) or "ssh").lower()
    carrier = (s["carrier"] if "carrier" in s.keys() else None) or "all"
    ep = {
        "protocol": proto,
        "carrier": carrier,
        "host": s["host"],
        "port": s["port"],
        "user": s["ssh_user"],
        "pass": s["ssh_pass"],
        "payload": s["payload"] or "",
        "sni": s["sni"] or "",
        "mode": s["mode"] or "",
    }
    if proto in XRAY_PROTOCOLS:
        try:
            vcfg = json.loads((s["vless_cfg"] if "vless_cfg" in s.keys() else "") or "{}")
        except Exception:
            vcfg = {}
        if isinstance(vcfg, dict):
            vcfg = dict(vcfg)
            vcfg.pop("extra_hosts", None)
            if host_override:
                vcfg["host_hdr"] = host_override
            _tr = str(vcfg.get("transport") or "tcp").strip().lower()
            _sec = str(vcfg.get("security") or ("tls" if int(s["port"] or 0) == 443 else "none")).strip().lower()
            if _tr == "ws" and "?ed=" in str(vcfg.get("path") or ""):
                vcfg["path"] = str(vcfg.get("path") or "/vless").split("?", 1)[0] or "/vless"
            if _sec == "tls" and _tr in ("ws", "httpupgrade") and not str(vcfg.get("alpn") or "").strip():
                vcfg["alpn"] = "http/1.1"
            _srv_h = str(s["host"] or "").strip()
            _srv_sni = str(s["sni"] or "").strip()
            if (
                _sec == "tls"
                and not str(vcfg.get("verifyCertName") or "").strip()
                and _srv_h
                and _srv_sni
                and _srv_sni.lower() != _srv_h.lower()
                and not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", _srv_h)
            ):
                vcfg["verifyCertName"] = _srv_h
        ep["vless"] = vcfg
    return ep


def _srv_endpoints_for_client(s, seed="", preferred_relay=""):
    """Déploie tous les relais d'un serveur en plaçant le relais assigné à cet utilisateur en #1."""
    if not s:
        return []
    proto = ((s["protocol"] if "protocol" in s.keys() else None) or "ssh").lower()
    if proto in XRAY_PROTOCOLS:
        relays = _srv_relay_hosts(s)
        pref = _clean_relay_host(preferred_relay or "")
        if pref and relays and pref.lower() in {rh.lower() for rh in relays}:
            rest = [rh for rh in relays if rh.lower() != pref.lower()]
            return [_srv_ep(s, host_override=rh) for rh in ([pref] + rest)]
        if len(relays) > 1:
            idx = zlib.crc32(str(seed or "0").encode("utf-8")) % len(relays)
            rotated = relays[idx:] + relays[:idx]
            return [_srv_ep(s, host_override=rh) for rh in rotated]
    return [_srv_ep(s)]


def plan_priority_tier(gb=0, is_broadcast=False, plan_name=""):
    """Classe un forfait en niveau de priorité : 1=VIP/Haut forfait, 2=Intermédiaire, 3=Petit/Global."""
    if is_broadcast:
        return 3
    gb_val = float(gb or 0)
    pn = (plan_name or "").lower()
    if gb_val == 0 or gb_val >= 30 or any(k in pn for k in ("elite", "vip", "max", "ultra", "turbo")):
        return 1
    if gb_val >= 15 or any(k in pn for k in ("pro", "plus", "confort")):
        return 2
    return 3


def pick_priority_servers_for_config(cid=0, gb=0, is_broadcast=False, plan_name="", healthy_srvs=None):
    """Répartit les serveurs actifs (triés du plus rapide au plus lent) selon la priorité du forfait."""
    srvs = list(healthy_srvs) if healthy_srvs is not None else pick_best_servers(limit=20, ensure_fresh=False)
    if len(srvs) <= 1:
        return srvs
    tier = plan_priority_tier(gb=gb, is_broadcast=is_broadcast, plan_name=plan_name)
    idx_seed = abs(int(cid or 0))
    if tier == 1:
        primary = srvs[0]
        rest = [x for x in srvs if x["id"] != primary["id"]]
        return [primary] + rest
    if tier == 2:
        pool = srvs[:min(2, len(srvs))]
        primary = pool[idx_seed % len(pool)]
        rest = [x for x in srvs if x["id"] != primary["id"]]
        return [primary] + rest
    # Tier 3 (Starter / Global) : équilibrage sur les serveurs secondaires (#2..#N), avec #1 en dernier secours
    sec_pool = srvs[1:]
    primary = sec_pool[idx_seed % len(sec_pool)]
    rest_sec = [x for x in sec_pool if x["id"] != primary["id"]]
    return [primary] + rest_sec + [srvs[0]]


def cfg_payload(s, cid, exp, gb, client="", iat=0, down_mbps=0, up_mbps=0, plan_name="", backup_s=None, carrier="", group_name="", hwid="", preferred_relay=""):
    all_srvs = pick_best_servers(limit=50, ensure_fresh=False)
    srv_car = _clean_carrier((s["carrier"] if s and "carrier" in s.keys() else "") or "all", allow_empty=False)
    eff_car = _clean_carrier(carrier, allow_empty=True) or srv_car
    seed = f"{(hwid or '').strip().upper()}:{cid}" if hwid else str(cid or 0)
    ordered_srvs = []
    seen_ids = set()
    s_vid = int((s["vps_id"] if s and "vps_id" in s.keys() else 1) or 1)
    def _car_ok(cand):
        cc = _clean_carrier((cand["carrier"] if "carrier" in cand.keys() else "") or "all", allow_empty=False)
        c_vid = int((cand["vps_id"] if "vps_id" in cand.keys() else 1) or 1)
        # Empêcher une config d'un VPS d'embarquer les relais non-MTN d'un autre VPS
        if s_vid != c_vid and cc != "mtn":
            return False
        if eff_car == "all":
            return True
        return cc in ("all", eff_car)
    if s:
        ordered_srvs.append(s)
        seen_ids.add(s["id"])
    if backup_s and backup_s["id"] not in seen_ids and _car_ok(backup_s):
        ordered_srvs.append(backup_s)
        seen_ids.add(backup_s["id"])
    for cand in all_srvs:
        if cand["id"] not in seen_ids and _car_ok(cand):
            ordered_srvs.append(cand)
            seen_ids.add(cand["id"])

    expanded_eps = []
    seen_ep_keys = set()
    for srv_item in ordered_srvs:
        pref_r = preferred_relay if (s and srv_item["id"] == s["id"]) else ""
        for ep in _srv_endpoints_for_client(srv_item, seed=seed, preferred_relay=pref_r):
            hh = str((ep.get("vless") or {}).get("host_hdr") or "").strip().lower()
            ek = (ep.get("protocol", "ssh"), str(ep.get("host") or "").strip().lower(), int(ep.get("port") or 22), str(ep.get("user") or "").strip(), hh)
            if ek not in seen_ep_keys:
                seen_ep_keys.add(ek)
                expanded_eps.append(ep)

    data = {
        "cid": cid,
        "name": (client or "").strip() or BRAND_NAME,
        "host": s["host"],
        "port": s["port"],
        "user": s["ssh_user"],
        "pass": s["ssh_pass"],
        "payload": s["payload"] or "",
        "sni": s["sni"] or "",
        "mode": s["mode"] or "",
        "carrier": eff_car,
        "group_name": (group_name or "").strip(),
        "exp": exp,
        "gb": gb,
        "down_mbps": down_mbps or 0,
        "up_mbps": up_mbps or 0,
        "plan": plan_name or "",
        "iat": iat,
        "servers": expanded_eps,
    }
    if len(expanded_eps) > 1:
        data["backup"] = expanded_eps[1]
    return data


def gen_code9():
    while True:
        c = CODE_PREFIX + "-".join("".join(secrets.choice(CODE_ALPHA) for _ in range(4)) for _ in range(3))
        if not query_one("SELECT 1 FROM configs WHERE code9=%s", (c,)):
            return c


def gen_topup_code():
    while True:
        c = "DATA-" + "-".join("".join(secrets.choice(CODE_ALPHA) for _ in range(4)) for _ in range(2))
        if not query_one("SELECT 1 FROM codes WHERE code=%s", (c,)):
            return c


@app.template_filter("fcode")
def fcode(c):
    c = c or ""
    return c if "-" in c else (c[:3] + " " + c[3:6] + " " + c[6:]).strip()


@app.template_filter("fmt")
def fmt(b):
    b = max(0, int(b or 0))
    for u, s, d in (("Go", 1024**3, 2), ("Mo", MB, 1), ("Ko", 1024, 1)):
        if b >= s:
            return f"{b/s:.{d}f} {u}"
    return f"{b} o"


@app.template_filter("fmt_left")
def fmt_left(left, used=0):
    left = max(0, int(left or 0))
    if left >= 1024**3 and (used or 0) > 0:
        val = int((left / 1024**3) * 100) / 100
        return f"{val:.2f} Go"
    return fmt(left)


@app.template_filter("ts")
def ts_filter(v):
    n = parse_int(v, 0)
    if n <= 0:
        return "—"
    return datetime.fromtimestamp(n, tz=TZ_CMR).strftime("%d/%m/%Y %H:%M (CMR)")


def pending_requests_count():
    try:
        r = query_one("SELECT COUNT(*) AS c FROM support_requests WHERE status IN ('open','pending')")
        return int(r["c"] or 0) if r else 0
    except Exception:
        return 0


def pending_orders_count():
    try:
        r = query_one("SELECT COUNT(*) AS c FROM orders WHERE status='pending'")
        return int(r["c"] or 0) if r else 0
    except Exception:
        return 0


def pending_ads_count():
    try:
        r = query_one("SELECT COUNT(*) AS c FROM ads WHERE status='pending'")
        return int(r["c"] or 0) if r else 0
    except Exception:
        return 0


_DEFAULT_AD_PLANS = [
    {"days": 1, "label": "1 jour", "price": "500 FCFA"},
    {"days": 3, "label": "3 jours", "price": "1 200 FCFA"},
    {"days": 7, "label": "7 jours", "price": "2 500 FCFA"},
    {"days": 30, "label": "30 jours", "price": "8 000 FCFA"},
]


def get_ad_plans():
    try:
        raw = get_setting("ad_prices_json", "")
        if raw:
            arr = json.loads(raw)
            if isinstance(arr, list) and arr:
                return arr
    except Exception:
        pass
    return [dict(x) for x in _DEFAULT_AD_PLANS]


def get_active_ads():
    try:
        now_t = int(time.time())
        rows = query_all(
            "SELECT id, title, body, cta_label, cta_url, image_b64, duration_days, views, clicks, starts_at, expires_at "
            "FROM ads WHERE status='active' AND (expires_at=0 OR expires_at > %s) ORDER BY id DESC LIMIT 15",
            (now_t,),
        )
        return [dict(r) for r in rows]
    except Exception:
        return []


def get_site_config():
    try:
        return {
            "site_brand": get_setting("site_brand", BRAND_NAME) or BRAND_NAME,
            "login_subtitle": get_setting("login_subtitle", "Devs-Dylan Control Center"),
            "login_message": get_setting("login_message", ""),
            "login_phone": get_setting("login_phone", ""),
        }
    except Exception:
        return {
            "site_brand": BRAND_NAME,
            "login_subtitle": "Devs-Dylan Control Center",
            "login_message": "",
            "login_phone": "",
        }


def is_npv_global_blocked(vid=None):
    try:
        return get_setting(npv_global_block_key(vid), "0") == "1"
    except Exception:
        return False


def npv_sidebar_stats():
    try:
        vid = current_vps_id()
        sids = vps_server_ids(vid)
        blocked = is_npv_global_blocked(vid)
        rows = query_all("SELECT id, admin_id, reseller_id, server_id, state, revoked, expires, gb, used, online_ts FROM configs WHERE client_uuid IS NOT NULL AND client_uuid != ''")
        rows = [r for r in rows if is_cfg_in_vps(r, vid, sids)]
        if not is_superadmin():
            rows = [r for r in rows if can_admin_access_cfg(r)]
        now_t = int(time.time())
        active = 0
        online = 0
        for r in rows:
            if cstatus(r) == "actif":
                active += 1
                if int(r["online_ts"] or 0) > now_t:
                    online += 1
        return {"total": len(rows), "active": active, "online": online, "blocked": blocked}
    except Exception:
        return {"total": 0, "active": 0, "online": 0, "blocked": False}


app.jinja_env.globals.update(
    csrf_token=csrf_token,
    cstatus=cstatus,
    pending_orders_count=pending_orders_count,
    pending_ads_count=pending_ads_count,
    is_npv_global_blocked=is_npv_global_blocked,
    npv_sidebar_stats=npv_sidebar_stats,
    site_cfg=get_site_config,
    carrier_tabs=get_carrier_tabs,
    is_superadmin=is_superadmin,
    admin_quota=_admin_quota_info,
    pending_requests_count=pending_requests_count,
    current_vps_id=current_vps_id,
    current_vps=current_vps,
    vps_nodes=get_vps_nodes,
    get_vps_metrics=get_vps_metrics,
    BRAND_NAME=BRAND_NAME,
    SITE_VERSION=SITE_VERSION,
    ADMIN_USER=ADMIN_USER,
)


# ---------------------------------------------------------------------------
# API Mobile / Desktop VPN (Android, Ubuntu, Windows)
# ---------------------------------------------------------------------------
def _ver_tuple(v):
    nums = [int(x) for x in re.findall(r"\d+", str(v or "0"))[:4]]
    while len(nums) < 3:
        nums.append(0)
    return tuple(nums)


def get_update_info(platform, cur_ver=""):
    plat = (platform or "").strip().lower()
    if plat not in ("android", "ubuntu", "windows"):
        return None
    u = query_one("SELECT * FROM app_updates WHERE platform=%s", (plat,))
    if not u:
        return None
    below_min = bool(cur_ver and _ver_tuple(cur_ver) < _ver_tuple(u["min_version"]))
    below_latest = bool(cur_ver and _ver_tuple(cur_ver) < _ver_tuple(u["latest_version"]))
    deadline_at = int(u["deadline_at"] or 0)
    now_ts = int(time.time())
    needs_update = bool(u["force_update"] and (below_latest or below_min)) or below_min
    grace_active = bool(needs_update and deadline_at > 0 and now_ts < deadline_at)
    must_update = bool(needs_update and not grace_active)
    warning_update = bool(needs_update and grace_active)
    return {
        "platform": plat,
        "latest_version": u["latest_version"],
        "min_version": u["min_version"],
        "force_update": bool(u["force_update"]),
        "update_available": below_latest,
        "warning_update": warning_update,
        "must_update": must_update,
        "deadline_at": deadline_at,
        "seconds_left": max(0, deadline_at - now_ts) if grace_active else 0,
        "download_url": u["download_url"],
        "changelog": u["changelog"],
        "sha256": (u["sha256"] if "sha256" in u.keys() else "") or "",
    }


def _locked_status_payload(r, st, u_val):
    """Construit un payload verrouillé SANS aucun identifiant serveur pour afficher clairement
    'QUOTA ATTEINT' ou 'CONFIG EXPIRÉE' sur la carte de config dans l'application client.
    """
    orig_gb = float(r["gb"] or 0)
    is_quota = (st == "quota")
    label = "⛔ QUOTA ATTEINT" if is_quota else "⌛ CONFIG EXPIRÉE"
    return {
        "cid": int(r["id"]),
        "name": (r["client"] or "").strip() or BRAND_NAME,
        "host": "",
        "port": 0,
        "user": "",
        "pass": "",
        "payload": "",
        "sni": "",
        "mode": "",
        "carrier": _clean_carrier((r["carrier"] if "carrier" in r.keys() else "") or "all", allow_empty=False),
        "group_name": (r["group_name"] if "group_name" in r.keys() else "") or "",
        "exp": 1 if not is_quota else ts_of(r["expires"]),
        "gb": orig_gb,
        "down_mbps": 0,
        "up_mbps": 0,
        "plan": label,
        "status_label": "QUOTA ATTEINT" if is_quota else "CONFIG EXPIRÉE",
        "iat": ts_of(r["created"]),
        "servers": [],
    }


def get_assigned_configs(hwid, rebase_all=False, rebase_cids=None, platform=""):
    """Retourne les configs assignées à ce HWID, ses groupes, ses codes activés et les configs cadeaux globales.
    Durci :
    - Config active : renvoie la connexion restante exacte (jamais remise à zéro).
    - Config épuisée ('quota') ou expirée ('expire') : renvoie une fiche verrouillée sans identifiants serveur
      indiquant clairement 'QUOTA ATTEINT' ou 'CONFIG EXPIRÉE' selon le cas.
    """
    _ensure_config_admin_col()
    hw = (hwid or "").strip().upper()
    rebase_set = set(int(x) for x in (rebase_cids or []) if x)
    owners = _resolve_owner_hwids(hw, platform)
    if len(owners) > 1:
        rows = query_all(
            "SELECT DISTINCT c.* FROM configs c "
            "LEFT JOIN group_members gm ON gm.group_id = c.group_id AND gm.hwid IN (%s, %s) "
            "LEFT JOIN config_devices cd ON cd.config_id = c.id AND cd.hwid IN (%s, %s) "
            "WHERE c.hwid IN (%s, %s) OR c.is_broadcast=TRUE OR gm.hwid IS NOT NULL OR cd.hwid IS NOT NULL "
            "ORDER BY c.is_broadcast ASC, c.id DESC",
            (owners[0], owners[1], owners[0], owners[1], owners[0], owners[1]),
        )
    else:
        rows = query_all(
            "SELECT DISTINCT c.* FROM configs c "
            "LEFT JOIN group_members gm ON gm.group_id = c.group_id AND gm.hwid = %s "
            "LEFT JOIN config_devices cd ON cd.config_id = c.id AND cd.hwid = %s "
            "WHERE c.hwid=%s OR c.is_broadcast=TRUE OR gm.hwid IS NOT NULL OR cd.hwid IS NOT NULL "
            "ORDER BY c.is_broadcast ASC, c.id DESC",
            (hw, hw, hw),
        )
    out = []
    did_rebase = False
    now_t = int(time.time())
    for r in rows:
        st = cstatus(r)
        cid_i = int(r["id"])
        gb_val = float(r["gb"] or 0)
        u_val = cfg_used_for(r, hw)
        tot_b = int(gb_val * 1024**3) if gb_val > 0 else 0
        eff_st = "quota" if (st == "actif" and gb_val > 0 and u_val >= tot_b) else st

        if eff_st == "expire":
            # Dès qu'une config expire, elle disparaît du téléphone ; si l'admin prolonge sa date d'expiration, elle revient automatiquement à la sync suivante.
            continue

        if eff_st == "quota":
            # Ne pas encombrer avec les anciens cadeaux globaux ou de vieilles configs (>14 jours)
            if r["is_broadcast"]:
                continue
            ref_ts = max(ts_of(r["expires"]), ts_of(r["created"]))
            if ref_ts > 0 and (now_t - ref_ts) > 14 * 86400 and cid_i not in rebase_set:
                continue
            status_txt = "QUOTA ATTEINT"
            locked_blob = lock(_locked_status_payload(r, eff_st, u_val), hw)
            used_disp = max(u_val, tot_b) if tot_b > 0 else u_val
            left_disp = 0
            out.append({
                "cid": cid_i,
                "name": r["client"] or r["plan_name"] or (r["server_name"] or BRAND_NAME),
                "server_name": r["server_name"] or "",
                "state": eff_st,
                "status_label": status_txt,
                "message": status_txt,
                "rev": (r["rev"] or 1) + 9000,
                "expires": r["expires"] or "",
                "gb": gb_val,
                "original_gb": gb_val,
                "used": used_disp,
                "left_bytes": left_disp,
                "down_mbps": 0,
                "up_mbps": 0,
                "blob": locked_blob,
            })
            continue

        if eff_st not in ("actif", "pause"):
            continue
        srv = query_one("SELECT * FROM servers WHERE id=%s", (r["server_id"],))
        if not srv:
            continue
        if gb_val > 0 and (rebase_all or cid_i in rebase_set):
            base_u, dev_brev = _rebase_device_blob(r, hw, u_val, platform=platform)
            did_rebase = True
        else:
            base_u, dev_brev = _device_blob_state(cid_i, hw)
        qv = _client_quota_view(r, u_val, base_used=base_u)
        bsrv = resolve_backup_server(r, srv)
        blob = lock(
            cfg_payload(
                srv, cid_i, ts_of(r["expires"]), qv["blob_gb"], r["client"] or "",
                ts_of(r["created"]), r["down_mbps"] or 0, r["up_mbps"] or 0, r["plan_name"] or "",
                backup_s=bsrv,
                carrier=(r["carrier"] if "carrier" in r.keys() else "") or "",
                group_name=(r["group_name"] if "group_name" in r.keys() else "") or "",
                hwid=hw,
                preferred_relay=(r["relay_host"] if "relay_host" in r.keys() else "") or "",
            ),
            hw,
        )
        out.append({
            "cid": cid_i,
            "name": r["client"] or r["plan_name"] or srv["name"],
            "server_name": srv["name"],
            "state": eff_st,
            "rev": (r["rev"] or 1) + (srv["rev"] or 1) + dev_brev,
            "expires": r["expires"] or "",
            "gb": qv["blob_gb"],
            "original_gb": gb_val,
            "used": qv["assigned_used"],
            "left_bytes": qv["left_bytes"],
            "down_mbps": r["down_mbps"] or 0,
            "up_mbps": r["up_mbps"] or 0,
            "blob": blob,
        })
    if did_rebase:
        db().commit()
    return out


@app.get("/api/ping")
def api_ping():
    plat = request.args.get("platform", "")
    ver = request.args.get("version", "")
    upd = get_update_info(plat, ver) if plat else None
    return jsonify(ok=True, version=SITE_VERSION, brand=BRAND_NAME, update=upd)


@app.get("/api/app-update")
def api_app_update():
    plat = (request.args.get("platform") or "").strip().lower()
    ver = (request.args.get("version") or "").strip()
    upd = get_update_info(plat, ver)
    if not upd:
        return jsonify(ok=False, error="Plateforme invalide (android, ubuntu, windows)"), 400
    return jsonify(ok=True, **upd)


def device_block_response(d):
    if d["banned"]:
        return jsonify(ok=False, banned=True, force_disconnect=True, error="Appareil banni par l'administrateur", device_message=d["device_message"] or ""), 403
    if d["suspend_until"] and ts_of(d["suspend_until"]) > int(time.time()):
        return jsonify(
            ok=False, suspended=True, force_disconnect=True, suspend_until=d["suspend_until"],
            error=f"Appareil suspendu jusqu'au {d['suspend_until']}", device_message=d["device_message"] or "",
        ), 403
    return None


def get_socials():
    return {
        "whatsapp": get_setting("social_whatsapp", ""),
        "telegram": get_setting("social_telegram", ""),
        "facebook": get_setting("social_facebook", ""),
    }


def _country_flag(cc):
    """Convertit un code pays ISO-2 ('CM', 'FR') en emoji drapeau."""
    s = re.sub(r"[^A-Za-z]", "", str(cc or "")).upper()
    if len(s) != 2:
        return "🌐"
    return chr(0x1F1E6 + ord(s[0]) - 65) + chr(0x1F1E6 + ord(s[1]) - 65)


def _extract_request_geo():
    """Extrait l'IP et la géolocalisation depuis les en-têtes Edge Vercel/Cloudflare (latence 0 ms)."""
    from urllib.parse import unquote
    h = request.headers
    ip_raw = (h.get("CF-Connecting-IP") or h.get("X-Real-IP") or (h.get("X-Forwarded-For") or "").split(",")[0] or request.remote_addr or "").strip()
    ip_clean = re.sub(r"[^0-9a-fA-F:.]", "", ip_raw)[:45]
    cc = re.sub(r"[^A-Za-z]", "", (h.get("X-Vercel-IP-Country") or h.get("CF-IPCountry") or "")).upper()[:2]
    city_raw = (h.get("X-Vercel-IP-City") or h.get("CF-IPCity") or "").strip()
    try:
        city = unquote(city_raw)[:60].strip()
    except Exception:
        city = city_raw[:60].strip()
    region = re.sub(r"[^\w \-]", "", (h.get("X-Vercel-IP-Country-Region") or "").strip())[:32]
    lat = lon = None
    try:
        lt_s = (h.get("X-Vercel-IP-Latitude") or h.get("CF-IPLatitude") or "").strip()
        ln_s = (h.get("X-Vercel-IP-Longitude") or h.get("CF-IPLongitude") or "").strip()
        if lt_s and ln_s:
            lt_v, ln_v = float(lt_s), float(ln_s)
            if -90.0 <= lt_v <= 90.0 and -180.0 <= ln_v <= 180.0:
                lat, lon = round(lt_v, 4), round(ln_v, 4)
    except Exception:
        lat = lon = None
    return {"ip": ip_clean, "country": cc, "city": city, "region": region, "lat": lat, "lon": lon}


def _vps_ip_set():
    """Retourne l'ensemble des IPs connues de nos VPS (pour distinguer IP réelle vs sortie VPN)."""
    ips = set()
    try:
        for r in query_all("SELECT ip FROM vps_nodes"):
            v = (r["ip"] or "").strip()
            if v:
                ips.add(v)
    except Exception:
        pass
    return ips


def _save_device_geo(hwid, geo=None, is_connected=False):
    """Met à jour la dernière localisation réelle connue de l'appareil (ne l'écrase pas par l'IP de sortie VPN)."""
    hw = (hwid or "").strip().upper()
    if not HWID_RE.match(hw):
        return geo or _extract_request_geo()
    g = geo or _extract_request_geo()
    if not (g.get("ip") or g.get("country") or g.get("city")):
        return g
    via_vps = g.get("ip") in _vps_ip_set()
    # Si la requête passe par le VPN (ou est marquée connectée), on ne remplace pas la position réelle déjà connue
    try:
        if via_vps or is_connected:
            return g
        else:
            db().execute(
                "UPDATE devices SET "
                "last_ip=CASE WHEN %s!='' THEN %s ELSE last_ip END, "
                "last_country=CASE WHEN %s!='' THEN %s ELSE last_country END, "
                "last_city=CASE WHEN %s!='' THEN %s ELSE last_city END, "
                "last_region=CASE WHEN %s!='' THEN %s ELSE last_region END, "
                "last_lat=COALESCE(%s, last_lat), "
                "last_lon=COALESCE(%s, last_lon) "
                "WHERE hwid=%s",
                (g["ip"], g["ip"], g["country"], g["country"], g["city"], g["city"], g["region"], g["region"], g["lat"], g["lon"], hw),
            )
    except Exception:
        try:
            db().rollback()
        except Exception:
            pass
    return g


@app.post("/api/hello")
def api_hello():
    """Appelé au lancement du VPN (Android/Ubuntu/Windows): enregistre l'appareil, vérifie les MAJ obligatoires et pousse les configs assignées."""
    j = request.get_json(silent=True) or {}
    hwid = (j.get("hwid") or "").upper()
    if not HWID_RE.match(hwid):
        return jsonify(ok=False, error="HWID invalide"), 400
    if limited("h:" + hwid, 30):
        return jsonify(ok=False, error="Trop de requêtes"), 429
    d = device(hwid)
    _save_device_geo(hwid)
    db().commit()
    blk = device_block_response(d)
    if blk:
        return blk
    plat = (j.get("platform") or "").strip().lower()
    if plat:
        try:
            db().execute("UPDATE devices SET platform=%s WHERE hwid=%s", (plat[:20], hwid))
            db().commit()
        except Exception:
            pass
    ver = (j.get("version") or "").strip()
    upd = get_update_info(plat, ver) if plat else None
    force_disc = bool(upd and upd.get("must_update"))
    assigned = get_assigned_configs(hwid, rebase_all=True, platform=plat)
    return jsonify(
        ok=True, update=upd, assigned_configs=assigned, force_disconnect=force_disc, socials=get_socials(),
        ads=get_active_ads(), ad_plans=get_ad_plans(),
        announcement=get_setting("announcement", ""), device_message=d["device_message"] or "", **dj(d),
    )


@app.get("/api/status")
def api_status():
    hwid = (request.args.get("hwid") or "").upper()
    if not HWID_RE.match(hwid):
        return jsonify(ok=False, error="HWID invalide"), 400
    if limited("s:" + hwid, 30):
        return jsonify(ok=False, error="Trop de requêtes"), 429
    d = device(hwid)
    blk = device_block_response(d)
    if blk:
        return blk
    return jsonify(ok=True, device_message=d["device_message"] or "", **dj(d))


@app.post("/api/redeem")
def api_redeem():
    j = request.get_json(silent=True) or {}
    hwid = (j.get("hwid") or "").upper()
    code = (j.get("code") or "").strip().upper()
    if not HWID_RE.match(hwid) or not code:
        return jsonify(ok=False, error="Requête invalide"), 400
    if limited("r:" + hwid, 15):
        return jsonify(ok=False, error="Trop de tentatives, réessayez dans une minute"), 429
    blk = device_block_response(device(hwid))
    if blk:
        return blk

    # Durcissement réception code : extrait automatiquement BLK-USER-XXXX-XXXX-XXXX ou 9 chiffres même collés dans un message WhatsApp
    code_clean = code.replace("–", "-").replace("—", "-").replace("−", "-")
    m_blk = re.search(r"BLK[\s\-]*USER[\s\-]*([A-Z0-9]{4})[\s\-]*([A-Z0-9]{4})[\s\-]*([A-Z0-9]{4})", code_clean)
    norm = re.sub(r"[^A-Z0-9]", "", code_clean)
    prefix_norm = re.sub(r"[^A-Z0-9]", "", CODE_PREFIX.upper())
    lookup = None
    if m_blk:
        lookup = f"{CODE_PREFIX}{m_blk.group(1)}-{m_blk.group(2)}-{m_blk.group(3)}"
    elif len(norm) == 9 and norm.isdigit():
        lookup = norm
    elif norm.startswith(prefix_norm) and len(norm) == len(prefix_norm) + 12:
        tail = norm[len(prefix_norm):]
        lookup = f"{CODE_PREFIX}{tail[0:4]}-{tail[4:8]}-{tail[8:12]}"
    else:
        m_9 = re.search(r"\b(\d{9})\b", code_clean)
        if m_9:
            lookup = m_9.group(1)

    if lookup:
        r = query_one("SELECT * FROM configs WHERE code9=%s", (lookup,))
        plat_r = (j.get("platform") or "").strip().lower()
        owners_r = _resolve_owner_hwids(hwid, plat_r)
        if r and not is_shared(r) and r["hwid"] not in owners_r:
            r = None
        if not r:
            return jsonify(ok=False, error="Code invalide ou non destiné à cet appareil"), 400
        st = cstatus(r)
        if st == "revoque":
            return jsonify(ok=False, error="Fichier révoqué"), 403
        if st == "admin_off":
            return jsonify(ok=False, error="Configuration désactivée (compte administrateur suspendu)"), 403
        if st == "srvdel":
            return jsonify(ok=False, error=SRV_MSG, state="srvdel"), 410
        if st == "expire":
            return jsonify(ok=False, error="CONFIG EXPIRÉE", state="expire", status_label="CONFIG EXPIRÉE"), 400
        gb_r = r["gb"] or 0
        if gb_r > 0 and cfg_used_for(r, hwid) >= int(gb_r * 1024**3):
            return jsonify(ok=False, error="QUOTA ATTEINT", state="quota", status_label="QUOTA ATTEINT"), 403
        if is_shared(r) and not r["is_broadcast"] and not (r["group_id"] if "group_id" in r.keys() else None):
            known = query_one("SELECT device_type FROM config_devices WHERE config_id=%s AND hwid=%s", (r["id"], hwid))
            if not known:
                max_u = max(1, r["max_users"] or 1)
                n = query_one("SELECT COUNT(*) AS cnt FROM config_devices WHERE config_id=%s", (r["id"],))["cnt"]
                if n >= max_u:
                    return jsonify(ok=False, error="Nombre maximum d'appareils atteint pour ce code"), 403
                kind = device_kind(j.get("platform"))
                if max_u == 2:
                    same_kind = query_one(
                        "SELECT 1 FROM config_devices WHERE config_id=%s AND device_type=%s",
                        (r["id"], kind),
                    )
                    if same_kind:
                        label = "téléphone" if kind == "mobile" else "ordinateur"
                        return jsonify(ok=False, error=f"Ce code est déjà lié à un {label} (1 téléphone + 1 ordinateur max)"), 403
                db().execute(
                    "INSERT INTO config_devices(config_id,hwid,created,device_type) VALUES(%s,%s,%s,%s) ON CONFLICT DO NOTHING",
                    (r["id"], hwid, now(), kind),
                )
                db().commit()
        srv = query_one("SELECT * FROM servers WHERE id=%s", (r["server_id"],))
        if not srv:
            return jsonify(ok=False, error=SRV_MSG, state="srvdel"), 410
        u_redeem = cfg_used_for(r, hwid)
        base_u, dev_brev = _rebase_device_blob(r, hwid, u_redeem, platform=j.get("platform") or "")
        qv_redeem = _client_quota_view(r, u_redeem, base_used=base_u)
        db().commit()
        bsrv = resolve_backup_server(r, srv)
        blob = lock(
            cfg_payload(
                srv, r["id"], ts_of(r["expires"]), qv_redeem["blob_gb"], r["client"] or "",
                ts_of(r["created"]), r["down_mbps"] or 0, r["up_mbps"] or 0, r["plan_name"] or "",
                backup_s=bsrv,
                carrier=(r["carrier"] if "carrier" in r.keys() else "") or "",
                group_name=(r["group_name"] if "group_name" in r.keys() else "") or "",
                hwid=hwid,
                preferred_relay=(r["relay_host"] if "relay_host" in r.keys() else "") or "",
            ),
            hwid,
        )
        return jsonify(
            ok=True, blob=blob, gb=qv_redeem["blob_gb"], used=qv_redeem["assigned_used"],
            rev=(r["rev"] or 1) + (srv["rev"] or 1) + dev_brev,
            remaining_bytes=qv_redeem["left_bytes"], **dj(device(hwid)),
        )

    d_sync = device(hwid)
    blk = device_block_response(d_sync)
    if blk:
        return blk
    force_disc = bool(d_sync["force_kick"] and int(time.time()) - int(d_sync["force_kick"]) < 120)
    if force_disc:
        db().execute("UPDATE devices SET force_kick=0 WHERE hwid=%s", (hwid,))
    c = query_one("SELECT * FROM codes WHERE code=%s", (code,))
    if not c:
        return jsonify(ok=False, error="Code invalide"), 400
    if c["hwid"] != hwid:
        return jsonify(ok=False, error="Ce code n'est pas valable pour cet appareil"), 403
    if c["used_at"]:
        return jsonify(ok=False, error="Code déjà utilisé"), 400
    if c["expires"] and c["expires"] < now():
        return jsonify(ok=False, error="Code expiré"), 400

    add = c["mb"] * MB
    cur_c = db().execute("UPDATE codes SET used_at=%s WHERE code=%s AND used_at IS NULL", (now(), code))
    if not cur_c or getattr(cur_c, "rowcount", 0) != 1:
        db().rollback()
        return jsonify(ok=False, error="Code déjà utilisé"), 400
    db().execute('UPDATE devices SET total=total+%s, "left"="left"+%s WHERE hwid=%s', (add, add, hwid))
    db().commit()
    return jsonify(ok=True, force_disconnect=force_disc, **dj(device(hwid)))


def _mark_config_delivered(hwid, cids, platform=""):
    """Enregistre la confirmation de réception d'une ou plusieurs configs sur l'appareil (hwid)."""
    hw = (hwid or "").strip().upper()
    if not HWID_RE.match(hw) or not cids:
        return 0
    ts_now = now_sec()
    kind = device_kind(platform)
    marked = 0
    for raw_c in cids[:50]:
        c_id = parse_int(raw_c, default=0, min_val=1)
        if not c_id:
            continue
        r_cfg = get_cfg(c_id, hw)
        if not r_cfg:
            continue
        db().execute(
            "INSERT INTO config_devices(config_id,hwid,created,device_type,delivered_at) VALUES(%s,%s,%s,%s,%s) "
            "ON CONFLICT(config_id,hwid) DO UPDATE SET "
            "delivered_at=CASE WHEN COALESCE(config_devices.delivered_at,'')='' THEN EXCLUDED.delivered_at ELSE config_devices.delivered_at END",
            (c_id, hw, now(), kind, ts_now),
        )
        marked += 1
    if marked:
        db().commit()
    return marked


def get_delivery_map(cids):
    """Retourne {config_id: delivered_at_str} pour afficher le badge Reçue / En attente dans le panel."""
    ids = [int(x) for x in (cids or []) if x]
    if not ids:
        return {}
    try:
        ph = ",".join(["%s"] * len(ids))
        rows = query_all(
            f"SELECT config_id, MAX(COALESCE(delivered_at,'')) AS ack_at FROM config_devices "
            f"WHERE config_id IN ({ph}) AND COALESCE(delivered_at,'') != '' GROUP BY config_id",
            tuple(ids),
        )
        return {int(r["config_id"]): (r["ack_at"] or "") for r in rows if r["ack_at"]}
    except Exception:
        return {}


@app.post("/api/ack-config")
def api_ack_config():
    """Confirmation explicite de réception de config par l'application (après actualisation/sync)."""
    j = request.get_json(silent=True) or {}
    hwid = (j.get("hwid") or "").upper().strip()
    if not HWID_RE.match(hwid):
        return jsonify(ok=False, error="HWID invalide"), 400
    if limited("ack:" + hwid, 60):
        return jsonify(ok=False, error="Trop de requêtes"), 429
    blk = device_block_response(device(hwid))
    if blk:
        return blk
    raw_cids = j.get("cids") or []
    if not isinstance(raw_cids, list):
        single = parse_int(j.get("cid"), default=0, min_val=1)
        raw_cids = [single] if single else []
    elif j.get("cid"):
        single = parse_int(j.get("cid"), default=0, min_val=1)
        if single:
            raw_cids = list(raw_cids) + [single]
    plat = (j.get("platform") or "").strip().lower()
    marked = _mark_config_delivered(hwid, raw_cids, platform=plat)
    return jsonify(ok=True, acked=marked)


def _maybe_reset_daily_quotas(hwid=None):
    """Réinitialise à minuit (heure Cameroun) le quota des forfaits journaliers (ex: 1 Go/jour)."""
    today_cmr = datetime.now(TZ_CMR).strftime("%Y-%m-%d")
    try:
        if hwid:
            rows = query_all(
                "SELECT id, daily_gb, expires FROM configs "
                "WHERE revoked=FALSE AND COALESCE(daily_gb, 0) > 0 "
                "AND COALESCE(daily_reset_day, '') <> %s "
                "AND (hwid=%s OR id IN (SELECT config_id FROM config_devices WHERE hwid=%s) "
                "OR group_id IN (SELECT group_id FROM group_members WHERE hwid=%s))",
                (today_cmr, hwid, hwid, hwid),
            )
        else:
            rows = query_all(
                "SELECT id, daily_gb, expires FROM configs "
                "WHERE revoked=FALSE AND COALESCE(daily_gb, 0) > 0 "
                "AND COALESCE(daily_reset_day, '') <> %s",
                (today_cmr,),
            )
        if not rows:
            return
        now_s = now_sec()
        changed = False
        for r in rows:
            exp = (r["expires"] or "").strip()
            if exp and exp <= now_s:
                continue
            dgb = float(r["daily_gb"] or 0)
            if dgb <= 0:
                continue
            db().execute(
                "UPDATE configs SET used=0, gb=%s, daily_reset_day=%s, "
                "state=CASE WHEN state='quota' THEN 'actif' ELSE state END, "
                "rev=COALESCE(rev, 1)+1 WHERE id=%s",
                (dgb, today_cmr, r["id"]),
            )
            db().execute("UPDATE config_devices SET used=0, blob_base_used=0, blob_rev=COALESCE(blob_rev,0)+1 WHERE config_id=%s", (r["id"],))
            changed = True
        if changed:
            db().commit()
    except Exception:
        try:
            db().rollback()
        except Exception:
            pass


@app.post("/api/sync")
def api_sync():
    j = request.get_json(silent=True) or {}
    hwid = (j.get("hwid") or "").upper()
    if not HWID_RE.match(hwid):
        return jsonify(ok=False, error="HWID invalide"), 400
    if limited("y:" + hwid, 30):
        return jsonify(ok=False, error="Trop de requêtes"), 429
    _maybe_reset_daily_quotas(hwid)
    d_sync = device(hwid)
    blk = device_block_response(d_sync)
    if blk:
        return blk
    force_disc = bool(d_sync["force_kick"] and int(time.time()) - int(d_sync["force_kick"]) < 120)
    if force_disc:
        db().execute("UPDATE devices SET force_kick=0 WHERE hwid=%s", (hwid,))

    used = parse_int(j.get("used"), default=0, min_val=0, max_val=5 * 1024**3)
    cid = parse_int(j.get("cid"), default=0, min_val=0)
    cids = [v for x in (j.get("cids") or [])[:50] if (v := parse_int(x, default=None)) is not None]
    plat_in = (j.get("platform") or "").strip().lower()
    # Anti-double-comptage : ignorer un delta strictement identique envoyé à moins de 4s d'intervalle par le même appareil
    if used > 0 and cid > 0:
        _dup_key = f"sync_last_{hwid}_{cid}"
        _now_s = int(time.time())
        try:
            _prev_raw = get_setting(_dup_key, "")
            if _prev_raw and ":" in _prev_raw:
                _p_ts, _p_u = _prev_raw.split(":", 1)
                if (_now_s - int(_p_ts)) < 4 and int(_p_u) == used:
                    used = 0
            if used > 0:
                set_setting(_dup_key, f"{_now_s}:{used}")
        except Exception:
            try:
                db().rollback()
            except Exception:
                pass

    own = get_cfg(cid, hwid) if cid else None
    if cid and not own:
        cand = query_one("SELECT * FROM configs WHERE id=%s", (cid,))
        if cand and cstatus(cand) == "actif" and is_shared(cand) and not cand["is_broadcast"] and not (cand["group_id"] if "group_id" in cand.keys() else None):
            max_u = max(1, cand["max_users"] or 1)
            cnt_r = query_one("SELECT COUNT(*) AS cnt FROM config_devices WHERE config_id=%s", (cid,))
            kind_s = device_kind(plat_in)
            kind_ok = True
            if max_u == 2:
                kind_ok = not query_one("SELECT 1 FROM config_devices WHERE config_id=%s AND device_type=%s", (cid, kind_s))
            if kind_ok and (cnt_r["cnt"] if cnt_r else 0) < max_u:
                db().execute(
                    "INSERT INTO config_devices(config_id,hwid,created,device_type) VALUES(%s,%s,%s,%s) ON CONFLICT DO NOTHING",
                    (cid, hwid, now(), kind_s),
                )
                own = cand
    if used:
        db().execute('UPDATE devices SET "left"=GREATEST(0,"left"-%s), used_bytes=COALESCE(used_bytes,0)+%s WHERE hwid=%s', (used, used, hwid))
        if own:
            db().execute("UPDATE configs SET used=COALESCE(used,0)+%s WHERE id=%s", (used, cid))
            qmode = (own.get("quota_mode") or "common") if isinstance(own, dict) else (own["quota_mode"] if "quota_mode" in own.keys() else "common")
            is_personal = ((own["hwid"] or "").strip().upper() == hwid) and not (own["group_id"] if "group_id" in own.keys() else None) and not own["is_broadcast"]
            if qmode == "individual" or is_personal:
                db().execute(
                    "INSERT INTO config_devices(config_id,hwid,created,device_type,used) VALUES(%s,%s,%s,%s,%s) "
                    "ON CONFLICT(config_id,hwid) DO UPDATE SET used=COALESCE(config_devices.used,0)+EXCLUDED.used",
                    (cid, hwid, now(), device_kind(plat_in), used),
                )
        now_utc = datetime.now(timezone.utc)
        day_s = now_utc.strftime("%Y-%m-%d")
        hr = now_utc.hour
        bucket = f"{day_s} {hr:02d}"
        db().execute(
            "INSERT INTO traffic_logs(bucket,day,hour,bytes_used,sync_count) VALUES(%s,%s,%s,%s,1) "
            "ON CONFLICT(bucket) DO UPDATE SET bytes_used=traffic_logs.bytes_used+EXCLUDED.bytes_used, "
            "sync_count=traffic_logs.sync_count+1",
            (bucket, day_s, hr, used),
        )
    req_geo = _save_device_geo(hwid, is_connected=bool(j.get("connected")))
    if own:
        dev = re.sub(r"[^\w .\-+/()]", "", str(j.get("device") or ""))[:60].strip()
        online_until = int(time.time()) + 180 if j.get("connected") else 0
        db().execute(
            "INSERT INTO config_online(config_id,hwid,model,online_ts,last_seen,ip,country,city,region,lat,lon) "
            "VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) "
            "ON CONFLICT(config_id,hwid) DO UPDATE SET "
            "model=CASE WHEN EXCLUDED.model!='' THEN EXCLUDED.model ELSE config_online.model END, "
            "online_ts=EXCLUDED.online_ts, last_seen=EXCLUDED.last_seen, "
            "ip=CASE WHEN EXCLUDED.ip!='' THEN EXCLUDED.ip ELSE config_online.ip END, "
            "country=CASE WHEN EXCLUDED.country!='' THEN EXCLUDED.country ELSE config_online.country END, "
            "city=CASE WHEN EXCLUDED.city!='' THEN EXCLUDED.city ELSE config_online.city END, "
            "region=CASE WHEN EXCLUDED.region!='' THEN EXCLUDED.region ELSE config_online.region END, "
            "lat=COALESCE(EXCLUDED.lat, config_online.lat), "
            "lon=COALESCE(EXCLUDED.lon, config_online.lon)",
            (cid, hwid, dev, online_until, now(), req_geo["ip"], req_geo["country"], req_geo["city"], req_geo["region"], req_geo["lat"], req_geo["lon"]),
        )
        if j.get("connected"):
            db().execute("UPDATE configs SET online_ts=%s WHERE id=%s", (online_until, cid))
        elif not is_shared(own):
            db().execute("UPDATE configs SET online_ts=0 WHERE id=%s", (cid,))
    db().commit()

    # Confirmation de réception (ACK) : toute config présente dans `cids` ou `ack_cids` est marquée comme reçue
    ack_in = [v for x in (j.get("ack_cids") or [])[:50] if (v := parse_int(x, default=None)) is not None]
    confirm_cids = list(dict.fromkeys([c_id for c_id in (list(cids) + ack_in) if c_id > 0]))
    if confirm_cids:
        _mark_config_delivered(hwid, confirm_cids, platform=plat_in)

    # Durcissement anti-contournement :
    # 1. Toujours évaluer le cid actif même si un client modifié l'a omis de `cids`
    # 2. Toute config assignée absente de `cids` (suppression locale / réinstall) est rebasée au quota restant exact
    client_cid_set = set(cids)
    assigned_raw_ids = [
        int(x["id"]) for x in query_all(
            "SELECT DISTINCT c.id FROM configs c "
            "LEFT JOIN group_members gm ON gm.group_id = c.group_id AND gm.hwid = %s "
            "WHERE c.hwid=%s OR c.is_broadcast=TRUE OR gm.hwid IS NOT NULL",
            (hwid, hwid),
        )
    ]
    missing_assigned_cids = [x for x in assigned_raw_ids if x not in client_cid_set]
    want_refresh = bool(j.get("refresh"))
    assigned = (
        get_assigned_configs(
            hwid,
            rebase_all=want_refresh,
            rebase_cids=missing_assigned_cids,
            platform=plat_in,
        )
        if j.get("include_assigned", True)
        else []
    )

    eval_cids = list(cids)
    if cid > 0 and cid not in client_cid_set:
        eval_cids.append(cid)
    for item in assigned:
        acid = int(item["cid"])
        if acid not in eval_cids:
            eval_cids.append(acid)

    states, codes, quotas, messages, revs = {}, {}, {}, {}, {}
    known_revs = j.get("revs") or {}
    quota_exceeded_active = False
    active_blocked_reason = ""
    did_sync_rebase = False
    for c in eval_cids:
        r = get_cfg(c, hwid, platform=plat_in)
        st = cstatus(r) if r else "deleted"
        u_val = 0
        qv = None
        if r:
            g_val = float(r["gb"] or 0)
            tot = int(g_val * 1024**3)
            u_val = cfg_used_for(r, hwid)
            base_u, dev_brev = _device_blob_state(c, hwid)
            if g_val > 0 and u_val >= tot and st == "actif":
                st = "quota"
                if c == cid and cid > 0:
                    quota_exceeded_active = True
            qv = _client_quota_view(r, u_val, base_used=base_u)
            quotas[str(c)] = {
                "total_bytes": qv["total_bytes"],
                "left_bytes": qv["left_bytes"],
                "used_bytes": qv["used_bytes"],
                "consumed_bytes": qv["real_used_bytes"],
                "original_total_bytes": qv["real_total_bytes"],
                "real_total_bytes": qv["real_total_bytes"],
                "real_used_bytes": qv["real_used_bytes"],
                "unlimited": qv["unlimited"],
            }
        # Pour les clients VPN déjà installés, "admin_off" est exposé en "revoque" afin de bloquer immédiatement la connexion
        client_st = "revoque" if st == "admin_off" else st
        states[str(c)] = client_st
        if st == "quota":
            messages[str(c)] = "QUOTA ATTEINT"
        elif st == "expire":
            messages[str(c)] = "CONFIG EXPIRÉE"
        elif st == "srvdel":
            messages[str(c)] = SRV_MSG
        elif st == "admin_off":
            messages[str(c)] = "Configuration désactivée (administrateur suspendu)"
        elif st == "revoque":
            messages[str(c)] = "Configuration révoquée"
        if c == cid and cid > 0 and st in ("admin_off", "revoque", "srvdel", "deleted", "expire", "quota"):
            force_disc = True
            if st == "quota":
                quota_exceeded_active = True
                active_blocked_reason = "QUOTA ATTEINT"
            elif st == "admin_off":
                active_blocked_reason = "Configuration désactivée (compte administrateur suspendu)"
            elif st == "revoque":
                active_blocked_reason = "Configuration révoquée"
            elif st == "expire":
                active_blocked_reason = "CONFIG EXPIRÉE"
            elif st == "srvdel":
                active_blocked_reason = SRV_MSG
            else:
                active_blocked_reason = "Configuration supprimée ou non autorisée"
        if r and st in ("actif", "pause"):
            srv = query_one("SELECT * FROM servers WHERE id=%s", (r["server_id"],))
            if srv:
                base_u, dev_brev = _device_blob_state(c, hwid)
                cur_rev = (r["rev"] or 1) + (srv["rev"] or 1) + dev_brev
                revs[str(c)] = cur_rev
                rev_changed = str(c) in known_revs and parse_int(known_revs.get(str(c)), 0) != cur_rev
                # Ne JAMAIS renvoyer `codes[c]` (ni incrémenter `blob_rev`) pendant une session active pour un simple écart de trafic,
                # sinon les apps Android/Linux/Windows coupent et reconnectent le tunnel (« Nouvelle configuration serveur reçue »).
                # Le quota exact (y compris pool commun 50->49->44 Go) est mis à jour en continu via `quotas[c]`.
                # Le rebase chiffré du blob reste actif sur : Actualiser (`refresh`), changement réel serveur/config (`rev_changed`),
                # `/api/hello` (lancement), `/api/redeem` et ré-import (`missing_assigned_cids`).
                if want_refresh or rev_changed:
                    # Recalcule toujours le fichier avec la connexion restante exacte (anti-reset / anti-fraude)
                    if float(r["gb"] or 0) > 0:
                        base_u, dev_brev = _rebase_device_blob(r, hwid, u_val, platform=plat_in)
                        did_sync_rebase = True
                        cur_rev = (r["rev"] or 1) + (srv["rev"] or 1) + dev_brev
                        revs[str(c)] = cur_rev
                    qv = _client_quota_view(r, u_val, base_used=base_u)
                    quotas[str(c)] = {
                        "total_bytes": qv["total_bytes"],
                        "left_bytes": qv["left_bytes"],
                        "used_bytes": qv["used_bytes"],
                        "consumed_bytes": qv["real_used_bytes"],
                        "original_total_bytes": qv["real_total_bytes"],
                        "real_total_bytes": qv["real_total_bytes"],
                        "real_used_bytes": qv["real_used_bytes"],
                        "unlimited": qv["unlimited"],
                    }
                    bsrv = resolve_backup_server(r, srv)
                    codes[str(c)] = lock(
                        cfg_payload(
                            srv, c, ts_of(r["expires"]), qv["blob_gb"], r["client"] or "",
                            ts_of(r["created"]), r["down_mbps"] or 0, r["up_mbps"] or 0, r["plan_name"] or "",
                            backup_s=bsrv,
                            carrier=(r["carrier"] if "carrier" in r.keys() else "") or "",
                            group_name=(r["group_name"] if "group_name" in r.keys() else "") or "",
                            hwid=hwid,
                            preferred_relay=(r["relay_host"] if "relay_host" in r.keys() else "") or "",
                        ),
                        hwid,
                    )
    if did_sync_rebase:
        db().commit()
    plat = (j.get("platform") or "").strip().lower()
    if plat:
        try:
            db().execute("UPDATE devices SET platform=%s WHERE hwid=%s", (plat[:20], hwid))
            db().commit()
        except Exception:
            pass
    ver = (j.get("version") or "").strip()
    upd = get_update_info(plat, ver) if plat else None
    if upd and upd.get("must_update"):
        force_disc = True
    if quota_exceeded_active:
        force_disc = True
    d_final = device(hwid)
    return jsonify(
        ok=True, states=states, messages=messages, codes=codes, quotas=quotas,
        revs=revs, assigned_configs=assigned, update=upd, force_disconnect=force_disc,
        error=(active_blocked_reason or ("QUOTA ATTEINT" if quota_exceeded_active else "")),
        socials=get_socials(),
        ads=get_active_ads(), ad_plans=get_ad_plans(),
        announcement=get_setting("announcement", ""), device_message=d_final["device_message"] or "", **dj(d_final),
    )


def _ip_cgnat_bucket(ip_str):
    """Regroupe les IPs d'un même pool CGNAT mobile (/20 IPv4, ou /15 pour Orange CM 102.244-245.x) pour éviter les faux positifs 4G."""
    s = (ip_str or "").strip()
    parts = s.split(".")
    if len(parts) == 4:
        try:
            a, b, c, d = (int(x) for x in parts)
            if all(0 <= v <= 255 for v in (a, b, c, d)):
                if a == 102 and b in (244, 245):
                    return "102.244.0.0/15"
                return f"{a}.{b}.{c & 0xF0}.0/20"
        except Exception:
            pass
    return s


def _validate_srv_relay(srv, raw_relay):
    """Retourne le relai uniquement s'il appartient à ce serveur (évite toute fuite VPS #1 <-> VPS #2)."""
    rh = _clean_relay_host(raw_relay or "")
    if not rh or not srv:
        return ""
    allowed = {x.lower() for x in _srv_relay_hosts(srv)}
    if allowed and rh not in allowed:
        return ""
    return rh if allowed else ""


def pick_balanced_relay(srv, extra_counts=None):
    """Répartit automatiquement les clients sur le relai le moins chargé du serveur (équilibrage de charge)."""
    if not srv:
        return ""
    relays = _srv_relay_hosts(srv)
    if not relays:
        return ""
    if len(relays) == 1:
        return relays[0]
    counts = {r.lower(): 0 for r in relays}
    try:
        rows_c = query_all(
            "SELECT LOWER(COALESCE(relay_host,'')) AS rh, COUNT(*) AS c FROM configs "
            "WHERE server_id=%s AND NOT revoked AND COALESCE(state,'actif')='actif' AND COALESCE(relay_host,'')<>'' "
            "GROUP BY LOWER(COALESCE(relay_host,''))",
            (int(srv["id"]),),
        )
        for row_c in rows_c:
            k = (row_c["rh"] or "").strip().lower()
            if k in counts:
                counts[k] = int(row_c["c"] or 0)
    except Exception:
        pass
    if extra_counts:
        for k, v in extra_counts.items():
            kl = str(k or "").strip().lower()
            if kl in counts:
                counts[kl] += int(v or 0)
    best_r = min(relays, key=lambda r: (counts.get(r.lower(), 0), relays.index(r)))
    if extra_counts is not None:
        extra_counts[best_r.lower()] = extra_counts.get(best_r.lower(), 0) + 1
    return best_r


def _run_panel_self_heal(now_ts=None):
    """Maintenance silencieuse toutes les 5 min : nettoie expire/quota, répare les forfaits /jour et déclenche le reset quotidien."""
    ts = int(now_ts or time.time())
    try:
        last_h = parse_int(get_setting("self_heal_ts", "0"), 0)
        if (ts - last_h) < 300:
            return
        set_setting("self_heal_ts", str(ts))
        _maybe_reset_daily_quotas()
        now_s = now_sec()
        # 1. Passer proprement les configs expirées de 'actif' -> 'expire'
        db().execute(
            "UPDATE configs SET state='expire', online_ts=0 "
            "WHERE NOT revoked AND COALESCE(state,'actif')='actif' "
            "AND expires IS NOT NULL AND expires<>'' AND expires <= %s",
            (now_s,),
        )
        # 4. Passer proprement les configs communes/personnelles épuisées de 'actif' -> 'quota'
        db().execute(
            "UPDATE configs SET state='quota', online_ts=0 "
            "WHERE NOT revoked AND COALESCE(state,'actif')='actif' "
            "AND group_id IS NULL AND COALESCE(daily_gb,0)<=0 "
            "AND COALESCE(quota_mode,'common')='common' "
            "AND COALESCE(gb,0)>0 AND COALESCE(used,0) >= gb * 1073741824.0"
        )
        # 5. Nettoyage automatique des entrées orphelines (devices révoqués, online orphelins, clés sync_last_* périmées)
        db().execute(
            "DELETE FROM config_devices "
            "WHERE config_id IN (SELECT id FROM configs WHERE revoked=TRUE)"
        )
        db().execute(
            "DELETE FROM config_online "
            "WHERE config_id NOT IN (SELECT id FROM configs WHERE NOT revoked)"
        )
        db().execute(
            "DELETE FROM app_settings "
            "WHERE key LIKE %s "
            "AND (split_part(value, ':', 1) !~ '^[0-9]+$' "
            "OR split_part(value, ':', 1)::bigint < %s)",
            ("sync_last_%", ts - 60),
        )
    except Exception:
        try:
            db().rollback()
        except Exception:
            pass


@app.post("/api/vps/npv-sync")
def api_vps_npv_sync():
    """Synchronisation bidirectionnelle ultra-rapide (delta hash + batch) avec le gardien Xray sur le VPS."""
    _ensure_config_admin_col()
    expected = get_vps_sync_secret()
    got = (request.headers.get("X-VPS-Secret") or "").strip()
    if not got or not secrets.compare_digest(got, expected):
        return jsonify(ok=False, error="Unauthorized"), 403
    j = request.get_json(silent=True) or {}
    req_vps_id = parse_int(j.get("vps_id"), 1, 1, 99)
    vps_sids = vps_server_ids(req_vps_id)
    usage = j.get("usage") or {}
    share_alerts = j.get("share_alerts") or {}
    online_list = [str(x).strip().lower() for x in (j.get("online") or []) if str(x).strip()]
    online_set = set(online_list)
    client_hash = str(j.get("active_hash") or "").strip()
    now_ts = int(time.time())
    now_utc = datetime.now(timezone.utc)
    day_s = now_utc.strftime("%Y-%m-%d")
    hr = now_utc.hour
    bucket = f"{day_s} {hr:02d}"

    # Charge uniquement les configs NPV appartenant à CE VPS (isolation stricte VPS #1 / VPS #2)
    npv_rows = [
        r for r in query_all("SELECT * FROM configs WHERE client_uuid IS NOT NULL AND client_uuid != ''")
        if is_cfg_in_vps(r, req_vps_id, vps_sids)
    ]
    uuid_to_row = {(r["client_uuid"] or "").strip().lower(): dict(r) for r in npv_rows if (r["client_uuid"] or "").strip()}

    # Traitement des alertes anti-partage multi-IP remontées par le gardien VPS
    alerts_processed = 0
    if isinstance(share_alerts, dict) and share_alerts:
        for raw_u, info in share_alerts.items():
            u_str = str(raw_u or "").strip().lower()
            r_hit = uuid_to_row.get(u_str)
            if not r_hit:
                continue
            ips_raw = info.get("ips") if isinstance(info, dict) else []
            # Ignore les IPs privées / boucle locale / Google Cloud Run (34.* / 35.*) lors des bascules port 8081/8082
            def _is_ignored_ip(ip_val):
                lo = ip_val.lower()
                if lo.startswith(("127.", "::1", "34.", "35.", "10.", "192.168.", "fe80:", "fc", "fd")):
                    return True
                if lo.startswith("172."):
                    try:
                        oct2 = int(lo.split(".")[1])
                        if 16 <= oct2 <= 31:
                            return True
                    except Exception:
                        pass
                return False

            clean_ips = [
                ip_c for ip_c in (
                    re.sub(r"[^0-9a-fA-F:.]", "", str(x))[:45] for x in (ips_raw or []) if str(x).strip()
                )
                if ip_c and not _is_ignored_ip(ip_c)
            ][:8]
            max_ip_v = parse_int(info.get("max_ip") if isinstance(info, dict) else 1, 1, 1, 50)
            # Regroupe par sous-réseau CGNAT /20 (ex: 102.244.43.x et 102.244.45.x = même opérateur 4G)
            distinct_buckets = {_ip_cgnat_bucket(x) for x in clean_ips}
            if len(distinct_buckets) <= max_ip_v:
                continue
            cnt_ips = len(distinct_buckets)
            ts_v = parse_int(info.get("ts") if isinstance(info, dict) else now_ts, now_ts)
            # Tolérance anti faux-positif (bascule 3G/4G/Wi-Fi) :
            # exige 2 détections consécutives en moins de 5 min avant de suspendre automatiquement la config.
            prev_strikes = 0
            prev_ts = 0
            try:
                prev_raw = json.loads(r_hit.get("share_alert") or "{}")
                if isinstance(prev_raw, dict) and prev_raw.get("pending"):
                    prev_strikes = int(prev_raw.get("strikes") or 0)
                    prev_ts = int(prev_raw.get("ts") or 0)
            except Exception:
                prev_strikes = 0
            if now_ts - prev_ts > 300:
                prev_strikes = 0
            new_strikes = prev_strikes + 1
            if new_strikes < 2:
                warn_payload = json.dumps({
                    "ips": clean_ips,
                    "count": cnt_ips,
                    "max_ip": max_ip_v,
                    "ts": ts_v,
                    "at": now_sec(),
                    "pending": True,
                    "strikes": new_strikes,
                }, separators=(",", ":"))
                db().execute(
                    "UPDATE configs SET share_alert=%s WHERE id=%s AND revoked=FALSE AND state='actif'",
                    (warn_payload, r_hit["id"]),
                )
                r_hit["share_alert"] = warn_payload
                continue
            alert_payload = json.dumps({
                "ips": clean_ips,
                "count": cnt_ips,
                "max_ip": max_ip_v,
                "ts": ts_v,
                "at": now_sec(),
            }, separators=(",", ":"))
            db().execute(
                "UPDATE configs SET state='pause', online_ts=0, share_alert=%s WHERE id=%s AND revoked=FALSE AND state NOT IN ('revoque','srvdel')",
                (alert_payload, r_hit["id"]),
            )
            r_hit["state"] = "pause"
            r_hit["online_ts"] = 0
            r_hit["share_alert"] = alert_payload
            cname_a = (r_hit.get("client") or f"NPV #{r_hit['id']}")[:60]
            db().execute(
                "INSERT INTO audit_logs(action,target,detail,admin_id,created) VALUES(%s,%s,%s,%s,%s)",
                ("Partage NPV détecté", cname_a, f"Auto-bloqué après 2 vérifications ({cnt_ips} IPs simultanées : {', '.join(clean_ips[:4])})", int(r_hit.get("admin_id") or 0), now_sec()),
            )
            alerts_processed += 1

    total_added = 0
    if isinstance(usage, dict) and usage:
        for raw_u, raw_b in usage.items():
            u_str = str(raw_u or "").strip().lower()
            delta = parse_int(raw_b, default=0, min_val=0, max_val=20 * 1024**3)
            if not u_str or delta <= 0:
                continue
            r_hit = uuid_to_row.get(u_str)
            if r_hit:
                db().execute("UPDATE configs SET used=COALESCE(used,0)+%s WHERE id=%s", (delta, r_hit["id"]))
                r_hit["used"] = int(r_hit.get("used") or 0) + delta
                total_added += delta
    if total_added > 0:
        db().execute(
            "INSERT INTO traffic_logs(bucket,day,hour,bytes_used,sync_count) VALUES(%s,%s,%s,%s,1) "
            "ON CONFLICT(bucket) DO UPDATE SET bytes_used=traffic_logs.bytes_used+EXCLUDED.bytes_used, "
            "sync_count=traffic_logs.sync_count+1",
            (bucket, day_s, hr, total_added),
        )

    active_users = []
    seen_uuids = set()
    # 1. Toujours conserver les UUIDs principaux des serveurs VLESS actifs de CE VPS (app Devs-Vpn)
    for srv in query_all("SELECT id, name, ssh_user, protocol, vless_cfg, vps_id FROM servers WHERE enabled=TRUE"):
        s_vid = int((srv["vps_id"] if "vps_id" in srv.keys() else 1) or 1)
        if s_vid != req_vps_id:
            continue
        if ((srv["protocol"] if "protocol" in srv.keys() else "") or "").lower() == "vless":
            mu = ""
            try:
                mu = str((json.loads(srv["vless_cfg"] or "{}") or {}).get("uuid") or "").strip().lower()
            except Exception:
                mu = ""
            if not mu:
                mu = (srv["ssh_user"] or "").strip().lower()
            if mu and mu not in seen_uuids:
                seen_uuids.add(mu)
                active_users.append({"id": mu, "email": f"master_{srv['id']}@devsvpn", "master": True})

    # 2. Autoriser uniquement les clients NPV actifs et non épuisés de CE VPS (sauf si blocage global NPV actif sur ce VPS)
    npv_blocked = is_npv_global_blocked(req_vps_id)
    online_cids = []
    offline_cids = []
    for cu, r in uuid_to_row.items():
        if npv_blocked:
            if int(r.get("online_ts") or 0) > 0:
                offline_cids.append(r["id"])
            continue
        st = cstatus(r)
        gb_v = float(r.get("gb") or 0)
        u_v = int(r.get("used") or 0)
        exhausted = gb_v > 0 and u_v >= int(gb_v * 1024**3)
        if st == "actif" and not exhausted:
            if cu in online_set:
                online_cids.append(r["id"])
            if cu not in seen_uuids:
                seen_uuids.add(cu)
                active_users.append({
                    "id": cu,
                    "email": f"npv_{r['id']}@{cu[:8]}",
                    "cid": r["id"],
                    "max_ip": max(1, int(r.get("max_users") or 1)),
                    "master": False,
                })
        else:
            if int(r.get("online_ts") or 0) > 0:
                offline_cids.append(r["id"])

    for cid_on in online_cids:
        db().execute("UPDATE configs SET online_ts=%s WHERE id=%s", (now_ts + 90, cid_on))
    for cid_off in offline_cids:
        db().execute("UPDATE configs SET online_ts=0 WHERE id=%s", (cid_off,))
    set_setting(vps_sync_ts_key(req_vps_id), str(now_ts))
    _run_panel_self_heal(now_ts)
    raw_metrics = j.get("metrics")
    if isinstance(raw_metrics, dict):
        clean_m = {
            "cpu_pct": round(max(0.0, min(100.0, parse_float(raw_metrics.get("cpu_pct"), 0.0))), 1),
            "cores": parse_int(raw_metrics.get("cores"), 1, 1, 256),
            "ram_used_mb": parse_int(raw_metrics.get("ram_used_mb"), 0, 0),
            "ram_total_mb": parse_int(raw_metrics.get("ram_total_mb"), 0, 0),
            "ram_pct": round(max(0.0, min(100.0, parse_float(raw_metrics.get("ram_pct"), 0.0))), 1),
            "disk_pct": round(max(0.0, min(100.0, parse_float(raw_metrics.get("disk_pct"), 0.0))), 1),
            "load1": round(max(0.0, parse_float(raw_metrics.get("load1"), 0.0)), 2),
            "load5": round(max(0.0, parse_float(raw_metrics.get("load5"), 0.0)), 2),
            "load15": round(max(0.0, parse_float(raw_metrics.get("load15"), 0.0)), 2),
            "estab": parse_int(raw_metrics.get("estab"), 0, 0),
            "uptime_s": parse_int(raw_metrics.get("uptime_s"), 0, 0),
            "xray_rss_mb": parse_int(raw_metrics.get("xray_rss_mb"), 0, 0),
            "ts": now_ts,
        }
        set_setting(vps_metrics_key(req_vps_id), json.dumps(clean_m, separators=(",", ":")))
    db().commit()

    active_users.sort(key=lambda x: x["id"])
    sig_src = "|".join(f"{x['id']}:{x['email']}:{x.get('max_ip', 0)}" for x in active_users)
    active_hash = hashlib.sha256(sig_src.encode("utf-8")).hexdigest()[:16]
    if client_hash and client_hash == active_hash and alerts_processed == 0:
        return jsonify(
            ok=True, unchanged=True, active_hash=active_hash, vps_id=req_vps_id,
            count=len(active_users), synced_bytes=total_added,
            alerts_processed=alerts_processed, npv_global_blocked=npv_blocked,
        )
    return jsonify(
        ok=True, unchanged=False, active_hash=active_hash, active_users=active_users, vps_id=req_vps_id,
        count=len(active_users), synced_bytes=total_added,
        alerts_processed=alerts_processed, npv_global_blocked=npv_blocked,
    )


@app.get("/api/ads/active")
def api_ads_active():
    return jsonify(ok=True, ads=get_active_ads(), ad_plans=get_ad_plans(), payment=get_payment_settings())


@app.get("/api/ads/my")
def api_ads_my():
    hwid = (request.args.get("hwid") or "").strip().upper()
    if not HWID_RE.match(hwid):
        return jsonify(ok=False, error="HWID invalide"), 400
    rows = query_all(
        "SELECT id, title, body, cta_label, cta_url, duration_days, payment_method, sender_phone, status, admin_note, views, clicks, starts_at, expires_at, created "
        "FROM ads WHERE hwid=%s ORDER BY id DESC LIMIT 30",
        (hwid,),
    )
    return jsonify(ok=True, ads=[dict(r) for r in rows], ad_plans=get_ad_plans(), payment=get_payment_settings())


@app.post("/api/ads/submit")
def api_ads_submit():
    j = request.get_json(silent=True) or {}
    hwid = (j.get("hwid") or "").strip().upper()
    if not HWID_RE.match(hwid):
        return jsonify(ok=False, error="HWID invalide"), 400
    if limited("adsub:" + hwid, 10):
        return jsonify(ok=False, error="Trop de demandes, réessayez plus tard"), 429
    title = (j.get("title") or "").strip()[:90]
    body = (j.get("body") or "").strip()[:320]
    cta_label = (j.get("cta_label") or "Voir l'offre").strip()[:32] or "Voir l'offre"
    cta_url = (j.get("cta_url") or "").strip()[:400]
    if cta_url and not cta_url.lower().startswith(("http://", "https://", "tel:", "tg://")):
        cta_url = "https://" + cta_url
    days = parse_int(j.get("duration_days"), 7, 1, 90)
    pm = (j.get("payment_method") or "OM").strip().upper()
    if pm not in ("OM", "MOMO"):
        pm = "OM"
    phone = (j.get("sender_phone") or "").strip()[:40]
    img = (j.get("image_b64") or "").strip()[:450000]
    proof = (j.get("proof_b64") or "").strip()[:450000]
    if not title or not body:
        return jsonify(ok=False, error="Titre et texte publicitaire requis"), 400
    db().execute(
        "INSERT INTO ads(hwid,title,body,cta_label,cta_url,image_b64,duration_days,payment_method,sender_phone,proof_b64,status,created) "
        "VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,'pending',%s)",
        (hwid, title, body, cta_label, cta_url, img, days, pm, phone, proof, now_sec()),
    )
    row_id = query_one("SELECT id FROM ads WHERE hwid=%s ORDER BY id DESC LIMIT 1", (hwid,))
    audit("Demande pub client", title, f"{hwid} · {days}j · {pm}")
    db().commit()
    return jsonify(ok=True, ad_id=int(row_id["id"]) if row_id else 0)


@app.post("/api/ads/<int:ad_id>/event")
def api_ad_event(ad_id):
    j = request.get_json(silent=True) or {}
    ev = (j.get("type") or "").strip().lower()
    if ev == "click":
        db().execute("UPDATE ads SET clicks=COALESCE(clicks,0)+1 WHERE id=%s", (ad_id,))
    elif ev == "view":
        db().execute("UPDATE ads SET views=COALESCE(views,0)+1 WHERE id=%s", (ad_id,))
    else:
        return jsonify(ok=False, error="Type invalide"), 400
    db().commit()
    return jsonify(ok=True)


@app.route("/ads", methods=["GET", "POST"])
@superadmin
def ads_mgmt():
    msg = ""
    if request.method == "POST":
        if not verify_csrf():
            return "CSRF invalide", 403
        f = request.form
        now_t = int(time.time())
        if "add_ad" in f:
            title = (f.get("title") or "").strip()[:90]
            body = (f.get("body") or "").strip()[:320]
            cta_label = (f.get("cta_label") or "Voir l'offre").strip()[:32] or "Voir l'offre"
            cta_url = (f.get("cta_url") or "").strip()[:400]
            if cta_url and not cta_url.lower().startswith(("http://", "https://", "tel:", "tg://")):
                cta_url = "https://" + cta_url
            days = parse_int(f.get("duration_days"), 7, 0, 365)
            img_val = (f.get("image_url") or "").strip()[:400]
            img_file = request.files.get("image_file")
            if img_file and img_file.filename:
                raw_i = img_file.read(350 * 1024)
                if raw_i:
                    mime = img_file.mimetype or "image/jpeg"
                    img_val = f"data:{mime};base64," + base64.b64encode(raw_i).decode("ascii")
            if title and body:
                exp_t = (now_t + days * 86400) if days > 0 else 0
                db().execute(
                    "INSERT INTO ads(hwid,title,body,cta_label,cta_url,image_b64,duration_days,payment_method,sender_phone,status,starts_at,expires_at,created) "
                    "VALUES('ADMIN',%s,%s,%s,%s,%s,%s,'ADMIN','','active',%s,%s,%s)",
                    (title, body, cta_label, cta_url, img_val, days, now_t, exp_t, now_sec()),
                )
                audit("Publicité ajoutée", title, f"{days}j" if days else "Illimitée")
                db().commit()
                msg = "Publicité publiée et diffusée sur toutes les apps !"
        elif "save_prices" in f:
            plans_new = []
            for d_def, lbl in ((1, "1 jour"), (3, "3 jours"), (7, "7 jours"), (30, "30 jours")):
                pr = (f.get(f"price_{d_def}") or "").strip()[:40]
                if pr:
                    plans_new.append({"days": d_def, "label": lbl, "price": pr})
            if plans_new:
                set_setting("ad_prices_json", json.dumps(plans_new, ensure_ascii=False))
                audit("Tarifs publicités", ", ".join(f"{x['days']}j={x['price']}" for x in plans_new))
                db().commit()
                msg = "Tarifs publicitaires enregistrés !"
        elif f.get("approve"):
            aid = parse_int(f["approve"], 0)
            row_a = query_one("SELECT duration_days, title FROM ads WHERE id=%s", (aid,))
            if row_a:
                days_a = max(1, int(row_a["duration_days"] or 7))
                note_a = (f.get("admin_note") or "Validée et diffusée").strip()[:200]
                db().execute(
                    "UPDATE ads SET status='active', starts_at=%s, expires_at=%s, admin_note=%s WHERE id=%s",
                    (now_t, now_t + days_a * 86400, note_a, aid),
                )
                audit("Pub approuvée", row_a["title"], f"{days_a}j")
                db().commit()
                msg = f"Publicité « {row_a['title']} » validée et diffusée !"
        elif f.get("reject"):
            aid = parse_int(f["reject"], 0)
            note_r = (f.get("admin_note") or "Refusée par l'administrateur").strip()[:200]
            db().execute("UPDATE ads SET status='rejected', admin_note=%s WHERE id=%s", (note_r, aid))
            audit("Pub refusée", f"ID {aid}", note_r)
            db().commit()
            msg = "Demande refusée."
        elif f.get("toggle"):
            aid = parse_int(f["toggle"], 0)
            db().execute("UPDATE ads SET status=CASE WHEN status='active' THEN 'paused' ELSE 'active' END WHERE id=%s", (aid,))
            audit("Statut pub modifié", f"ID {aid}")
            db().commit()
        elif f.get("extend"):
            aid = parse_int(f["extend"], 0)
            row_e = query_one("SELECT expires_at FROM ads WHERE id=%s", (aid,))
            if row_e:
                base_e = max(now_t, int(row_e["expires_at"] or 0))
                db().execute("UPDATE ads SET expires_at=%s, status='active' WHERE id=%s", (base_e + 7 * 86400, aid))
                audit("Pub prolongée +7j", f"ID {aid}")
                db().commit()
        elif f.get("del"):
            aid = parse_int(f["del"], 0)
            db().execute("DELETE FROM ads WHERE id=%s", (aid,))
            audit("Pub supprimée", f"ID {aid}")
            db().commit()
            msg = "Publicité supprimée."
    now_t = int(time.time())
    rows = [dict(r) for r in query_all("SELECT * FROM ads ORDER BY CASE status WHEN 'pending' THEN 0 WHEN 'active' THEN 1 ELSE 2 END, id DESC LIMIT 120")]
    for r in rows:
        exp_t = int(r.get("expires_at") or 0)
        r["is_expired"] = bool(r["status"] == "active" and exp_t > 0 and exp_t <= now_t)
        r["eff_status"] = "expired" if r["is_expired"] else r["status"]
    tot_views = sum(int(r.get("views") or 0) for r in rows)
    tot_clicks = sum(int(r.get("clicks") or 0) for r in rows)
    act_cnt = sum(1 for r in rows if r["eff_status"] == "active")
    pend_cnt = sum(1 for r in rows if r["eff_status"] == "pending")
    ad_prices = {int(p["days"]): p["price"] for p in get_ad_plans()}
    return render_template(
        "ads.html", rows=rows, msg=msg, tot_views=tot_views, tot_clicks=tot_clicks,
        act_cnt=act_cnt, pend_cnt=pend_cnt, ad_prices=ad_prices, nowts=now_t,
    )


# ---------------------------------------------------------------------------
# Statistiques temps réel
# ---------------------------------------------------------------------------
def collect_stats():
    t0 = time.perf_counter()
    query_one("SELECT 1 AS ok")
    db_ms = round((time.perf_counter() - t0) * 1000, 1)

    is_sup = is_superadmin()
    cur_aid = current_admin_id()
    vid = current_vps_id()
    v_sids = vps_server_ids(vid)
    all_cf = [r for r in query_all("SELECT * FROM configs") if is_cfg_in_vps(r, vid, v_sids)]
    all_srvs = [
        s for s in query_all("SELECT id, name, country, enabled, last_ok, fail_streak, admin_id, vps_id FROM servers")
        if int((s["vps_id"] if "vps_id" in s.keys() else 1) or 1) == vid
    ]
    if is_sup:
        cf = all_cf
        srvs = all_srvs
        res_cnt = int((query_one("SELECT COUNT(*) AS c FROM resellers WHERE COALESCE(vps_id,1)=%s", (vid,)) or {"c": 0})["c"])
    else:
        my_res = query_all("SELECT id FROM resellers WHERE admin_id=%s AND COALESCE(vps_id,1)=%s", (cur_aid, vid))
        my_res_ids = {int(x["id"]) for x in my_res}
        allowed_sids = allowed_server_ids_for_admin(cur_aid)
        my_own_sids = {int(s["id"]) for s in all_srvs if int((s["admin_id"] if "admin_id" in s.keys() else 0) or 0) == cur_aid}
        srvs = [s for s in all_srvs if int(s["id"]) in my_own_sids or int(s["id"]) in allowed_sids]
        cf = [
            r for r in all_cf
            if int((r["admin_id"] if "admin_id" in r.keys() else 0) or 0) == cur_aid
            or (r["reseller_id"] and int(r["reseller_id"]) in my_res_ids)
            or (r["server_id"] and int(r["server_id"]) in my_own_sids)
        ]
        res_cnt = len(my_res_ids)
    sts = [cstatus(r) for r in cf]
    nowts = int(time.time())
    online = sum(1 for r in cf if (r["online_ts"] or 0) > nowts)
    expiring_24h = []
    high_quota = []
    for r in cf:
        if cstatus(r) != "actif":
            continue
        exp_t = ts_of(r["expires"])
        if exp_t > nowts and (exp_t - nowts) <= 86400:
            expiring_24h.append({"id": r["id"], "client": r["client"] or r["code9"] or f"#{r['id']}", "hours": max(1, int((exp_t - nowts) // 3600))})
        gb_v = r["gb"] or 0
        if gb_v > 0:
            p_v = (r["used"] or 0) / (gb_v * 1073741824.0) * 100
            if p_v >= 90:
                high_quota.append({"id": r["id"], "client": r["client"] or r["code9"] or f"#{r['id']}", "pct": min(100, round(p_v, 1))})
    down_servers = [{"id": s["id"], "name": s["name"], "streak": s["fail_streak"] or 1} for s in srvs if s["enabled"] and not s["last_ok"]]
    if is_sup:
        res_cnt = int((query_one("SELECT COUNT(*) AS c FROM resellers WHERE enabled=TRUE AND COALESCE(vps_id,1)=%s", (vid,)) or {"c": 0})["c"])
    else:
        res_cnt = int((query_one("SELECT COUNT(*) AS c FROM resellers WHERE enabled=TRUE AND admin_id=%s AND COALESCE(vps_id,1)=%s", (cur_aid, vid)) or {"c": 0})["c"])
    real = sum((r["used"] or 0) for r in cf)
    alloc = int(sum((r["gb"] or 0) for r in cf if (r["gb"] or 0) > 0 and not r["revoked"]) * 1024**3)
    used = int(sum((r["used"] or 0) for r in cf if (r["gb"] or 0) > 0 and not r["revoked"]))
    pct = min(100.0, round(100 * used / alloc, 2)) if alloc else 0.0

    now_utc = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
    h24_keys = [(now_utc - timedelta(hours=i)).strftime("%Y-%m-%d %H") for i in range(23, -1, -1)]
    h24_rows = {
        r["bucket"]: r["bytes_used"]
        for r in query_all("SELECT bucket, bytes_used FROM traffic_logs WHERE bucket >= %s", (h24_keys[0],))
    }
    hourly = [
        {
            "label": (datetime.strptime(k, "%Y-%m-%d %H").replace(tzinfo=timezone.utc).astimezone(TZ_CMR)).strftime("%Hh"),
            "bytes": int(h24_rows.get(k, 0)),
        }
        for k in h24_keys
    ]

    now_cmr = now_utc.astimezone(TZ_CMR)
    d7_keys = [(now_cmr.date() - timedelta(days=i)).strftime("%Y-%m-%d") for i in range(6, -1, -1)]
    if is_sup:
        d7_start_utc = (now_cmr.date() - timedelta(days=7)).strftime("%Y-%m-%d")
        d7_map = {k: 0 for k in d7_keys}
        for r in query_all(
            "SELECT bucket, day, bytes_used FROM traffic_logs WHERE day >= %s",
            (d7_start_utc,),
        ):
            bkt = str(r["bucket"] or "")
            try:
                cmr_day = datetime.strptime(bkt, "%Y-%m-%d %H").replace(tzinfo=timezone.utc).astimezone(TZ_CMR).strftime("%Y-%m-%d")
            except Exception:
                cmr_day = str(r["day"] or "")[:10]
            if cmr_day in d7_map:
                d7_map[cmr_day] += int(r["bytes_used"] or 0)
        daily = [{"label": k[5:], "bytes": int(d7_map[k])} for k in d7_keys]
    else:
        # Strict isolation: secondary admin charts reflect ONLY their own clients' usage
        d7_map = {k: 0 for k in d7_keys}
        for r in cf:
            c_day = to_cmr(r["created"])[:10]
            if c_day in d7_map:
                d7_map[c_day] += int(r["used"] or 0)
        daily = [{"label": k[5:], "bytes": int(d7_map[k])} for k in d7_keys]
        hourly = [{"label": h["label"], "bytes": 0} for h in hourly]

    srv_usage, srv_clients = {}, {}
    for r in cf:
        sname = r["server_name"] or "Sans serveur"
        srv_usage[sname] = srv_usage.get(sname, 0) + (r["used"] or 0)
        srv_clients[sname] = srv_clients.get(sname, 0) + 1
    top_servers = [
        {"name": k, "bytes": v, "clients": srv_clients[k]}
        for k, v in sorted(srv_usage.items(), key=lambda kv: kv[1], reverse=True)[:5]
    ]

    my_cfg_ids = {int(r["id"]) for r in cf}
    raw_live_devs = query_all(
        "SELECT o.config_id, o.model, o.hwid, o.online_ts, o.last_seen, c.client, COALESCE(c.used,0) AS cfg_used "
        "FROM config_online o LEFT JOIN configs c ON c.id=o.config_id "
        "ORDER BY o.online_ts DESC, o.last_seen DESC LIMIT 200"
    )
    live_devs = [r for r in raw_live_devs if int(r["config_id"] or 0) in my_cfg_ids][:6]
    live_list = [
        {
            "client": r["client"] or "Client",
            "model": r["model"] or "Appareil",
            "hwid": r["hwid"],
            "online": (r["online_ts"] or 0) > nowts,
            "used_fmt": fmt(r["cfg_used"] or 0),
            "last_seen": to_cmr(r["last_seen"]),
        }
        for r in live_devs
    ]

    if is_sup:
        audits = [dict(r) for r in query_all("SELECT action, target, detail, created FROM audit_logs ORDER BY id DESC LIMIT 15")]
        dev_hwids = {r["hwid"] for r in cf if (r["hwid"] or "").strip()}
        if my_cfg_ids:
            for _dr in query_all("SELECT DISTINCT hwid FROM config_devices WHERE config_id = ANY(%s)", (list(my_cfg_ids),)):
                if (_dr["hwid"] or "").strip():
                    dev_hwids.add(_dr["hwid"])
        dev_count = len(dev_hwids)
    else:
        audits = [dict(r) for r in query_all("SELECT action, target, detail, created FROM audit_logs WHERE admin_id=%s ORDER BY id DESC LIMIT 15", (cur_aid,))]
        dev_count = len(admin_scope(cur_aid)["hwids"])
    for a in audits:
        a["created"] = to_cmr(a.get("created"))
    uptime_s = int(time.time() - START_TS)
    h_up, rem = divmod(uptime_s, 3600)
    m_up, s_up = divmod(rem, 60)

    return {
        "quota": {
            "pct": pct, "used": used, "alloc": alloc, "left": max(0, alloc - used),
            "real": real, "real_fmt": fmt(real),
            "used_fmt": fmt(used), "alloc_fmt": fmt(alloc), "left_fmt": fmt(max(0, alloc - used)),
        },
        "alerts": {
            "expiring_24h": expiring_24h[:6],
            "high_quota": high_quota[:6],
            "down_servers": down_servers[:6],
        },
        "counts": {
            "clients": len(cf), "online": online, "resellers": res_cnt,
            "servers_active": sum(1 for s in srvs if s["enabled"]), "servers_total": len(srvs),
            "actif": sts.count("actif"), "pause": sts.count("pause"),
            "expire": sts.count("expire"), "revoque": sts.count("revoque") + sts.count("admin_off"),
            "devices": dev_count,
            "real_fmt": fmt(real), "alloc_gb": "%g" % round(sum((r["gb"] or 0) for r in cf), 2),
        },
        "system": {
            "version": SITE_VERSION,
            "db_engine": "SQLite (Aperçu)" if DATABASE_URL.startswith("sqlite:///") else "Supabase PostgreSQL",
            "db_ms": db_ms,
            "uptime": f"{h_up}h {m_up:02d}m {s_up:02d}s",
        },
        "hourly": hourly, "daily": daily, "top_servers": top_servers,
        "live_devices": live_list, "audits": audits,
    }


@app.get("/api/stats")
@admin
def api_stats():
    return jsonify(ok=True, **collect_stats())


# ---------------------------------------------------------------------------
# Routes Admin
# ---------------------------------------------------------------------------
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET" and session.get("a"):
        return redirect(url_for("select_vps") if (is_superadmin() and not session.get("a_vps_id")) else url_for("home"))
    err = ""
    if request.method == "POST":
        if not verify_csrf():
            err = "Session expirée, rechargez la page."
        elif limited("l:" + ip(), 5):
            err = "Trop d'essais, patientez une minute."
        else:
            u_in = request.form.get("u", "").strip()
            p_in = request.form.get("p", "")
            if secrets.compare_digest(u_in, ADMIN_USER) and secrets.compare_digest(p_in, ADMIN_PASSWORD):
                session.permanent = bool(request.form.get("remember"))
                session["a"] = True
                session["a_role"] = "super"
                session["a_id"] = 0
                session["a_user"] = ADMIN_USER
                session["a_name"] = ADMIN_USER
                session.pop("a_vps_id", None)
                session.pop("impersonated_by", None)
                return redirect(url_for("select_vps"))
            _ensure_admins_table()
            adm = query_one("SELECT * FROM admins WHERE username=%s AND enabled=TRUE", (u_in.lower(),))
            if adm and _verify_pw(p_in, adm["password_hash"]):
                adm_vid = int((adm["vps_id"] if "vps_id" in adm.keys() else 1) or 1)
                session.permanent = bool(request.form.get("remember"))
                session["a"] = True
                session["a_role"] = "admin"
                session["a_id"] = adm["id"]
                session["a_user"] = adm["username"]
                session["a_name"] = adm["display_name"] or adm["username"]
                session["a_vps_id"] = adm_vid
                session.pop("impersonated_by", None)
                db().execute("UPDATE admins SET last_login=%s WHERE id=%s", (now(), adm["id"]))
                audit("Connexion admin", adm["username"], f"portail · VPS #{adm_vid}")
                db().commit()
                return redirect(url_for("home"))
            err = "Identifiant ou mot de passe incorrect"
    return render_template("login.html", err=err)


@app.route("/select-vps", methods=["GET", "POST"])
@superadmin
def select_vps():
    nodes = get_vps_nodes()
    valid_ids = {int(n["id"]) for n in nodes}
    if request.method == "POST":
        if not verify_csrf():
            return "CSRF invalide", 403
        picked = parse_int(request.form.get("vps_id"), 1)
        if picked not in valid_ids:
            picked = 1
        session["a_vps_id"] = picked
        nxt = (request.form.get("next") or request.args.get("next") or "").strip()
        if nxt.startswith("/") and not nxt.startswith("//"):
            return redirect(nxt)
        return redirect(url_for("home"))
    now_t = int(time.time())
    all_srvs = query_all("SELECT id, name, protocol, carrier, enabled, vps_id FROM servers")
    all_cfgs = query_all("SELECT id, server_id, client_uuid, state, revoked, expires, gb, used, online_ts FROM configs")
    cards = []
    for n in nodes:
        vid = int(n["id"])
        sids = {int(s["id"]) for s in all_srvs if int((s["vps_id"] if "vps_id" in s.keys() else 1) or 1) == vid}
        n_cfgs = [c for c in all_cfgs if is_cfg_in_vps(c, vid, sids)]
        n_online = sum(1 for c in n_cfgs if int(c["online_ts"] or 0) > now_t and cstatus(c) == "actif")
        n_npv = sum(1 for c in n_cfgs if (c["client_uuid"] or "").strip())
        n_res = int((query_one("SELECT COUNT(*) AS c FROM resellers WHERE COALESCE(vps_id,1)=%s AND enabled=TRUE", (vid,)) or {"c": 0})["c"])
        n_adm = int((query_one("SELECT COUNT(*) AS c FROM admins WHERE COALESCE(vps_id,1)=%s AND enabled=TRUE", (vid,)) or {"c": 0})["c"])
        last_ts = parse_int(get_setting(vps_sync_ts_key(vid), "0"), 0)
        sync_age = (now_t - last_ts) if last_ts > 0 else -1
        cards.append({
            **n,
            "servers_count": len(sids),
            "configs_count": len(n_cfgs),
            "npv_count": n_npv,
            "online_count": n_online,
            "resellers_count": n_res,
            "admins_count": n_adm,
            "sync_age": sync_age,
            "sync_ok": (0 <= sync_age <= 120),
            "metrics": get_vps_metrics(vid),
            "blocked": is_npv_global_blocked(vid),
            "is_current": (current_vps_id() == vid and bool(session.get("a_vps_id"))),
        })
    return render_template("select_vps.html", cards=cards, next_url=(request.args.get("next") or ""))


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/")
@admin
def home():
    if is_superadmin() and not session.get("a_vps_id"):
        return redirect(url_for("select_vps"))
    st = collect_stats()
    is_sup = is_superadmin()
    vid = current_vps_id()
    v_sids = vps_server_ids(vid)
    my_cids = None if is_sup else admin_scope(current_admin_id())["cfg_ids"]
    low_all = query_all(
        "SELECT id, server_id, COALESCE(NULLIF(client,''), 'Client') AS hwid, "
        "GREATEST(0, 100.0*(gb*1073741824.0 - COALESCE(used,0))/(gb*1073741824.0)) AS p "
        "FROM configs WHERE gb>0 AND revoked=FALSE AND (gb*1073741824.0 - COALESCE(used,0))*10 < gb*1073741824.0 "
        "ORDER BY p LIMIT 50"
    )
    low = [r for r in low_all if is_cfg_in_vps(r, vid, v_sids) and (is_sup or int(r["id"]) in my_cids)][:3]
    rec_all = query_all("SELECT * FROM configs ORDER BY id DESC LIMIT 100")
    recent = [r for r in rec_all if is_cfg_in_vps(r, vid, v_sids) and (is_sup or int(r["id"]) in my_cids)][:5]
    return render_template("dashboard.html", st=st, low=low, recent=recent, st_json=json.dumps(st))


@app.route("/servers", methods=["GET", "POST"])
@admin
def servers():
    _ensure_admins_table()
    is_sup = is_superadmin()
    cur_aid = current_admin_id()
    if request.method == "POST":
        if not verify_csrf():
            return "CSRF invalide", 403
        f = request.form
        if f.get("del"):
            sid = parse_int(f["del"], 0)
            row_s = query_one("SELECT admin_id FROM servers WHERE id=%s", (sid,))
            if row_s and (is_sup or int(row_s["admin_id"] or 0) == cur_aid):
                db().execute("UPDATE configs SET state='srvdel', online_ts=0 WHERE server_id=%s AND revoked=FALSE AND state!='revoque'", (sid,))
                db().execute("DELETE FROM servers WHERE id=%s", (sid,))
                audit("Serveur supprimé", f"ID {sid}")
        elif f.get("check_all") and is_sup:
            maybe_auto_failover(force=True)
        elif f.get("bulk_add_relays"):
            sid = parse_int(f.get("relay_server_id"), 0)
            row_s = query_one("SELECT * FROM servers WHERE id=%s", (sid,))
            if row_s and (is_sup or int(row_s["admin_id"] or 0) == cur_aid):
                try:
                    vc = json.loads((row_s["vless_cfg"] or "") or "{}")
                except Exception:
                    vc = {}
                if not isinstance(vc, dict):
                    vc = {}
                cur_prim = _clean_relay_host(vc.get("host_hdr") or "")
                cur_ex = _parse_relay_hosts(cur_prim, "\n".join(vc.get("extra_hosts") or []))
                raw_new = f.get("new_relays") or ""
                added = []
                for tok in re.split(r"[\r\n,;|\s]+", raw_new):
                    h = _clean_relay_host(tok)
                    if not h:
                        continue
                    if not cur_prim:
                        cur_prim = h
                        added.append(h)
                    elif h != cur_prim and h not in cur_ex:
                        cur_ex.append(h)
                        added.append(h)
                vc["host_hdr"] = cur_prim
                vc["extra_hosts"] = cur_ex
                db().execute("UPDATE servers SET vless_cfg=%s, rev=COALESCE(rev,1)+1 WHERE id=%s", (json.dumps(vc), sid))
                set_setting("relay_ranking_cache", "")
                if added:
                    audit("Relais ajoutés", row_s["name"], f"+{len(added)} ({', '.join(added[:4])})")
        elif f.get("remove_relay_host"):
            sid = parse_int(f.get("relay_server_id"), 0)
            rm_h = _clean_relay_host(f.get("remove_relay_host") or "")
            row_s = query_one("SELECT * FROM servers WHERE id=%s", (sid,))
            if row_s and rm_h and (is_sup or int(row_s["admin_id"] or 0) == cur_aid):
                try:
                    vc = json.loads((row_s["vless_cfg"] or "") or "{}")
                except Exception:
                    vc = {}
                all_h = [x for x in _srv_relay_hosts(row_s) if x.lower() != rm_h.lower()]
                if all_h:
                    vc["host_hdr"] = all_h[0]
                    vc["extra_hosts"] = all_h[1:]
                    db().execute("UPDATE servers SET vless_cfg=%s, rev=COALESCE(rev,1)+1 WHERE id=%s", (json.dumps(vc), sid))
                    set_setting("relay_ranking_cache", "")
                    audit("Relais retiré", row_s["name"], rm_h)
        elif f.get("apply_relay_order"):
            sid = parse_int(f.get("relay_server_id"), 0)
            row_s = query_one("SELECT * FROM servers WHERE id=%s", (sid,))
            if row_s and (is_sup or int(row_s["admin_id"] or 0) == cur_aid):
                rk = rank_all_relays(force=True, server_id=sid)
                ordered = [x["host"] for x in (rk.get("relays") or []) if x.get("host")]
                if ordered:
                    try:
                        vc = json.loads((row_s["vless_cfg"] or "") or "{}")
                    except Exception:
                        vc = {}
                    vc["host_hdr"] = ordered[0]
                    vc["extra_hosts"] = ordered[1:]
                    db().execute("UPDATE servers SET vless_cfg=%s, rev=COALESCE(rev,1)+1 WHERE id=%s", (json.dumps(vc), sid))
                    audit("Classement relais appliqué", row_s["name"], f"#1 {ordered[0]} ({len(ordered)} relais)")
        elif f.get("tog_failover"):
            sid = parse_int(f["tog_failover"], 0)
            if is_sup:
                db().execute("UPDATE servers SET allow_failover=NOT allow_failover WHERE id=%s", (sid,))
            else:
                db().execute("UPDATE servers SET allow_failover=NOT allow_failover WHERE id=%s AND admin_id=%s", (sid, cur_aid))
            audit("Bascule auto serveur", f"ID {sid}")
        elif f.get("migrate_from") and f.get("migrate_to") and is_sup:
            src_id = parse_int(f.get("migrate_from"), 0)
            dst_id = parse_int(f.get("migrate_to"), 0)
            dst = query_one("SELECT id, name FROM servers WHERE id=%s", (dst_id,))
            if dst and src_id and src_id != dst_id:
                moved = migrate_active_configs(src_id, dst)
                audit("Migration clients", f"Serveur #{src_id} -> {dst['name']} (#{dst['id']})", f"{moved} config(s)")
        elif f.get("tog"):
            sid = parse_int(f["tog"], 0)
            if is_sup:
                db().execute("UPDATE servers SET enabled=NOT enabled WHERE id=%s", (sid,))
            else:
                db().execute("UPDATE servers SET enabled=NOT enabled WHERE id=%s AND admin_id=%s", (sid, cur_aid))
            audit("Statut serveur", f"ID {sid}")
        elif f.get("sid"):
            sid = parse_int(f["sid"], 0)
            row_s = query_one("SELECT admin_id FROM servers WHERE id=%s", (sid,))
            if row_s and (is_sup or int(row_s["admin_id"] or 0) == cur_aid):
                allow_fo = bool(f.get("allow_failover"))
                proto, car, u_val, p_val, p_clean, vcfg = _parse_server_form(f)
                db().execute(
                    "UPDATE servers SET name=%s,country=%s,host=%s,port=%s,ssh_user=%s,ssh_pass=%s,payload=%s,sni=%s,mode=%s,allow_failover=%s,protocol=%s,vless_cfg=%s,carrier=%s,rev=COALESCE(rev,1)+1 WHERE id=%s",
                    (
                        f["name"].strip(), f["country"].strip(), f["host"].strip(),
                        p_clean, u_val, p_val,
                        f.get("payload", ""), f.get("sni", ""), "tcp" if f.get("mode") == "tcp" else "", allow_fo, proto, vcfg, car, sid,
                    ),
                )
                audit("Serveur modifié", f["name"].strip(), f["host"].strip())
        elif "host" in f:
            allow_fo = bool(f.get("allow_failover"))
            proto, car, u_clean, p_val, p_clean, vcfg = _parse_server_form(f)
            h_clean = f["host"].strip()
            existing = query_one(
                "SELECT id, admin_id FROM servers WHERE LOWER(host)=LOWER(%s) AND port=%s AND ssh_user=%s AND COALESCE(protocol,'ssh')=%s ORDER BY id ASC LIMIT 1",
                (h_clean, p_clean, u_clean, proto),
            )
            if existing and (is_sup or int(existing["admin_id"] or 0) == cur_aid):
                db().execute(
                    "UPDATE servers SET name=%s,country=%s,ssh_pass=%s,payload=%s,sni=%s,mode=%s,allow_failover=%s,protocol=%s,vless_cfg=%s,carrier=%s,enabled=TRUE,rev=COALESCE(rev,1)+1 WHERE id=%s",
                    (f["name"].strip(), f["country"].strip(), p_val, f.get("payload", ""), f.get("sni", ""), "tcp" if f.get("mode") == "tcp" else "", allow_fo, proto, vcfg, car, existing["id"]),
                )
                audit("Serveur mis à jour (doublon évité)", f["name"].strip(), f"{h_clean}:{p_clean}")
            elif not existing:
                cur_vid = current_vps_id()
                db().execute(
                    "INSERT INTO servers(name,country,host,port,ssh_user,ssh_pass,payload,sni,mode,allow_failover,protocol,vless_cfg,carrier,admin_id,vps_id) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                    (
                        f["name"].strip(), f["country"].strip(), h_clean,
                        p_clean, u_clean, p_val,
                        f.get("payload", ""), f.get("sni", ""), "tcp" if f.get("mode") == "tcp" else "", allow_fo, proto, vcfg, car, cur_aid, cur_vid,
                    ),
                )
                audit("Serveur ajouté", f["name"].strip(), f"{h_clean}:{p_clean} · VPS #{cur_vid}")
        db().commit()
        return redirect(url_for("servers"))

    cur_vid = current_vps_id()
    if is_sup:
        raw_rows = query_all(
            "SELECT s.*, a.username AS owner_username, a.display_name AS owner_display_name "
            "FROM servers s LEFT JOIN admins a ON a.id = s.admin_id "
            "WHERE COALESCE(s.vps_id, 1)=%s "
            "ORDER BY s.enabled DESC, s.last_ok DESC, s.fail_streak ASC, s.last_ms ASC, s.id ASC",
            (cur_vid,),
        )
    else:
        raw_rows = query_all(
            "SELECT * FROM servers WHERE COALESCE(vps_id, 1)=%s ORDER BY enabled DESC, last_ok DESC, fail_streak ASC, last_ms ASC, id ASC",
            (cur_vid,),
        )
    allowed_sids = set() if is_sup else allowed_server_ids_for_admin(cur_aid)
    now_t = int(time.time())
    srv_online = {}
    srv_total = {}
    srv_devs = {}
    try:
        # Map config -> server_id + meta
        cfg_srv = {}
        for c_row in query_all("SELECT id, server_id, client, group_name, code9, online_ts FROM configs WHERE server_id IS NOT NULL AND revoked=FALSE"):
            cid_c = int(c_row["id"])
            sid_c = int(c_row["server_id"] or 0)
            cfg_srv[cid_c] = (sid_c, c_row["client"] or c_row["code9"] or "Client", c_row["group_name"] or "", int(c_row["online_ts"] or 0))
            srv_total[sid_c] = srv_total.get(sid_c, 0) + 1
        seen_cids = set()
        for o_row in query_all("SELECT config_id, hwid, model, online_ts, last_seen FROM config_online WHERE online_ts > %s ORDER BY online_ts DESC", (now_t,)):
            cid_o = int(o_row["config_id"] or 0)
            if cid_o not in cfg_srv:
                continue
            sid_o, cname_o, gname_o, _ = cfg_srv[cid_o]
            seen_cids.add(cid_o)
            srv_online[sid_o] = srv_online.get(sid_o, 0) + 1
            srv_devs.setdefault(sid_o, []).append({
                "client": cname_o,
                "group": gname_o,
                "hwid": o_row["hwid"] or "",
                "model": o_row["model"] or "Appareil",
                "last_seen": o_row["last_seen"] or "",
            })
        # Fallback for single configs marked online on configs.online_ts without a config_online row
        for cid_c, (sid_c, cname_c, gname_c, ots_c) in cfg_srv.items():
            if cid_c not in seen_cids and ots_c > now_t:
                srv_online[sid_c] = srv_online.get(sid_c, 0) + 1
                srv_devs.setdefault(sid_c, []).append({
                    "client": cname_c,
                    "group": gname_c,
                    "hwid": "",
                    "model": "Connecté",
                    "last_seen": "",
                })
    except Exception:
        try:
            db().rollback()
        except Exception:
            pass
    max_online = max([1] + list(srv_online.values()))
    rows = []
    for r in raw_rows:
        rd = dict(r)
        is_owner = is_sup or int(rd.get("admin_id") or 0) == cur_aid
        if not is_sup and not is_owner and int(rd.get("id") or 0) not in allowed_sids:
            continue
        rd["is_owner"] = is_owner
        sid_r = int(rd.get("id") or 0)
        on_r = srv_online.get(sid_r, 0)
        tot_r = srv_total.get(sid_r, 0)
        rd["online_count"] = on_r
        rd["clients_count"] = tot_r
        rd["online_devs"] = srv_devs.get(sid_r, []) if is_owner else []
        rd["online_pct"] = min(100, round(100 * on_r / max(1, tot_r if tot_r > 0 else max_online)))
        r_hosts = _srv_relay_hosts(r)
        rd["relay_hosts"] = r_hosts
        rd["relay_count"] = len(r_hosts)
        rows.append(rd)
    edit_id = parse_int(request.args.get("edit"), 0)
    edit_srv = query_one("SELECT * FROM servers WHERE id=%s", (edit_id,)) if edit_id else None
    e_readonly = False
    if edit_srv:
        _e_owner = is_sup or int((edit_srv["admin_id"] if "admin_id" in edit_srv.keys() else 0) or 0) == cur_aid
        if not _e_owner:
            if int(edit_srv["id"]) in allowed_sids:
                e_readonly = True
            else:
                edit_srv = None
    try:
        edit_vless = json.loads((edit_srv["vless_cfg"] if edit_srv and "vless_cfg" in edit_srv.keys() else "") or "{}")
    except Exception:
        edit_vless = {}
    if isinstance(edit_vless, dict):
        ex_h = edit_vless.get("extra_hosts") or []
        edit_vless["extra_hosts_text"] = "\n".join(ex_h) if isinstance(ex_h, list) else str(ex_h)
    vps_sec = get_vps_sync_secret() if is_sup else ""
    return render_template("servers.html", rows=rows, e=edit_srv, ev=edit_vless, e_readonly=e_readonly, vps_sync_secret=vps_sec, panel_base=base_url().rstrip("/"))


def migrate_active_configs(src_id, dst):
    """Migre toutes les configs actives (non expirées, quota non épuisé) d'un serveur vers un autre."""
    cur_ts = int(time.time())
    cands = query_all(
        "SELECT id, expires FROM configs "
        "WHERE server_id=%s AND revoked=FALSE AND state NOT IN ('revoque','expire','epuise','quota') "
        "AND (gb=0 OR COALESCE(used,0) < gb*1073741824.0)",
        (src_id,),
    )
    moved = 0
    for c in cands:
        exp_ts = ts_of(c["expires"])
        if exp_ts == 0 or exp_ts > cur_ts:
            db().execute(
                "UPDATE configs SET server_id=%s, server_name=%s, state='actif', rev=COALESCE(rev,1)+1 WHERE id=%s",
                (dst["id"], dst["name"], c["id"]),
            )
            moved += 1
    return moved


def maybe_auto_failover(force=False):
    """Teste les serveurs actifs (max 1x/90s) et bascule les clients si un serveur échoue 2x de suite."""
    from concurrent.futures import ThreadPoolExecutor

    now_s = int(time.time())
    last_s = parse_int(get_setting("srv_health_last", "0"), 0)
    if not force and (now_s - last_s) < 180:
        return {"skipped": True, "next_in": 180 - (now_s - last_s)}
    set_setting("srv_health_last", str(now_s))
    db().commit()

    srvs = query_all("SELECT * FROM servers WHERE enabled=TRUE ORDER BY id ASC")
    if not srvs:
        return {"checked": 0, "migrated": 0}

    def _probe(s):
        proto = (s["protocol"] if "protocol" in s.keys() else None) or "ssh"
        if proto == "vless":
            try:
                vc = json.loads((s["vless_cfg"] if "vless_cfg" in s.keys() else "") or "{}")
            except Exception:
                vc = {}
            res = _test_vless_endpoint(
                s["host"], s["port"], sni=s["sni"] or "",
                security=vc.get("security", "tls"), transport=vc.get("transport", "tcp"),
                host_hdr=vc.get("host_hdr", ""), verify_cert_name=vc.get("verifyCertName", ""),
                timeout=6.0,
            )
            return s["id"], bool(res.get("ok")), float(res.get("ms") or 9999.0), False
        if not (s["ssh_user"] or "").strip() or not (s["ssh_pass"] or "").strip():
            return s["id"], False, 9999.0, True
        res = _test_ssh_relay(
            s["host"], s["port"], s["sni"], s["mode"], s["payload"],
            ssh_user=s["ssh_user"], ssh_pass=s["ssh_pass"], timeout=6.0, attempts=2,
        )
        return s["id"], bool(res.get("ok")), float(res.get("ms") or 9999.0), bool(res.get("auth_failed"))

    results = {}
    with ThreadPoolExecutor(max_workers=min(6, len(srvs))) as ex:
        for sid, ok, ms, auth_failed in ex.map(_probe, srvs):
            results[sid] = (ok, ms, auth_failed)

    healthy = []
    failing = []
    for s in srvs:
        ok, ms, auth_failed = results.get(s["id"], (False, 9999.0, False))
        streak = 0 if ok else (max(2, int(s["fail_streak"] or 0) + 1) if auth_failed else (int(s["fail_streak"] or 0) + 1))
        db().execute(
            "UPDATE servers SET last_ok=%s, last_ms=%s, last_check_ts=%s, fail_streak=%s WHERE id=%s",
            (ok, ms if ok else 9999.0, now_s, streak, s["id"]),
        )
        if ok:
            healthy.append((ms, s))
        elif streak >= 2 and s["allow_failover"]:
            failing.append(s)

    healthy.sort(key=lambda item: (item[0], item[1]["id"]))
    healthy_srvs = [item[1] for item in healthy]
    healthy_ms = {item[1]["id"]: item[0] for item in healthy}
    failing_ids = {s["id"] for s in failing}
    allow_map = {s["id"]: bool(s["allow_failover"]) for s in srvs}
    srv_car_map = {s["id"]: _clean_carrier((s["carrier"] if "carrier" in s.keys() else "") or "all", allow_empty=False) for s in srvs}
    srv_vps_map = {s["id"]: int((s["vps_id"] if "vps_id" in s.keys() else 1) or 1) for s in srvs}
    total_moved = 0
    if healthy_srvs:
        cur_ts = int(time.time())
        active_cfgs = query_all(
            "SELECT id, server_id, backup_server_id, gb, is_broadcast, plan_name, client, expires, carrier "
            "FROM configs WHERE revoked=FALSE AND state NOT IN ('revoque','expire','epuise','quota','admin_off') "
            "AND (gb=0 OR COALESCE(used,0) < gb*1073741824.0)"
        )
        for c in active_cfgs:
            exp_ts = ts_of(c["expires"])
            if exp_ts and exp_ts <= cur_ts:
                continue
            cur_sid = c["server_id"]
            if cur_sid in allow_map and not allow_map[cur_sid]:
                continue
            cur_vps = srv_vps_map.get(cur_sid, 0)
            vps_healthy = [hs for hs in healthy_srvs if (cur_vps == 0 or srv_vps_map.get(hs["id"], 1) == cur_vps)]
            if not vps_healthy:
                continue
            cfg_car = _clean_carrier((c["carrier"] if "carrier" in c.keys() else "") or "", allow_empty=True)
            lbl_low = ((c["plan_name"] or "") + " " + (c["client"] or "")).lower()
            is_mtn_hint = "mtn" in lbl_low
            eff_car = cfg_car or srv_car_map.get(cur_sid, "all")
            if eff_car != "all":
                car_healthy = [
                    hs for hs in vps_healthy
                    if srv_car_map.get(hs["id"], "all") in (eff_car, "all")
                ]
            else:
                # Ne jamais basculer par erreur une config sans opérateur explicite vers un serveur MTN
                car_healthy = [
                    hs for hs in vps_healthy
                    if (srv_car_map.get(hs["id"], "all") == "all")
                    or (is_mtn_hint and srv_car_map.get(hs["id"], "all") == "mtn")
                    or (not is_mtn_hint and srv_car_map.get(hs["id"], "all") == "orange")
                ]
            if not car_healthy:
                continue
            ordered = pick_priority_servers_for_config(
                cid=c["id"],
                gb=c["gb"],
                is_broadcast=bool(c["is_broadcast"]),
                plan_name=c["plan_name"] or "",
                healthy_srvs=car_healthy,
            )
            dst = ordered[0]
            dst2 = ordered[1] if len(ordered) > 1 else None
            need_primary = (cur_sid in failing_ids) or (cur_sid not in allow_map)
            cur_bk = c["backup_server_id"]
            need_backup = bool(dst2) and (
                cur_bk is None
                or (cur_bk in failing_ids)
                or (cur_bk not in allow_map)
                or cur_bk == (dst["id"] if need_primary else cur_sid)
            )
            if need_primary:
                db().execute(
                    "UPDATE configs SET server_id=%s, server_name=%s, backup_server_id=%s, backup_server_name=%s, state='actif', rev=COALESCE(rev,1)+1 WHERE id=%s",
                    (dst["id"], dst["name"], dst2["id"] if dst2 else None, dst2["name"] if dst2 else "", c["id"]),
                )
                total_moved += 1
            elif need_backup and dst2:
                db().execute(
                    "UPDATE configs SET backup_server_id=%s, backup_server_name=%s, rev=COALESCE(rev,1)+1 WHERE id=%s",
                    (dst2["id"], dst2["name"], c["id"]),
                )
        if total_moved:
            audit("Bascule auto (serveur indisponible)", f"#1 {healthy_srvs[0]['name']}", f"{total_moved} config(s) basculée(s)")

    # Nettoyage automatique : supprimer uniquement les doublons exacts (protocol, host, port, ssh_user, host_hdr)
    # Ne jamais supprimer/désactiver un serveur en échec depuis Vercel car il peut fonctionner sur le réseau SIM client.
    all_srvs_clean = query_all("SELECT id, host, port, ssh_user, protocol, vless_cfg, last_ok, fail_streak, last_ms FROM servers ORDER BY last_ok DESC, fail_streak ASC, last_ms ASC, id ASC")
    seen_keys = {}
    dup_removed = 0
    for srv in all_srvs_clean:
        proto = (srv["protocol"] if "protocol" in srv.keys() else None) or "ssh"
        _hh = ""
        try:
            _hh = str((json.loads((srv["vless_cfg"] if "vless_cfg" in srv.keys() else "") or "{}") or {}).get("host_hdr") or "").strip().lower()
        except Exception:
            _hh = ""
        k = (proto, (srv["host"] or "").strip().lower(), int(srv["port"] or 22), (srv["ssh_user"] or "").strip(), _hh)
        if k in seen_keys:
            keep_id = seen_keys[k]
            db().execute("UPDATE configs SET server_id=%s WHERE server_id=%s", (keep_id, srv["id"]))
            db().execute("UPDATE configs SET backup_server_id=%s WHERE backup_server_id=%s", (keep_id, srv["id"]))
            db().execute("DELETE FROM servers WHERE id=%s", (srv["id"],))
            dup_removed += 1
        else:
            seen_keys[k] = srv["id"]
    if dup_removed:
        audit("Nettoyage auto doublons serveurs", f"{dup_removed} doublon(s) supprimé(s)")
    db().commit()
    return {
        "checked": len(srvs),
        "healthy": len(healthy),
        "best": [h[1]["name"] for h in healthy[:2]],
        "migrated": total_moved,
    }


@app.get("/api/cron/health")
def api_cron_health():
    expected = (os.environ.get("CRON_SECRET") or get_vps_sync_secret() or "").strip()
    auth_hdr = (request.headers.get("Authorization") or "").strip()
    got = (request.headers.get("X-VPS-Secret") or (auth_hdr[7:].strip() if auth_hdr.startswith("Bearer ") else "")).strip()
    if not expected or not got or not secrets.compare_digest(got, expected):
        return jsonify(ok=False, error="Unauthorized"), 403
    auto_mode = request.args.get("auto") == "1"
    return jsonify(ok=True, **maybe_auto_failover(force=not auto_mode))


@app.post("/servers/probe/<int:sid>")
@admin
def probe_server(sid):
    s = query_one("SELECT host, port, admin_id FROM servers WHERE id=%s", (sid,))
    if not s:
        return jsonify(ok=False, error="Introuvable"), 404
    if not is_superadmin() and int((s["admin_id"] if "admin_id" in s.keys() else 0) or 0) != current_admin_id():
        return jsonify(ok=False, error="Accès réservé au Super Admin"), 403
    t0 = time.perf_counter()
    try:
        with socket.create_connection((s["host"], int(s["port"])), timeout=2.5):
            ms = round((time.perf_counter() - t0) * 1000, 1)
        return jsonify(ok=True, ms=ms)
    except OSError as exc:
        return jsonify(ok=False, error=str(exc))


class _PrefixedSock:
    """Enveloppe un socket TCP/TLS en rejouant un préfixe déjà lu (ex: bannière SSH-2.0) pour Paramiko."""

    def __init__(self, sock, prefix=b""):
        self._sock = sock
        self._buf = bytearray(prefix)

    def recv(self, n):
        if self._buf:
            out = bytes(self._buf[:n])
            del self._buf[:n]
            return out
        return self._sock.recv(n)

    def __getattr__(self, name):
        return getattr(self._sock, name)


def _verify_ssh_auth(sock, prefix, ssh_user, ssh_pass, timeout=6.0):
    """Vérifie réellement la connexion SSH + identifiants (user/pass) via Paramiko sur le socket déjà ouvert."""
    if not ssh_user or not ssh_pass:
        return True, None, False
    try:
        import paramiko
    except Exception:
        return True, None, False
    tr = None
    try:
        psock = _PrefixedSock(sock, prefix)
        tr = paramiko.Transport(psock)
        tr.banner_timeout = timeout
        tr.auth_timeout = timeout
        tr.handshake_timeout = timeout
        tr.start_client(timeout=timeout)
        tr.auth_password(ssh_user, ssh_pass)
        return True, tr.remote_version or "SSH Auth OK", False
    except paramiko.AuthenticationException:
        return False, "Authentification SSH refusée (compte expiré ou mot de passe invalide)", True
    except Exception as exc:
        return False, f"Erreur SSH: {str(exc)[:140]}", False
    finally:
        if tr is not None:
            try:
                tr.close()
            except Exception:
                pass


def _test_ssh_relay(host, port, sni="", mode="", payload="", ssh_user="", ssh_pass="", timeout=6.0, attempts=3):
    import ssl
    host = (host or "").strip()
    port = parse_int(port, 0, 1, 65535)
    if not host or not port:
        return {"ok": False, "error": "Hôte ou port invalide"}
    last_err = {"ok": False, "error": "Aucune réponse SSH"}
    for attempt in range(max(1, attempts)):
        t0 = time.perf_counter()
        try:
            raw = socket.create_connection((host, port), timeout=timeout)
            sock = raw
            use_tls = (mode != "tcp") and (port in (443, 8443)) and bool(sni)
            if use_tls:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                sock = ctx.wrap_socket(raw, server_hostname=sni)
            sock.settimeout(timeout)
            try:
                if payload:
                    txt = (
                        payload
                        .replace("[crlf]", "\r\n").replace("[CRLF]", "\r\n")
                        .replace("[lf]", "\n").replace("[LF]", "\n")
                        .replace("[cr]", "\r").replace("[CR]", "\r")
                        .replace("[host_port]", f"{host}:{port}")
                        .replace("[host]", host)
                        .replace("[sni]", sni or host)
                        .replace("[ua]", "Mozilla/5.0 (Linux; Android 13) Chrome/131.0.0.0")
                    )
                    parts = re.split(r"(\[(?:delay_)?split\])", txt, flags=re.I)
                    for part in parts:
                        if re.fullmatch(r"\[delay_split\]", part, flags=re.I):
                            time.sleep(0.15)
                        elif re.fullmatch(r"\[split\]", part, flags=re.I):
                            time.sleep(0.03)
                        elif part:
                            sock.sendall(part.encode("utf-8"))
                buf = b""
                while len(buf) < 16384:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
                    if b"SSH-" in buf:
                        idx = buf.index(b"SSH-")
                        ssh_line = buf[idx:].decode("utf-8", "ignore").splitlines()[0].strip()
                        pre = buf[:idx].decode("utf-8", "ignore")
                        http_lines = [l.strip() for l in pre.splitlines() if l.startswith("HTTP/")]
                        ok_auth, auth_info, auth_failed = _verify_ssh_auth(sock, buf[idx:], ssh_user, ssh_pass, timeout=timeout)
                        ms = round((time.perf_counter() - t0) * 1000, 1)
                        if not ok_auth:
                            last_err = {"ok": False, "error": auth_info, "auth_failed": auth_failed, "attempts": attempt + 1}
                            if auth_failed:
                                return last_err
                            break
                        return {
                            "ok": True,
                            "ms": ms,
                            "attempts": attempt + 1,
                            "proxy": http_lines[-1] if http_lines else "Direct",
                            "ssh": f"{ssh_line} · Auth OK" if ssh_user else ssh_line,
                        }
                    txt_cur = buf.decode("utf-8", "ignore")
                    m101 = re.search(r"HTTP/1\.[01]\s+101[^\r\n]*", txt_cur, flags=re.I)
                    if m101 and "\r\n\r\n" in txt_cur[m101.start():]:
                        end_pos = txt_cur.index("\r\n\r\n", m101.start()) + 4
                        leftover = buf[len(txt_cur[:end_pos].encode("utf-8", "ignore")):]
                        ok_auth, auth_info, auth_failed = _verify_ssh_auth(sock, leftover, ssh_user, ssh_pass, timeout=timeout)
                        ms = round((time.perf_counter() - t0) * 1000, 1)
                        if not ok_auth:
                            last_err = {"ok": False, "error": auth_info, "auth_failed": auth_failed, "attempts": attempt + 1}
                            if auth_failed:
                                return last_err
                            break
                        return {
                            "ok": True,
                            "ms": ms,
                            "attempts": attempt + 1,
                            "proxy": m101.group(0).strip(),
                            "ssh": f"{auth_info} · Auth OK" if (ssh_user and auth_info) else "WebSocket 101",
                        }
                    if not payload and b"\r\n" in buf:
                        break
                else:
                    txt_resp = buf.decode("utf-8", "ignore").strip()
                    first_line = txt_resp.splitlines()[0] if txt_resp else "Aucune réponse SSH"
                    last_err = {"ok": False, "error": first_line[:160], "attempts": attempt + 1}
                if not last_err.get("error"):
                    txt_resp = buf.decode("utf-8", "ignore").strip()
                    first_line = txt_resp.splitlines()[0] if txt_resp else "Aucune réponse SSH"
                    last_err = {"ok": False, "error": first_line[:160], "attempts": attempt + 1}
            finally:
                try:
                    sock.close()
                except Exception:
                    pass
        except Exception as exc:
            last_err = {"ok": False, "error": str(exc)[:180], "attempts": attempt + 1}
        if attempt + 1 < attempts:
            time.sleep(0.25)
    return last_err


def _test_vless_endpoint(host, port, sni="", security="tls", transport="tcp", proto="vless", host_hdr="", verify_cert_name="", timeout=6.0):
    host = (host or "").strip()
    proto_l = (proto or "vless").strip().lower()
    port = parse_int(port, _DEFAULT_PROTO_PORTS.get(proto_l, 443), 1, 65535)
    if not host:
        return {"ok": False, "error": "Hôte manquant"}
    if proto_l in ("wireguard", "hysteria2", "hysteria"):
        try:
            socket.getaddrinfo(host, port)
            return {"ok": True, "ms": 1.0, "proxy": "UDP/QUIC (DNS OK)", "ssh": f"{proto_l.upper()}"}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}
    t0 = time.perf_counter()
    # Sur TLS + SNI opérateur (ex. ws.batch.com sur firebaseremoteconfig.googleapis.com), essayer le SNI configuré puis fallback sur host_hdr / verifyCertName / host
    targets = []
    if security in ("tls", "reality"):
        targets.append((host, port, (sni or host).strip()))
        for alt_sni in (verify_cert_name, host):
            alt_sni = (alt_sni or "").strip()
            if alt_sni and (host, port, alt_sni) not in targets:
                targets.append((host, port, alt_sni))
        hh = _clean_relay_host(host_hdr)
        if hh and (hh, 443, hh) not in targets:
            targets.append((hh, 443, hh))
    else:
        targets.append((host, port, ""))

    last_err = ""
    for t_host, t_port, t_sni in targets:
        try:
            with socket.create_connection((t_host, t_port), timeout=timeout) as raw:
                if security in ("tls", "reality"):
                    ctx = ssl.create_default_context()
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                    with ctx.wrap_socket(raw, server_hostname=t_sni or t_host) as ss:
                        ms = round((time.perf_counter() - t0) * 1000, 1)
                        return {"ok": True, "ms": ms, "proxy": f"{ss.version()} ({t_sni or t_host})", "ssh": f"{proto_l.upper()} ({transport})"}
                ms = round((time.perf_counter() - t0) * 1000, 1)
                return {"ok": True, "ms": ms, "proxy": "TCP direct", "ssh": f"{proto_l.upper()} ({transport})"}
        except Exception as exc:
            last_err = str(exc)
    return {"ok": False, "error": last_err or "Connexion impossible"}


@app.post("/servers/test/<int:sid>")
@admin
def test_saved_server(sid):
    s = query_one("SELECT host, port, sni, mode, payload, ssh_user, ssh_pass, protocol, vless_cfg, admin_id FROM servers WHERE id=%s", (sid,))
    if not s:
        return jsonify(ok=False, error="Serveur introuvable"), 404
    if not is_superadmin() and int((s["admin_id"] if "admin_id" in s.keys() else 0) or 0) != current_admin_id():
        return jsonify(ok=False, error="Accès réservé au Super Admin"), 403
    proto = ((s["protocol"] if "protocol" in s.keys() else None) or "ssh").lower()
    if proto in XRAY_PROTOCOLS:
        try:
            vc = json.loads((s["vless_cfg"] if "vless_cfg" in s.keys() else "") or "{}")
        except Exception:
            vc = {}
        res = _test_vless_endpoint(
            s["host"], s["port"], sni=s["sni"] or "",
            security=vc.get("security", "tls"), transport=vc.get("transport", "tcp"), proto=proto,
            host_hdr=vc.get("host_hdr", ""), verify_cert_name=vc.get("verifyCertName", ""),
        )
    else:
        res = _test_ssh_relay(s["host"], s["port"], s["sni"], s["mode"], s["payload"], ssh_user=s["ssh_user"], ssh_pass=s["ssh_pass"])
    ok = bool(res.get("ok"))
    ms = float(res.get("ms") or 9999.0) if ok else 9999.0
    db().execute(
        "UPDATE servers SET last_ok=%s, last_ms=%s, last_check_ts=%s, fail_streak=%s WHERE id=%s",
        (ok, ms, int(time.time()), 0 if ok else (2 if res.get("auth_failed") else 1), sid),
    )
    db().commit()
    return jsonify(**res)


@app.post("/servers/test-raw")
@admin
def test_raw_server():
    j = request.get_json(silent=True) or {}
    proto = (j.get("protocol") or "ssh").strip().lower()
    if proto in XRAY_PROTOCOLS:
        return jsonify(**_test_vless_endpoint(
            j.get("host"), j.get("port"), sni=j.get("sni", ""),
            security=j.get("vless_security", "tls"), transport=j.get("vless_transport", "tcp"), proto=proto,
        ))
    return jsonify(**_test_ssh_relay(
        j.get("host"), j.get("port"), j.get("sni", ""), j.get("mode", ""), j.get("payload", ""),
        ssh_user=j.get("user", ""), ssh_pass=j.get("pass", ""),
    ))


@app.route("/plans", methods=["GET", "POST"])
@superadmin
def plans():
    if request.method == "POST":
        if not is_superadmin():
            return "Accès réservé au Super Admin", 403
        if not verify_csrf():
            return "CSRF invalide", 403
        f = request.form
        if f.get("del"):
            pid = parse_int(f["del"], 0)
            db().execute("DELETE FROM plans WHERE id=%s", (pid,))
            audit("Forfait supprimé", f"ID {pid}")
        elif f.get("tog"):
            pid = parse_int(f["tog"], 0)
            db().execute("UPDATE plans SET enabled=NOT enabled WHERE id=%s", (pid,))
            audit("Statut forfait", f"ID {pid}")
        else:
            name = (f.get("name") or "").strip()
            price = (f.get("price") or "").strip()
            color = (f.get("badge_color") or "#00e5ff").strip()
            desc = (f.get("description") or "").strip()
            dd = parse_int(f.get("duration_days"), 0, 0, 3650)
            dh = parse_int(f.get("duration_hours"), 0, 0, 23)
            dm = parse_int(f.get("duration_minutes"), 0, 0, 59)
            ds = parse_int(f.get("duration_seconds"), 0, 0, 59)
            gb = max(0.0, parse_float(f.get("gb"), 0.0))
            daily_gb = max(0.0, parse_float(f.get("daily_gb"), 0.0))
            if daily_gb > 0 and gb <= 0:
                gb = daily_gb
            down_m = max(0.0, parse_float(f.get("down_mbps"), 0.0))
            up_m = max(0.0, parse_float(f.get("up_mbps"), 0.0))
            max_u = parse_int(f.get("max_users"), 1, 1, 500)
            sid = parse_int(f.get("server_id"), 0) or None
            protos = ",".join(request.form.getlist("protocols")) or (f.get("protocols") or "SSH,WS,TLS,UDP").strip()
            block_p2p = bool(f.get("block_p2p"))
            p_carrier = (f.get("carrier") or "all").strip().lower()
            if p_carrier not in ("all", "orange", "mtn"):
                p_carrier = "all"
            img_b64 = (f.get("image_b64") or "").strip()
            if img_b64 and (not img_b64.startswith("data:image/") or len(img_b64) > 300_000):
                img_b64 = ""
            if f.get("pid"):
                pid = parse_int(f["pid"], 0)
                if f.get("clear_image"):
                    db().execute(
                        "UPDATE plans SET name=%s,price=%s,badge_color=%s,description=%s,"
                        "duration_days=%s,duration_hours=%s,duration_minutes=%s,duration_seconds=%s,"
                        "gb=%s,daily_gb=%s,down_mbps=%s,up_mbps=%s,max_users=%s,server_id=%s,protocols=%s,block_p2p=%s,carrier=%s,image_b64='' WHERE id=%s",
                        (name, price, color, desc, dd, dh, dm, ds, gb, daily_gb, down_m, up_m, max_u, sid, protos, block_p2p, p_carrier, pid),
                    )
                elif img_b64:
                    db().execute(
                        "UPDATE plans SET name=%s,price=%s,badge_color=%s,description=%s,"
                        "duration_days=%s,duration_hours=%s,duration_minutes=%s,duration_seconds=%s,"
                        "gb=%s,daily_gb=%s,down_mbps=%s,up_mbps=%s,max_users=%s,server_id=%s,protocols=%s,block_p2p=%s,carrier=%s,image_b64=%s WHERE id=%s",
                        (name, price, color, desc, dd, dh, dm, ds, gb, daily_gb, down_m, up_m, max_u, sid, protos, block_p2p, p_carrier, img_b64, pid),
                    )
                else:
                    db().execute(
                        "UPDATE plans SET name=%s,price=%s,badge_color=%s,description=%s,"
                        "duration_days=%s,duration_hours=%s,duration_minutes=%s,duration_seconds=%s,"
                        "gb=%s,daily_gb=%s,down_mbps=%s,up_mbps=%s,max_users=%s,server_id=%s,protocols=%s,block_p2p=%s,carrier=%s WHERE id=%s",
                        (name, price, color, desc, dd, dh, dm, ds, gb, daily_gb, down_m, up_m, max_u, sid, protos, block_p2p, p_carrier, pid),
                    )
                audit("Forfait modifié", name)
            else:
                db().execute(
                    "INSERT INTO plans(name,price,badge_color,description,duration_days,duration_hours,"
                    "duration_minutes,duration_seconds,gb,daily_gb,down_mbps,up_mbps,max_users,server_id,protocols,block_p2p,carrier,image_b64,created) "
                    "VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                    (name, price, color, desc, dd, dh, dm, ds, gb, daily_gb, down_m, up_m, max_u, sid, protos, block_p2p, p_carrier, img_b64, now()),
                )
                audit("Forfait créé", name, f"{p_carrier.upper()} · {dd}j {dh}h {dm}m {ds}s · {daily_gb:g} Go/jr / {gb} Go")
        db().commit()
        return redirect(url_for("plans"))

    rows = query_all("SELECT p.*, s.name AS srv_name FROM plans p LEFT JOIN servers s ON s.id=p.server_id ORDER BY p.id DESC")
    all_srv_ec = query_all("SELECT id,name,country,admin_id FROM servers WHERE enabled=TRUE")
    if is_superadmin():
        srv = all_srv_ec
    else:
        _a_ec = current_admin_id()
        _al_ec = allowed_server_ids_for_admin(_a_ec)
        srv = [x for x in all_srv_ec if int((x["admin_id"] if "admin_id" in x.keys() else 0) or 0) == _a_ec or int(x["id"]) in _al_ec]
    edit_id = parse_int(request.args.get("edit"), 0)
    edit_plan = query_one("SELECT * FROM plans WHERE id=%s", (edit_id,)) if edit_id else None
    return render_template("plans.html", rows=rows, srv=srv, e=edit_plan)


@app.route("/configs", methods=["GET", "POST"])
@admin
def configs():
    _ensure_admins_table()
    _ensure_config_admin_col()
    _is_sup_c = is_superadmin()
    _aid_c = current_admin_id()
    _my_res_ids_c = set() if _is_sup_c else {int(x["id"]) for x in query_all("SELECT id FROM resellers WHERE admin_id=%s", (_aid_c,))}
    _my_srv_ids_c = set() if _is_sup_c else {int(x["id"]) for x in query_all("SELECT id FROM servers WHERE admin_id=%s", (_aid_c,))}

    def _can_manage_cfg(cid_check):
        if _is_sup_c:
            return True
        rc = query_one("SELECT admin_id, reseller_id, server_id FROM configs WHERE id=%s", (cid_check,))
        if not rc:
            return False
        if int((rc["admin_id"] if "admin_id" in rc.keys() else 0) or 0) == _aid_c:
            return True
        if rc["reseller_id"] and int(rc["reseller_id"]) in _my_res_ids_c:
            return True
        if rc["server_id"] and int(rc["server_id"]) in _my_srv_ids_c:
            return True
        return False

    new = err = newlink = new_vless = None
    new_vless_list = []
    npv_ok_cid = parse_int(request.args.get("npv_ok"), 0)
    if npv_ok_cid and _can_manage_cfg(npv_ok_cid):
        _rc_ok = query_one("SELECT * FROM configs WHERE id=%s", (npv_ok_cid,))
        if _rc_ok and (_rc_ok["client_uuid"] or "").strip():
            _s_ok = query_one("SELECT * FROM servers WHERE id=%s", (_rc_ok["server_id"],))
            if _s_ok:
                _v_ok = build_npv_vless_uri(
                    _s_ok, _rc_ok["client_uuid"], cid=_rc_ok["id"],
                    label=_rc_ok["client"] or f"DevsVpn-NPV-{_rc_ok['id']}",
                    relay_host=(_rc_ok["relay_host"] if "relay_host" in _rc_ok.keys() else "") or "",
                )
                if _v_ok:
                    new = _rc_ok["code9"]
                    newlink = base_url() + "c/" + (_rc_ok["link_token"] or "")
                    new_vless = _v_ok
                    new_vless_list = [(_rc_ok["client"] or f"NPV #{_rc_ok['id']}", _v_ok)]
    if request.method == "POST":
        if not verify_csrf():
            return "CSRF invalide", 403
        f = request.form
        if f.get("enable_npv"):
            cid_e = parse_int(f["enable_npv"], 0)
            if cid_e and _can_manage_cfg(cid_e):
                cur_e = query_one("SELECT * FROM configs WHERE id=%s", (cid_e,))
                if cur_e and not cur_e["revoked"] and (cur_e["state"] or "") not in ("revoque", "srvdel"):
                    srv_e = query_one("SELECT * FROM servers WHERE id=%s", (cur_e["server_id"],))
                    if not srv_e or ((srv_e["protocol"] if "protocol" in srv_e.keys() else "") or "").lower() != "vless":
                        srv_e = query_one(
                            "SELECT * FROM servers WHERE enabled=TRUE AND LOWER(COALESCE(protocol,''))='vless' "
                            "ORDER BY last_ok DESC, last_ms ASC, id ASC LIMIT 1"
                        )
                    if srv_e:
                        cu_e = ((cur_e["client_uuid"] if "client_uuid" in cur_e.keys() else "") or "").strip() or str(uuid.uuid4())
                        rh_e = _clean_relay_host((cur_e["relay_host"] if "relay_host" in cur_e.keys() else "") or "")
                        if not rh_e:
                            rh_e = pick_balanced_relay(srv_e)
                        db().execute(
                            "UPDATE configs SET server_id=%s, server_name=%s, client_uuid=%s, relay_host=%s, rev=COALESCE(rev,1)+1 WHERE id=%s",
                            (srv_e["id"], srv_e["name"], cu_e, rh_e, cid_e),
                        )
                        audit("Activation NPV rapide", f"ID {cid_e} · {cur_e['client'] or cur_e['code9']}", rh_e or "auto")
                        db().commit()
                        return redirect(url_for("configs", npv_ok=cid_e))
            return redirect(url_for("configs"))
        if f.get("bulk_action"):
            bact = f.get("bulk_action")
            ids = [parse_int(x, 0) for x in f.getlist("ids") if parse_int(x, 0) > 0 and _can_manage_cfg(parse_int(x, 0))]
            if ids:
                now_ts = int(time.time())
                for cid in ids:
                    if bact == "extend30":
                        cur = query_one("SELECT expires FROM configs WHERE id=%s", (cid,))
                        if cur:
                            base_ts = max(now_ts, ts_of(cur["expires"]))
                            new_exp = datetime.fromtimestamp(base_ts + 30 * 86400, tz=timezone.utc).strftime("%Y-%m-%d %H:%M")
                            db().execute("UPDATE configs SET expires=%s WHERE id=%s", (new_exp, cid))
                    elif bact == "revoke":
                        db().execute("UPDATE configs SET revoked=TRUE, state='revoque', online_ts=0 WHERE id=%s", (cid,))
                    elif bact == "pause":
                        db().execute("UPDATE configs SET state=CASE WHEN state='pause' THEN 'actif' ELSE 'pause' END, online_ts=0 WHERE id=%s AND revoked=FALSE AND state NOT IN ('revoque','srvdel','admin_off')", (cid,))
                    elif bact == "delete":
                        db().execute("DELETE FROM configs WHERE id=%s", (cid,))
                audit("Action groupée", bact, f"{len(ids)} code(s)")
                db().commit()
            return redirect(url_for("configs"))
        if f.get("rev"):
            cid = parse_int(f["rev"], 0)
            if _can_manage_cfg(cid):
                db().execute("UPDATE configs SET revoked=TRUE, state='revoque', online_ts=0 WHERE id=%s", (cid,))
                audit("Code révoqué", f"ID {cid}")
                db().commit()
            return redirect(url_for("configs"))
        if f.get("pau"):
            cid = parse_int(f["pau"], 0)
            if _can_manage_cfg(cid):
                db().execute(
                    "UPDATE configs SET state=CASE WHEN state='pause' THEN 'actif' ELSE 'pause' END, online_ts=0 "
                    "WHERE id=%s AND revoked=FALSE AND state NOT IN ('revoque','srvdel','admin_off')", (cid,),
                )
                audit("Pause/Reprise", f"ID {cid}")
                db().commit()
            return redirect(url_for("configs"))
        if f.get("addgb"):
            cid = parse_int(f["addgb"], 0)
            g_add = parse_float(f.get("gbv"), 0.0)
            if g_add > 0 and _can_manage_cfg(cid):
                db().execute("UPDATE configs SET gb=COALESCE(gb,0)+%s WHERE id=%s", (g_add, cid))
                audit("Quota ajouté", f"ID {cid}", f"+{g_add} Go")
                db().commit()
            return redirect(url_for("configs"))
        if f.get("reset"):
            cid = parse_int(f["reset"], 0)
            if _can_manage_cfg(cid):
                db().execute("UPDATE configs SET used=0, rev=COALESCE(rev,1)+1 WHERE id=%s", (cid,))
                db().execute("UPDATE config_devices SET used=0, blob_base_used=0, blob_rev=COALESCE(blob_rev,0)+1 WHERE config_id=%s", (cid,))
                audit("Trafic réinitialisé", f"ID {cid}")
                db().commit()
            return redirect(url_for("configs"))
        if f.get("ext"):
            cid = parse_int(f["ext"], 0)
            cur = query_one("SELECT expires FROM configs WHERE id=%s", (cid,)) if _can_manage_cfg(cid) else None
            if cur:
                base_ts = max(int(time.time()), ts_of(cur["expires"]))
                new_exp = datetime.fromtimestamp(base_ts + 30 * 86400, tz=timezone.utc).strftime("%Y-%m-%d %H:%M")
                db().execute("UPDATE configs SET expires=%s WHERE id=%s", (new_exp, cid))
                audit("Prolongation +30j", f"ID {cid}", new_exp)
                db().commit()
            return redirect(url_for("configs"))
        if f.get("del"):
            cid = parse_int(f["del"], 0)
            if _can_manage_cfg(cid):
                db().execute("DELETE FROM configs WHERE id=%s", (cid,))
                audit("Client supprimé", f"ID {cid}")
                db().commit()
            return redirect(url_for("configs"))
        if f.get("clean_expired"):
            all_cf = query_all("SELECT id,revoked,state,expires,admin_id,reseller_id,server_id FROM configs")
            exp_ids = [r["id"] for r in all_cf if cstatus(r) == "expire" and (_is_sup_c or _can_manage_cfg(r["id"]))]
            for eid in exp_ids:
                db().execute("DELETE FROM configs WHERE id=%s", (eid,))
            audit("Nettoyage expirés", f"{len(exp_ids)} supprimé(s)")
            db().commit()
            return redirect(url_for("configs"))
        if f.get("reset_all"):
            if _is_sup_c:
                db().execute("UPDATE configs SET used=0, rev=COALESCE(rev,1)+1")
                db().execute("UPDATE config_devices SET used=0, blob_base_used=0, blob_rev=COALESCE(blob_rev,0)+1")
            else:
                all_cf = query_all("SELECT id FROM configs")
                for rc in all_cf:
                    if _can_manage_cfg(rc["id"]):
                        db().execute("UPDATE configs SET used=0, rev=COALESCE(rev,1)+1 WHERE id=%s", (rc["id"],))
                        db().execute("UPDATE config_devices SET used=0, blob_base_used=0, blob_rev=COALESCE(blob_rev,0)+1 WHERE config_id=%s", (rc["id"],))
            audit("Reset trafic global", "Tous les clients" if _is_sup_c else f"Admin #{_aid_c}")
            db().commit()
            return redirect(url_for("configs"))
        if f.get("clone"):
            cid = parse_int(f["clone"], 0)
            src = query_one("SELECT * FROM configs WHERE id=%s", (cid,)) if _can_manage_cfg(cid) else None
            if src:
                c_code = gen_code9()
                c_tok = secrets.token_urlsafe(16)
                c_name = f"{src['client']} (copie)" if src["client"] else "Copie"
                qmode_s = src["quota_mode"] if "quota_mode" in src.keys() and src["quota_mode"] else "common"
                db().execute(
                    "INSERT INTO configs(hwid,server_id,server_name,created,expires,gb,down_mbps,up_mbps,plan_name,client,code9,max_users,quota_mode,admin_id,link_token,npvs,npvs_name) "
                    "VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                    ("", src["server_id"], src["server_name"], now_sec(), src["expires"], src["gb"], src["down_mbps"], src["up_mbps"], src["plan_name"], c_name, c_code, src["max_users"], qmode_s, _aid_c, c_tok, src["npvs"], src["npvs_name"]),
                )
                audit("Compte dupliqué", c_name, c_code)
                db().commit()
            return redirect(url_for("configs"))

        hwid = (f.get("hwid") or "").strip().upper()
        nusers = parse_int(f.get("users") or 1, default=0, min_val=0)
        srv_choice = (f.get("server") or "auto").strip().lower()
        bsrv_choice = (f.get("backup_server") or "auto").strip().lower()
        npv_req = bool(f.get("npv_mode"))
        s = None
        bs = None
        auto_srv_c = srv_choice in ("", "auto")
        if auto_srv_c:
            _car_hint_c = _clean_carrier((f.get("carrier_custom") or "").strip() or (f.get("carrier") or ""), allow_empty=True)
            s, bs = _pick_balanced_server_across_vps(npv_mode=npv_req, carrier=_car_hint_c)
        else:
            s = query_one("SELECT * FROM servers WHERE id=%s", (parse_int(srv_choice, 0),))
            if npv_req and s and ((s["protocol"] if "protocol" in s.keys() else "") or "").lower() != "vless":
                s, bs = _pick_balanced_server_across_vps(npv_mode=True)
        if s:
            if bsrv_choice not in ("", "auto", "none"):
                cand_b = query_one("SELECT * FROM servers WHERE id=%s", (parse_int(bsrv_choice, 0),))
                if cand_b and cand_b["id"] != s["id"]:
                    bs = cand_b
            elif bsrv_choice != "none" and bs is None:
                best_b = pick_best_servers(limit=1, exclude_id=s["id"], ensure_fresh=False)
                bs = best_b[0] if best_b else None
        gb = parse_float(f.get("gb"), -1.0)
        down_m = max(0.0, parse_float(f.get("down_mbps"), 0.0))
        up_m = max(0.0, parse_float(f.get("up_mbps"), 0.0))
        days = parse_int(f.get("days") or 0, default=-1, min_val=-1)
        hours = parse_int(f.get("hours") or 0, default=-1, min_val=-1, max_val=23)
        minutes = parse_int(f.get("minutes") or 0, default=-1, min_val=-1, max_val=59)
        seconds = parse_int(f.get("seconds") or 0, default=-1, min_val=-1, max_val=59)
        qty = parse_int(f.get("qty") or 1, default=1, min_val=1, max_val=20)
        plan_id = parse_int(f.get("plan_id"), 0)
        plan_row = query_one("SELECT name FROM plans WHERE id=%s", (plan_id,)) if plan_id else None
        plan_name = plan_row["name"] if plan_row else ""

        nf = request.files.get("npvs")
        nbytes = None
        nname = ""
        if nf and nf.filename:
            nbytes = nf.stream.read(1048577)
            nname = re.sub(r"[^\w.\-]", "_", nf.filename)[:80]

        if hwid and not HWID_RE.match(hwid):
            err = "HWID invalide (format XXXX-XXXX-XXXX-XXXX)"
        elif nusers < 1:
            err = "Nombre de personnes invalide"
        elif not s:
            err = "Aucun serveur VLESS actif disponible pour le mode NPV Tunnel" if npv_req else "Choisissez un serveur"
        elif gb < 0:
            err = "Quota invalide"
        elif days < 0 or hours < 0 or minutes < 0 or seconds < 0:
            err = "Durée invalide (J/H/M/S)"
        elif nbytes is not None and (len(nbytes) > 1048576 or not nbytes.startswith(b"NPVS")):
            err = "Fichier .npvs invalide"
        else:
            exp_s = calc_expires(days, hours, minutes, seconds)
            cname = (f.get("client") or "").strip()
            is_bcast = bool(f.get("is_broadcast")) and _is_sup_c
            group_id = parse_int(f.get("group_id"), 0)
            if group_id:
                grp_row = query_one("SELECT id, name FROM groups WHERE id=%s", (group_id,)) if _is_sup_c else query_one("SELECT id, name FROM groups WHERE id=%s AND admin_id=%s", (group_id, _aid_c))
            else:
                grp_row = None
            group_name = grp_row["name"] if grp_row else ""
            if not grp_row:
                group_id = None
            qmode_raw = (f.get("quota_mode") or "common").strip().lower()
            if qmode_raw == "common":
                qmode = "common"
            elif qmode_raw == "split" and gb > 0:
                if grp_row:
                    cnt_row = query_one("SELECT COUNT(*) AS c FROM group_members WHERE group_id=%s", (grp_row["id"],))
                else:
                    cnt_row = query_one("SELECT COUNT(*) AS c FROM devices WHERE banned=FALSE")
                dev_cnt = max(1, int(cnt_row["c"] or 1)) if cnt_row else 1
                gb = round(gb / dev_cnt, 2)
                qmode = "individual"
            else:
                qmode = "individual"
            if is_bcast or grp_row:
                hwid = ""
            if grp_row:
                is_bcast = False
            created_codes = []
            cfg_carrier = _clean_carrier((f.get("carrier_custom") or "").strip() or (f.get("carrier") or ""), allow_empty=True)
            npv_mode = bool(f.get("npv_mode"))
            npv_id_c = _clean_npv_id(f.get("npv_id") or "")
            manual_relay_c = _validate_srv_relay(s, f.get("relay_host") or "")
            relay_batch_c = {}
            vps_batch_c = {}
            is_vless_c = ((s["protocol"] if "protocol" in s.keys() else "") or "").lower() == "vless"
            include_mtn = bool(f.get("include_mtn"))
            s_car = _clean_carrier((s["carrier"] if "carrier" in s.keys() else "") or "all", allow_empty=False)
            mtn_srv = None
            if include_mtn and s_car != "mtn" and cfg_carrier != "mtn":
                s_vid_c = int((s["vps_id"] if "vps_id" in s.keys() else 1) or 1)
                mtn_srv = query_one(
                    "SELECT * FROM servers WHERE enabled=TRUE AND COALESCE(vps_id,1)=%s AND LOWER(COALESCE(carrier,''))='mtn' "
                    "ORDER BY last_ok DESC, last_ms ASC, id ASC LIMIT 1",
                    (s_vid_c,),
                )
            _aq_c = _admin_quota_info(_aid_c)
            if _aq_c is not None:
                _eff_u_c = 1 if hwid else max(1, nusers)
                _cost_c = (gb * qty) if qmode == "common" else (gb * _eff_u_c * qty)
                if gb <= 0:
                    return redirect(url_for("configs", err="Admin Cat. B : un quota Go (> 0) est obligatoire (illimité réservé à Cat. A)."))
                if not _admin_spend_gb(_aid_c, _cost_c):
                    return redirect(url_for("configs", err=f"Quota Admin Cat. B insuffisant ({_aq_c['rem_gb']:.1f} Go restants, {_cost_c:.1f} Go requis)."))
            for idx in range(qty):
                if auto_srv_c:
                    cur_s, cur_bs = _pick_balanced_server_across_vps(npv_mode=npv_mode, carrier=cfg_carrier, batch_counts=vps_batch_c)
                    cur_s = cur_s or s
                    cur_bs = cur_bs if (bsrv_choice in ("", "auto")) else bs
                else:
                    cur_s, cur_bs = s, bs
                cur_is_vless = ((cur_s["protocol"] if "protocol" in cur_s.keys() else "") or "").lower() == "vless"
                picked_relay = (manual_relay_c if cur_s["id"] == s["id"] else "") or (pick_balanced_relay(cur_s, relay_batch_c) if cur_is_vless else "")
                code_i = gen_code9()
                tok_i = secrets.token_urlsafe(16)
                c_uuid_i = str(uuid.uuid4()) if npv_mode else ""
                base_lbl = f"{cname} #{idx+1}" if (cname and qty > 1) else (cname or (f"Groupe {group_name}" if group_name else ""))
                label_i = base_lbl
                eff_c_i = "all" if mtn_srv else (cfg_carrier or "")
                eff_plan_i = (f"{plan_name} · Orange+MTN" if plan_name else "Orange + Bonus MTN") if mtn_srv else plan_name
                b_srv_id = mtn_srv["id"] if mtn_srv else (cur_bs["id"] if cur_bs else None)
                b_srv_nm = mtn_srv["name"] if mtn_srv else (cur_bs["name"] if cur_bs else "")
                d_gb_c = 0.0
                d_rst_c = ""
                db().execute(
                    "INSERT INTO configs(hwid,server_id,server_name,backup_server_id,backup_server_name,created,expires,gb,daily_gb,daily_reset_day,down_mbps,up_mbps,plan_name,client,code9,max_users,quota_mode,is_broadcast,group_id,group_name,carrier,client_uuid,relay_host,npv_id,admin_id,link_token,npvs,npvs_name) "
                    "VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                    (hwid, cur_s["id"], cur_s["name"], b_srv_id, b_srv_nm, now_sec(), exp_s, gb, d_gb_c, d_rst_c, down_m, up_m, eff_plan_i, label_i, code_i, 1 if hwid else nusers, qmode, is_bcast, group_id, group_name, eff_c_i, c_uuid_i, picked_relay, npv_id_c, _aid_c, tok_i, nbytes, nname),
                )
                created_row = query_one("SELECT id FROM configs WHERE code9=%s", (code_i,))
                cid_i = created_row["id"] if created_row else 0
                v_uri_i = build_npv_vless_uri(cur_s, c_uuid_i, cid=cid_i, label=label_i or f"DevsVpn-NPV-{cid_i}", relay_host=picked_relay) if c_uuid_i else ""
                if v_uri_i:
                    new_vless_list.append((label_i or f"NPV #{cid_i}", v_uri_i))
                created_codes.append((code_i, tok_i, v_uri_i))
            if hwid:
                device(hwid)
            new = created_codes[0][0]
            newlink = base_url() + "c/" + created_codes[0][1]
            new_vless = created_codes[0][2] or None
            b_lbl = f" + {bs['name']}" if bs else ""
            m_lbl = " + Bonus MTN 1 Go" if mtn_srv else ""
            n_lbl = " [NPV]" if npv_mode else ""
            g_lbl = f"👥 {group_name} · " if group_name else ("🎁 " if is_bcast else "")
            audit("Code(s) généré(s)", f"{g_lbl}{qty}x {cname or new}{n_lbl}", f"{s['name']}{b_lbl}{m_lbl} · {gb} Go · {days}j {hours}h {minutes}m {seconds}s")
            db().commit()

    cur_vid_c = current_vps_id()
    v_sids_c = vps_server_ids(cur_vid_c)
    srv_map = {s["id"]: s for s in query_all("SELECT * FROM servers")}
    _is_sup_c = is_superadmin()
    _aid_c = current_admin_id()
    _allow_c = set() if _is_sup_c else allowed_server_ids_for_admin(_aid_c)
    srv = sorted(
        [
            {"id": s["id"], "name": s["name"], "country": s["country"], "last_ok": s["last_ok"], "last_ms": s["last_ms"]}
            for s in srv_map.values()
            if s["enabled"]
            and int((s["vps_id"] if "vps_id" in s.keys() else 1) or 1) == cur_vid_c
            and (_is_sup_c or int((s["admin_id"] if "admin_id" in s.keys() else 0) or 0) == _aid_c or int(s["id"]) in _allow_c)
        ],
        key=lambda x: (0 if x["last_ok"] else 1, float(x["last_ms"] or 9999), x["id"]),
    )
    plan_list = query_all("SELECT * FROM plans WHERE enabled=TRUE ORDER BY id DESC")
    if _is_sup_c:
        group_list = query_all("SELECT g.*, (SELECT COUNT(*) FROM group_members m WHERE m.group_id=g.id) AS member_count FROM groups g WHERE COALESCE(g.vps_id,1)=%s ORDER BY g.id DESC", (cur_vid_c,))
    else:
        group_list = query_all("SELECT g.*, (SELECT COUNT(*) FROM group_members m WHERE m.group_id=g.id) AS member_count FROM groups g WHERE g.admin_id=%s AND COALESCE(g.vps_id,1)=%s ORDER BY g.id DESC", (_aid_c, cur_vid_c))
    adm_map = {}
    try:
        for ar in query_all("SELECT id, username, display_name, enabled FROM admins"):
            adm_map[int(ar["id"])] = dict(ar)
    except Exception:
        try:
            db().rollback()
        except Exception:
            pass
    raw_rows = query_all(
        "SELECT c.*, (SELECT COUNT(*) FROM config_devices d WHERE d.config_id=c.id) AS nusers, "
        "(SELECT COUNT(*) FROM config_online o WHERE o.config_id=c.id AND o.online_ts>%s) AS non "
        "FROM configs c ORDER BY c.id DESC LIMIT 400",
        (int(time.time()),),
    )
    rows = []
    for r in raw_rows:
        if not is_cfg_in_vps(r, cur_vid_c, v_sids_c):
            continue
        owner_aid = config_owner_admin_id(r)
        if not _is_sup_c:
            if owner_aid != _aid_c and not (r["server_id"] and int(r["server_id"]) in _my_srv_ids_c):
                continue
        rd = dict(r)
        rd["owner_admin_id"] = owner_aid
        adm_info = adm_map.get(owner_aid)
        rd["owner_admin_user"] = (adm_info["username"] if adm_info else "") if owner_aid > 0 else ""
        rd["owner_admin_disabled"] = bool(owner_aid > 0 and adm_info and not adm_info["enabled"])
        s_obj = srv_map.get(rd["server_id"])
        bs_obj = resolve_backup_server(r, s_obj, srv_map=srv_map) if s_obj else None
        rd["resolved_backup_name"] = bs_obj["name"] if bs_obj else ""
        rd["effective_carrier"] = _clean_carrier(rd.get("carrier") or (s_obj["carrier"] if s_obj and "carrier" in s_obj.keys() else ""), allow_empty=True)
        rd["is_vless_srv"] = bool(s_obj and ((s_obj["protocol"] if "protocol" in s_obj.keys() else "") or "").lower() == "vless")
        rd["npv_vless_uri"] = build_npv_vless_uri(s_obj, rd.get("client_uuid") or "", cid=rd["id"], label=rd.get("client") or rd.get("plan_name") or f"DevsVpn-NPV-{rd['id']}", relay_host=rd.get("relay_host") or "") if (s_obj and rd.get("client_uuid")) else ""
        _gb_orig = float(rd["gb"] or 0)
        _hw_cfg = (rd.get("hwid") or "").strip().upper()
        _is_single_or_common = bool(_hw_cfg) or ((rd.get("quota_mode") or "common") != "individual")
        if _gb_orig > 0 and _is_single_or_common:
            _u_cfg = cfg_used_for(rd, _hw_cfg or None)
            _left_cfg = max(0, int(_gb_orig * 1024**3) - _u_cfg)
            _uri_gb = _remaining_gb_from_bytes(_left_cfg) if _left_cfg > 0 else -1.0
        else:
            _uri_gb = _gb_orig
        rd["devsvpn_uri"] = (
            lock_v2(
                cfg_payload(
                    s_obj, rd["id"], ts_of(rd["expires"]), _uri_gb,
                    rd["client"] or "", ts_of(rd["created"]),
                    rd["down_mbps"] or 0, rd["up_mbps"] or 0, rd["plan_name"] or "",
                    backup_s=bs_obj,
                    carrier=rd.get("carrier") or "",
                    group_name=rd.get("group_name") or "",
                    hwid=_hw_cfg,
                    preferred_relay=rd.get("relay_host") or "",
                )
            )
            if (s_obj and _uri_gb >= 0)
            else ""
        )
        rows.append(rd)
    _ack_map_c = get_delivery_map([x["id"] for x in rows if x.get("hwid") and not x.get("client_uuid")])
    for _x in rows:
        _x["delivered_at"] = _ack_map_c.get(int(_x["id"]), "")
    return render_template(
        "configs.html", srv=srv, plans=plan_list, groups=group_list, rows=rows, new=new, err=err,
        nowts=int(time.time()), newlink=newlink, new_vless=new_vless, new_vless_list=new_vless_list, base=base_url(),
    )


@app.get("/configs/<int:cid>/export.devsvpn")
@admin
def export_devsvpn_file(cid):
    _ensure_config_admin_col()
    r = query_one("SELECT * FROM configs WHERE id=%s", (cid,))
    if not r or not can_admin_access_cfg(r):
        return "Introuvable", 404
    s_obj = query_one("SELECT * FROM servers WHERE id=%s", (r["server_id"],))
    if not s_obj:
        return "Serveur introuvable", 404
    gb_orig = float(r["gb"] or 0)
    hw_cfg = (r["hwid"] or "").strip().upper()
    qmode_cfg = (r["quota_mode"] if "quota_mode" in r.keys() else "common") or "common"
    is_single_or_common = bool(hw_cfg) or (qmode_cfg != "individual")
    export_gb = gb_orig
    if gb_orig > 0 and is_single_or_common:
        u_exp = cfg_used_for(r, hw_cfg or None)
        left_exp = max(0, int(gb_orig * 1024**3) - u_exp)
        if left_exp <= 0:
            return "Quota épuisé pour cette configuration", 403
        export_gb = _remaining_gb_from_bytes(left_exp)
        if hw_cfg and u_exp > 0:
            _rebase_device_blob(r, hw_cfg, u_exp)
            db().commit()
    bs_obj = resolve_backup_server(r, s_obj)
    uri = lock_v2(
        cfg_payload(
            s_obj, r["id"], ts_of(r["expires"]), export_gb,
            r["client"] or "", ts_of(r["created"]),
            r["down_mbps"] or 0, r["up_mbps"] or 0, r["plan_name"] or "",
            backup_s=bs_obj,
            carrier=(r["carrier"] if "carrier" in r.keys() else "") or "",
            group_name=(r["group_name"] if "group_name" in r.keys() else "") or "",
            hwid=hw_cfg,
            preferred_relay=(r["relay_host"] if "relay_host" in r.keys() else "") or "",
        )
    )
    fname = re.sub(r"[^\w\-]", "_", (r["client"] or r["code9"] or f"config_{cid}")) + ".devsvpn"
    return Response(uri, mimetype="application/octet-stream", headers={"Content-Disposition": f'attachment; filename="{fname}"'})


@app.route("/configs/edit/<int:cid>", methods=["GET", "POST"])
@admin
def edit_config(cid):
    r = query_one("SELECT * FROM configs WHERE id=%s", (cid,))
    if not r or not can_admin_access_cfg(r):
        return redirect(url_for("configs"))
    if request.method == "POST":
        if not verify_csrf():
            return "CSRF invalide", 403
        f = request.form
        s = query_one("SELECT * FROM servers WHERE id=%s", (parse_int(f.get("server"), 0),))
        bs_raw = (f.get("backup_server") or "auto").strip().lower()
        bs = None
        if bs_raw not in ("", "auto", "none"):
            bs = query_one("SELECT * FROM servers WHERE id=%s", (parse_int(bs_raw, 0),))
        gb = max(0.0, parse_float(f.get("gb"), 0.0))
        down_m = max(0.0, parse_float(f.get("down_mbps"), 0.0))
        up_m = max(0.0, parse_float(f.get("up_mbps"), 0.0))
        max_u = parse_int(f.get("max_users"), 1, 1, 500)
        cname = (f.get("client") or "").strip()
        hwid_new = (f.get("hwid") or "").strip().upper()
        if hwid_new and not HWID_RE.match(hwid_new):
            hwid_new = r["hwid"] or ""
        qmode_new = "common" if (f.get("quota_mode") or "").strip().lower() == "common" else "individual"
        is_bcast_new = bool(f.get("is_broadcast")) and is_superadmin()
        gid_new = parse_int(f.get("group_id"), 0)
        if gid_new:
            grp_new = query_one("SELECT id, name FROM groups WHERE id=%s", (gid_new,)) if is_superadmin() else query_one("SELECT id, name FROM groups WHERE id=%s AND admin_id=%s", (gid_new, current_admin_id()))
        else:
            grp_new = None
        gname_new = grp_new["name"] if grp_new else ""
        if not grp_new:
            gid_new = None
        if is_bcast_new or grp_new:
            hwid_new = ""
        if grp_new:
            is_bcast_new = False
        dur_mode = f.get("dur_mode", "keep")
        exp_s = r["expires"]
        if dur_mode == "unlimited":
            exp_s = None
        elif dur_mode in ("set_from_now", "add_time"):
            dd = parse_int(f.get("days"), 0, 0, 3650)
            dh = parse_int(f.get("hours"), 0, 0, 23)
            dm = parse_int(f.get("minutes"), 0, 0, 59)
            ds = parse_int(f.get("seconds"), 0, 0, 59)
            base_ts = int(time.time()) if dur_mode == "set_from_now" else max(int(time.time()), ts_of(r["expires"]))
            exp_s = calc_expires(dd, dh, dm, ds, base_ts=base_ts)

        srv_id = s["id"] if s else r["server_id"]
        srv_name = s["name"] if s else r["server_name"]
        bs_id = bs["id"] if (bs and bs["id"] != srv_id) else None
        bs_name = bs["name"] if (bs and bs["id"] != srv_id) else ""
        car_new = _clean_carrier((f.get("carrier_custom") or "").strip() or (f.get("carrier") or ""), allow_empty=True)
        npv_act = (f.get("npv_action") or "keep").strip().lower()
        cur_uuid = (r["client_uuid"] if "client_uuid" in r.keys() else "") or ""
        if npv_act == "enable":
            new_uuid = cur_uuid or str(uuid.uuid4())
        elif npv_act == "regen":
            new_uuid = str(uuid.uuid4())
        elif npv_act == "disable":
            new_uuid = ""
        else:
            new_uuid = cur_uuid
        npv_id_new = _clean_npv_id(f.get("npv_id") if "npv_id" in f else ((r["npv_id"] if "npv_id" in r.keys() else "") or ""))
        db().execute(
            "UPDATE configs SET client=%s,hwid=%s,server_id=%s,server_name=%s,backup_server_id=%s,backup_server_name=%s,"
            "gb=%s,down_mbps=%s,up_mbps=%s,max_users=%s,quota_mode=%s,is_broadcast=%s,group_id=%s,group_name=%s,carrier=%s,client_uuid=%s,npv_id=%s,expires=%s,rev=COALESCE(rev,1)+1 WHERE id=%s",
            (cname, hwid_new, srv_id, srv_name, bs_id, bs_name, gb, down_m, up_m, max_u, qmode_new, is_bcast_new, gid_new, gname_new, car_new, new_uuid, npv_id_new, exp_s, cid),
        )
        audit("Compte modifié", cname or r["code9"], f"{gb} Go · exp={exp_s or 'Illimitée'}{' · NPV' if new_uuid else ''}")
        db().commit()
        nxt = (f.get("next") or request.args.get("next") or "").strip()
        return redirect(url_for("npv_users") if nxt == "npv" else url_for("configs"))

    all_srv_ec = query_all("SELECT id,name,country,admin_id FROM servers WHERE enabled=TRUE")
    if is_superadmin():
        srv = all_srv_ec
    else:
        _a_ec = current_admin_id()
        _al_ec = allowed_server_ids_for_admin(_a_ec)
        srv = [x for x in all_srv_ec if int((x["admin_id"] if "admin_id" in x.keys() else 0) or 0) == _a_ec or int(x["id"]) in _al_ec]
    if is_superadmin():
        group_list = query_all("SELECT g.*, (SELECT COUNT(*) FROM group_members m WHERE m.group_id=g.id) AS member_count FROM groups g ORDER BY g.id DESC")
    else:
        group_list = query_all("SELECT g.*, (SELECT COUNT(*) FROM group_members m WHERE m.group_id=g.id) AS member_count FROM groups g WHERE g.admin_id=%s ORDER BY g.id DESC", (current_admin_id(),))
    rem_sec = max(0, ts_of(r["expires"]) - int(time.time())) if r["expires"] else 0
    rem_d, rem = divmod(rem_sec, 86400)
    rem_h, rem = divmod(rem, 3600)
    rem_m, rem_s = divmod(rem, 60)
    cur_srv_obj = query_one("SELECT * FROM servers WHERE id=%s", (r["server_id"],))
    cu_ec = ((r["client_uuid"] if "client_uuid" in r.keys() else "") or "").strip()
    rh_ec = ((r["relay_host"] if "relay_host" in r.keys() else "") or "").strip()
    npv_uri_ec = build_npv_vless_uri(cur_srv_obj, cu_ec, cid=r["id"], label=r["client"] or f"DevsVpn-NPV-{r['id']}", relay_host=rh_ec) if (cu_ec and cur_srv_obj) else ""
    return render_template("edit_config.html", r=r, srv=srv, groups=group_list, rem=(rem_d, rem_h, rem_m, rem_s), npv_uri=npv_uri_ec, next_page=(request.args.get("next") or ""))


@app.get("/configs/export.csv")
@app.get("/export/configs.csv")
@admin
def export_configs_csv():
    all_rows = query_all("SELECT id, client, code9, hwid, server_name, plan_name, gb, used, quota_mode, expires, state, revoked, admin_id, reseller_id, server_id, created FROM configs ORDER BY id DESC")
    rows = [r for r in all_rows if can_admin_access_cfg(r)]
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["ID", "Client", "Code", "HWID", "Serveur", "Forfait", "Quota Go", "Conso octets", "Mode Quota", "Expiration", "État", "Créé le"])
    for r in rows:
        w.writerow([r["id"], r["client"], r["code9"], r["hwid"] or "Partagé", r["server_name"], r["plan_name"], r["gb"], r["used"], r["quota_mode"], to_cmr(r["expires"]) if r["expires"] else "Illimitée", cstatus(r), to_cmr(r["created"])])
    return Response(buf.getvalue(), mimetype="text/csv; charset=utf-8", headers={"Content-Disposition": 'attachment; filename="devs-vpn-configs.csv"'})


@app.get("/configs/<int:cid>/connectes")
@admin
def config_online_list(cid):
    if not can_admin_access_cfg(cid):
        return jsonify([]), 403
    nowts = int(time.time())
    rows = query_all(
        "SELECT o.*, COALESCE(NULLIF(o.ip,''), d.last_ip, '') AS eff_ip, "
        "COALESCE(NULLIF(o.country,''), d.last_country, '') AS eff_country, "
        "COALESCE(NULLIF(o.city,''), d.last_city, '') AS eff_city, "
        "COALESCE(NULLIF(o.region,''), d.last_region, '') AS eff_region, "
        "COALESCE(o.lat, d.last_lat) AS eff_lat, COALESCE(o.lon, d.last_lon) AS eff_lon "
        "FROM config_online o LEFT JOIN devices d ON d.hwid=o.hwid "
        "WHERE o.config_id=%s ORDER BY (o.online_ts>%s) DESC, o.last_seen DESC",
        (cid, nowts),
    )
    out = []
    for r in rows:
        cc = (r["eff_country"] or "").upper()
        out.append({
            "model": r["model"] or "",
            "hwid": r["hwid"],
            "online": (r["online_ts"] or 0) > nowts,
            "last": to_cmr(r["last_seen"] or ""),
            "ip": r["eff_ip"] or "",
            "country": cc,
            "flag": _country_flag(cc),
            "city": r["eff_city"] or "",
            "region": r["eff_region"] or "",
            "lat": r["eff_lat"],
            "lon": r["eff_lon"],
        })
    return jsonify(out)


def _collect_geo_devices():
    """Collecte les appareils connectés et récemment actifs avec géolocalisation (filtrés par VPS actif & admin)."""
    is_sup = is_superadmin()
    cur_aid = current_admin_id()
    cur_vid = current_vps_id()
    vps_sids = vps_server_ids(cur_vid)
    nowts = int(time.time())
    all_cfgs = query_all("SELECT id, client, server_id, server_name, group_name, quota_mode, gb, used, admin_id FROM configs")
    cfg_map = {}
    for c in all_cfgs:
        if not is_cfg_in_vps(c, cur_vid, vps_sids):
            continue
        if not is_sup and int(c["admin_id"] or 0) != cur_aid:
            continue
        cfg_map[int(c["id"])] = c
    vps_ips = _vps_ip_set()
    raw_o = query_all(
        "SELECT o.config_id, o.hwid, o.model, o.online_ts, o.last_seen, "
        "o.ip AS ses_ip, o.country AS ses_country, o.city AS ses_city, o.region AS ses_region, o.lat AS ses_lat, o.lon AS ses_lon, "
        "d.last_ip AS real_ip, d.last_country AS real_country, d.last_city AS real_city, d.last_region AS real_region, d.last_lat AS real_lat, d.last_lon AS real_lon, "
        "COALESCE(d.used_bytes, 0) AS dev_used "
        "FROM config_online o LEFT JOIN devices d ON d.hwid=o.hwid "
        "ORDER BY (o.online_ts>%s) DESC, o.last_seen DESC LIMIT 300",
        (nowts,),
    )
    items = []
    cities_cnt = {}
    countries_set = set()
    online_cnt = 0
    for r in raw_o:
        cid_o = int(r["config_id"] or 0)
        c_row = cfg_map.get(cid_o)
        if not c_row:
            continue
        is_on = int(r["online_ts"] or 0) > nowts
        if is_on:
            online_cnt += 1
        real_ip = (r["real_ip"] or "").strip()
        if real_ip in vps_ips:
            real_ip = ""
        cc = (r["real_country"] or "").upper() if real_ip else ""
        city = (r["real_city"] or "").strip() if real_ip else ""
        reg = (r["real_region"] or "").strip() if real_ip else ""
        lt_e = r["real_lat"] if real_ip else None
        ln_e = r["real_lon"] if real_ip else None
        ses_ip = (r["ses_ip"] or "").strip()
        ses_cc = (r["ses_country"] or "").upper()
        ses_city = (r["ses_city"] or "").strip()
        if cc:
            countries_set.add(cc)
        if city:
            cities_cnt[city] = cities_cnt.get(city, 0) + 1
        via_vpn = bool(ses_ip and (ses_ip in vps_ips or (cc and ses_cc and ses_cc != cc)))
        items.append({
            "config_id": cid_o,
            "client": c_row["client"] or f"Config #{cid_o}",
            "server_name": c_row["server_name"] or "",
            "group_name": c_row["group_name"] or "",
            "hwid": r["hwid"] or "",
            "model": r["model"] or "Appareil",
            "online": is_on,
            "last": to_cmr(r["last_seen"] or ""),
            "ip": real_ip,
            "country": cc,
            "flag": _country_flag(cc) if cc else "⏳",
            "city": city,
            "region": reg,
            "lat": lt_e if lt_e is not None else r["ses_lat"],
            "lon": ln_e if ln_e is not None else r["ses_lon"],
            "vpn_ip": ses_ip if via_vpn else "",
            "vpn_country": ses_cc if via_vpn else "",
            "vpn_flag": _country_flag(ses_cc) if via_vpn else "",
            "vpn_city": ses_city if via_vpn else "",
            "used": int(r["dev_used"] or 0),
        })
    top_city = max(cities_cnt.items(), key=lambda kv: kv[1])[0] if cities_cnt else "—"
    return {
        "items": items,
        "online_count": online_cnt,
        "total_count": len(items),
        "cities_count": len(cities_cnt),
        "countries_count": len(countries_set),
        "top_city": top_city,
    }


@app.get("/localisation")
@admin
def localisation():
    data = _collect_geo_devices()
    return render_template("localisation.html", **data)


@app.get("/api/online-geo")
@admin
def api_online_geo():
    return jsonify(ok=True, **_collect_geo_devices())


@app.post("/localisation/kick-all")
@admin
def localisation_kick_all():
    """Déconnecte proprement tous les appareils en ligne du VPS actif (auto-réinitialisé dès leur reconnexion)."""
    if not is_superadmin():
        return "Accès réservé au Super Admin", 403
    if not verify_csrf():
        return "CSRF invalide", 403
    cur_vid = current_vps_id()
    vps_sids = vps_server_ids(cur_vid)
    nowts = int(time.time())
    all_cfgs = query_all("SELECT id, server_id FROM configs")
    vps_cids = {int(c["id"]) for c in all_cfgs if is_cfg_in_vps(c, cur_vid, vps_sids)}
    online_rows = query_all("SELECT DISTINCT config_id, hwid FROM config_online WHERE online_ts > %s", (nowts,))
    hwids = sorted({(r["hwid"] or "").strip().upper() for r in online_rows if int(r["config_id"] or 0) in vps_cids and (r["hwid"] or "").strip()})
    for hw in hwids:
        db().execute("UPDATE config_online SET online_ts=0 WHERE hwid=%s", (hw,))
        db().execute("UPDATE devices SET force_kick=%s WHERE hwid=%s", (nowts, hw))
    if hwids:
        audit("Kick global (VPS)", f"VPS #{cur_vid}", f"{len(hwids)} appareil(s) déconnecté(s) pour reconnexion/localisation")
        db().commit()
    return redirect(url_for("localisation", kicked=len(hwids)))


@app.route("/codes", methods=["GET", "POST"])
@admin
def codes():
    is_sup = is_superadmin()
    cur_aid = current_admin_id()
    err = new_code = None
    if request.method == "POST":
        if not verify_csrf():
            return "CSRF invalide", 403
        f = request.form
        if f.get("del"):
            if is_sup:
                db().execute("DELETE FROM codes WHERE code=%s", (f["del"],))
            else:
                db().execute("DELETE FROM codes WHERE code=%s AND admin_id=%s", (f["del"], cur_aid))
            audit("Recharge supprimée", f["del"])
            db().commit()
            return redirect(url_for("codes"))
        hwid = (f.get("hwid") or "").strip().upper()
        mb = parse_int(f.get("mb"), 0, min_val=1, max_val=102400)
        days = parse_int(f.get("days") or 0, 0, min_val=0)
        note = (f.get("note") or "").strip()[:80]
        if not HWID_RE.match(hwid):
            err = "HWID invalide (format XXXX-XXXX-XXXX-XXXX)"
        elif mb < 1:
            err = "Volume en Mo invalide"
        else:
            new_code = gen_topup_code()
            exp_s = datetime.fromtimestamp(int(time.time()) + days * 86400, tz=timezone.utc).strftime("%Y-%m-%d %H:%M") if days else None
            db().execute(
                "INSERT INTO codes(code,hwid,mb,note,admin_id,created,expires) VALUES(%s,%s,%s,%s,%s,%s,%s)",
                (new_code, hwid, mb, note, cur_aid, now(), exp_s),
            )
            audit("Recharge créée", hwid, f"{mb} Mo ({new_code})")
            db().commit()
    if is_sup:
        rows = query_all("SELECT * FROM codes ORDER BY created DESC LIMIT 200")
    else:
        rows = query_all("SELECT * FROM codes WHERE admin_id=%s ORDER BY created DESC LIMIT 200", (cur_aid,))
    return render_template("codes.html", rows=rows, err=err, new_code=new_code)


@app.route("/updates", methods=["GET", "POST"])
@superadmin
def updates():
    if request.method == "POST":
        if not verify_csrf():
            return "CSRF invalide", 403
        f = request.form
        plat = (f.get("platform") or "").strip().lower()
        if plat in ("android", "ubuntu", "windows"):
            latest_v = (f.get("latest_version") or "1.0.0").strip()[:30]
            min_v = (f.get("min_version") or "1.0.0").strip()[:30]
            force_u = bool(f.get("force_update"))
            dl_url = (f.get("download_url") or "").strip()[:400]
            gd = re.search(r"drive\.google\.com/(?:file/d/|uc\?[^#]*id=|open\?id=)([a-zA-Z0-9_-]{10,})", dl_url)
            if gd:
                dl_url = f"https://drive.usercontent.google.com/download?id={gd.group(1)}&export=download&confirm=t"
            changelog = (f.get("changelog") or "").strip()[:500]
            sha_val = re.sub(r"[^0-9A-Fa-f]", "", (f.get("sha256") or "").strip()).upper()[:64]
            dl_hours = parse_int(f.get("deadline_hours"), 0, 0, 720)
            dl_at = (int(time.time()) + dl_hours * 3600) if dl_hours > 0 else 0
            db().execute(
                "INSERT INTO app_updates(platform,latest_version,min_version,force_update,download_url,changelog,sha256,deadline_at,updated_at) "
                "VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT(platform) DO UPDATE SET "
                "latest_version=EXCLUDED.latest_version, min_version=EXCLUDED.min_version, "
                "force_update=EXCLUDED.force_update, download_url=EXCLUDED.download_url, "
                "changelog=EXCLUDED.changelog, sha256=EXCLUDED.sha256, deadline_at=EXCLUDED.deadline_at, updated_at=EXCLUDED.updated_at",
                (plat, latest_v, min_v, force_u, dl_url, changelog, sha_val, dl_at, now_sec()),
            )
            audit("MAJ App configurée", plat, f"v{latest_v} (obligatoire={force_u})")
            db().commit()
        return redirect(url_for("updates"))

    rows = {r["platform"]: dict(r) for r in query_all("SELECT * FROM app_updates")}
    return render_template("updates.html", rows=rows)


@app.post("/devices/action")
@admin
def device_modal_action():
    j = request.get_json(silent=True) or {}
    act = j.get("action")
    hwid = (j.get("hwid") or "").strip().upper()
    cid = parse_int(j.get("cid"), 0)
    if not HWID_RE.match(hwid):
        return jsonify(ok=False, error="HWID invalide"), 400
    if not is_superadmin():
        if cid and not can_admin_access_cfg(cid):
            return jsonify(ok=False, error="Accès refusé"), 403
        if not cid and not can_admin_access_hwid(hwid):
            return jsonify(ok=False, error="Accès refusé"), 403
    if act == "kick":
        db().execute("UPDATE config_online SET online_ts=0 WHERE hwid=%s", (hwid,))
        db().execute("UPDATE devices SET force_kick=%s WHERE hwid=%s", (int(time.time()), hwid))
        audit("Appareil déconnecté (Kick)", hwid)
    elif act == "ban":
        db().execute("UPDATE devices SET banned=TRUE, force_kick=%s WHERE hwid=%s", (int(time.time()), hwid))
        db().execute("UPDATE config_online SET online_ts=0 WHERE hwid=%s", (hwid,))
        audit("Appareil banni", hwid)
    elif act == "unshare" and cid:
        db().execute("DELETE FROM config_devices WHERE config_id=%s AND hwid=%s", (cid, hwid))
        db().execute("DELETE FROM config_online WHERE config_id=%s AND hwid=%s", (cid, hwid))
        audit("Appareil retiré du partage", hwid, f"Config {cid}")
    db().commit()
    return jsonify(ok=True)


def _find_active_limited_config(hwid):
    """Trouve la config active avec quota fini la plus récente pour cet appareil (dédiée, partagée ou groupe)."""
    cands = query_all(
        "SELECT c.* FROM configs c WHERE ("
        "c.hwid=%s OR c.id IN (SELECT config_id FROM config_devices WHERE hwid=%s) "
        "OR c.group_id IN (SELECT group_id FROM group_members WHERE hwid=%s)"
        ") AND c.revoked=FALSE AND c.state NOT IN ('revoque','srvdel','admin_off') AND c.gb > 0 "
        "ORDER BY CASE WHEN c.hwid=%s THEN 0 WHEN c.group_id IS NULL THEN 1 ELSE 2 END, c.id DESC",
        (hwid, hwid, hwid, hwid),
    )
    for c in cands:
        if cstatus(c) in ("actif", "pause") and can_admin_access_cfg(c):
            return c
    return None


@app.route("/groups", methods=["GET", "POST"])
@admin
def groups():
    is_sup = is_superadmin()
    cur_aid = current_admin_id()

    def _owns_group(gid_check):
        if is_sup:
            return True
        g_row = query_one("SELECT admin_id FROM groups WHERE id=%s", (gid_check,))
        return bool(g_row and int((g_row["admin_id"] if "admin_id" in g_row.keys() else 0) or 0) == cur_aid)

    err = None
    if request.method == "POST":
        if not verify_csrf():
            return "CSRF invalide", 403
        f = request.form
        if f.get("del"):
            gid = parse_int(f["del"], 0)
            if _owns_group(gid):
                db().execute("UPDATE configs SET group_id=NULL, group_name='', rev=COALESCE(rev,1)+1 WHERE group_id=%s", (gid,))
                db().execute("DELETE FROM group_members WHERE group_id=%s", (gid,))
                db().execute("DELETE FROM groups WHERE id=%s", (gid,))
                audit("Groupe supprimé", f"#{gid}")
                db().commit()
            return redirect(url_for("groups"))
        if f.get("del_member"):
            raw_dm = f["del_member"]
            if ":" in raw_dm:
                gid_s, hw = raw_dm.split(":", 1)
                gid = parse_int(gid_s, 0)
                if _owns_group(gid):
                    hw = hw.strip().upper()
                    db().execute("DELETE FROM group_members WHERE group_id=%s AND hwid=%s", (gid, hw))
                    db().execute("UPDATE configs SET rev=COALESCE(rev,1)+1 WHERE group_id=%s", (gid,))
                    audit("Membre retiré du groupe", hw, f"groupe #{gid}")
                    db().commit()
            return redirect(url_for("groups", edit=parse_int(f.get("gid"), 0) or None))
        if f.get("add_member"):
            gid = parse_int(f.get("gid"), 0)
            if _owns_group(gid):
                raw_hwids = (f.get("hwids") or "") + "\n" + (f.get("pick_hwid") or "")
                tokens = [t.strip().upper() for t in re.split(r"[\s,;]+", raw_hwids) if t.strip()]
                added = 0
                for hw in tokens:
                    if HWID_RE.match(hw):
                        device(hw)
                        db().execute(
                            "INSERT INTO group_members(group_id,hwid,added_at) VALUES(%s,%s,%s) ON CONFLICT DO NOTHING",
                            (gid, hw, now()),
                        )
                        added += 1
                if added:
                    db().execute("UPDATE configs SET rev=COALESCE(rev,1)+1 WHERE group_id=%s", (gid,))
                    audit("Membres ajoutés au groupe", f"groupe #{gid}", f"{added} HWID")
                    db().commit()
            return redirect(url_for("groups", edit=gid))

        gname = (f.get("name") or "").strip()[:80]
        gnote = (f.get("note") or "").strip()[:240]
        edit_id = parse_int(f.get("edit_id"), 0)
        if not gname:
            err = "Nom du groupe requis"
        elif edit_id:
            if _owns_group(edit_id):
                db().execute("UPDATE groups SET name=%s, note=%s WHERE id=%s", (gname, gnote, edit_id))
                db().execute("UPDATE configs SET group_name=%s, rev=COALESCE(rev,1)+1 WHERE group_id=%s", (gname, edit_id))
                audit("Groupe modifié", gname)
                db().commit()
            return redirect(url_for("groups", edit=edit_id))
        else:
            existing = query_one("SELECT id FROM groups WHERE name=%s AND admin_id=%s", (gname, cur_aid))
            if existing:
                err = "Un groupe avec ce nom existe déjà"
            else:
                db().execute("INSERT INTO groups(name,note,admin_id,vps_id,created) VALUES(%s,%s,%s,%s,%s)", (gname, gnote, cur_aid, current_vps_id(), now()))
                db().commit()
                new_g = query_one("SELECT id FROM groups WHERE name=%s AND admin_id=%s", (gname, cur_aid))
                tokens = [t.strip().upper() for t in re.split(r"[\s,;]+", f.get("hwids") or "") if t.strip()]
                added = 0
                if new_g:
                    for hw in tokens:
                        if HWID_RE.match(hw):
                            device(hw)
                            db().execute(
                                "INSERT INTO group_members(group_id,hwid,added_at) VALUES(%s,%s,%s) ON CONFLICT DO NOTHING",
                                (new_g["id"], hw, now()),
                            )
                            added += 1
                    db().commit()
                audit("Groupe créé", gname, f"{added} membre(s)")
                return redirect(url_for("groups", edit=new_g["id"] if new_g else None))

    cur_vid_g = current_vps_id()
    if is_sup:
        rows = query_all(
            "SELECT g.*, (SELECT COUNT(*) FROM group_members m WHERE m.group_id=g.id) AS member_count, "
            "(SELECT COUNT(*) FROM configs c WHERE c.group_id=g.id AND c.revoked=FALSE) AS config_count "
            "FROM groups g WHERE COALESCE(g.vps_id,1)=%s ORDER BY g.id DESC",
            (cur_vid_g,),
        )
    else:
        rows = query_all(
            "SELECT g.*, (SELECT COUNT(*) FROM group_members m WHERE m.group_id=g.id) AS member_count, "
            "(SELECT COUNT(*) FROM configs c WHERE c.group_id=g.id AND c.revoked=FALSE) AS config_count "
            "FROM groups g WHERE g.admin_id=%s AND COALESCE(g.vps_id,1)=%s ORDER BY g.id DESC",
            (cur_aid, cur_vid_g),
        )
    edit_id = parse_int(request.args.get("edit"), 0)
    edit_grp = query_one("SELECT * FROM groups WHERE id=%s", (edit_id,)) if (edit_id and _owns_group(edit_id)) else None
    members = []
    group_npv_cfgs = []
    if edit_grp:
        members = query_all(
            "SELECT m.hwid, m.added_at, d.note, d.banned FROM group_members m "
            "LEFT JOIN devices d ON d.hwid=m.hwid WHERE m.group_id=%s ORDER BY m.added_at DESC",
            (edit_grp["id"],),
        )
        srv_map_g = {s["id"]: s for s in query_all("SELECT * FROM servers")}
        for nc in query_all(
            "SELECT * FROM configs WHERE group_id=%s AND client_uuid IS NOT NULL AND client_uuid != '' ORDER BY id DESC",
            (edit_grp["id"],),
        ):
            if not can_admin_access_cfg(nc):
                continue
            nd = dict(nc)
            sobj_g = srv_map_g.get(nd.get("server_id"))
            nd["npv_vless_uri"] = build_npv_vless_uri(sobj_g, nd["client_uuid"], cid=nd["id"], label=nd.get("client") or f"DevsVpn-NPV-{nd['id']}", relay_host=nd.get("relay_host") or "") if sobj_g else ""
            nd["is_online"] = int(nd.get("online_ts") or 0) > int(time.time())
            group_npv_cfgs.append(nd)
    if is_sup:
        all_devs = query_all("SELECT hwid, note FROM devices ORDER BY created DESC LIMIT 300")
    else:
        my_hw = admin_scope(cur_aid)["hwids"]
        all_devs = [d for d in query_all("SELECT hwid, note FROM devices ORDER BY created DESC LIMIT 300") if (d["hwid"] or "").upper() in my_hw]
    return render_template("groups.html", rows=rows, e=edit_grp, members=members, group_npv_cfgs=group_npv_cfgs, all_devs=all_devs, err=err)


@app.route("/devices", methods=["GET", "POST"])
@admin
def devices():
    is_sup = is_superadmin()
    cur_aid = current_admin_id()
    if request.method == "POST":
        if not verify_csrf():
            return "CSRF invalide", 403
        f = request.form
        if f.get("bulk_action"):
            bact = f.get("bulk_action")
            hwids = [h.strip().upper() for h in f.getlist("hwids") if HWID_RE.match(h.strip().upper()) and can_admin_access_hwid(h)]
            if hwids:
                now_ts = int(time.time())
                msg_val = (f.get("bulk_msg") or "").strip()[:240]
                gb_val = max(0.0, parse_float(f.get("bulk_gb"), 0.0))
                for hw in hwids:
                    if bact == "kick":
                        db().execute("UPDATE config_online SET online_ts=0 WHERE hwid=%s", (hw,))
                        db().execute("UPDATE devices SET force_kick=%s WHERE hwid=%s", (now_ts, hw))
                    elif bact == "msg" and msg_val:
                        db().execute("UPDATE devices SET device_message=%s WHERE hwid=%s", (msg_val, hw))
                    elif bact == "gift_gb" and gb_val > 0:
                        target_cfg = _find_active_limited_config(hw)
                        if target_cfg:
                            db().execute("UPDATE configs SET gb=COALESCE(gb,0)+%s, rev=COALESCE(rev,1)+1 WHERE id=%s", (gb_val, target_cfg["id"]))
                        elif is_sup:
                            add_b = int(gb_val * 1024**3)
                            db().execute('UPDATE devices SET total=total+%s, "left"="left"+%s WHERE hwid=%s', (add_b, add_b, hw))
                        if msg_val:
                            db().execute("UPDATE devices SET device_message=%s WHERE hwid=%s", (msg_val, hw))
                audit("Action groupée appareils", bact, f"{len(hwids)} appareil(s)")
                db().commit()
            return redirect(url_for("devices"))
        hwid = (f.get("hwid") or "").strip().upper()
        if hwid and can_admin_access_hwid(hwid):
            if f.get("ban"):
                db().execute("UPDATE devices SET banned=NOT banned WHERE hwid=%s", (hwid,))
                db().execute("UPDATE config_online SET online_ts=0 WHERE hwid=%s", (hwid,))
                db().execute("UPDATE devices SET force_kick=%s WHERE hwid=%s AND banned=TRUE", (int(time.time()), hwid))
                audit("Ban/Unban appareil", hwid)
            elif f.get("kick"):
                db().execute("UPDATE config_online SET online_ts=0 WHERE hwid=%s", (hwid,))
                db().execute("UPDATE devices SET force_kick=%s WHERE hwid=%s", (int(time.time()), hwid))
                audit("Kick appareil", hwid)
            elif f.get("gift_gb"):
                gb_val = max(0.0, parse_float(f.get("gbv"), 0.0))
                msg_val = (f.get("msg") or "").strip()[:240]
                if gb_val > 0:
                    target_cfg = _find_active_limited_config(hwid)
                    if target_cfg:
                        db().execute("UPDATE configs SET gb=COALESCE(gb,0)+%s, rev=COALESCE(rev,1)+1 WHERE id=%s", (gb_val, target_cfg["id"]))
                    elif is_sup:
                        add_b = int(gb_val * 1024**3)
                        db().execute('UPDATE devices SET total=total+%s, "left"="left"+%s WHERE hwid=%s', (add_b, add_b, hwid))
                if msg_val:
                    db().execute("UPDATE devices SET device_message=%s WHERE hwid=%s", (msg_val, hwid))
                audit("Cadeau envoyé", hwid, f"+{gb_val} Go" + (f" · {msg_val}" if msg_val else ""))
            elif f.get("penalty_mb"):
                mb_val = max(0, parse_int(f.get("mbv"), 0))
                msg_val = (f.get("msg") or "").strip()[:240]
                if mb_val > 0:
                    target_cfg = _find_active_limited_config(hwid)
                    if target_cfg:
                        new_gb = max(0.0, round(float(target_cfg["gb"] or 0) - (mb_val / 1024.0), 3))
                        db().execute("UPDATE configs SET gb=%s, rev=COALESCE(rev,1)+1 WHERE id=%s", (new_gb, target_cfg["id"]))
                    elif is_sup:
                        sub_b = mb_val * MB
                        db().execute(
                            'UPDATE devices SET total=CASE WHEN total>%s THEN total-%s ELSE 0 END, '
                            '"left"=CASE WHEN "left">%s THEN "left"-%s ELSE 0 END WHERE hwid=%s',
                            (sub_b, sub_b, sub_b, sub_b, hwid),
                        )
                if msg_val:
                    db().execute("UPDATE devices SET device_message=%s WHERE hwid=%s", (msg_val, hwid))
                audit("Retrait Mo", hwid, f"-{mb_val} Mo" + (f" · {msg_val}" if msg_val else ""))
            elif f.get("suspend"):
                dd = parse_int(f.get("days"), 0, 0, 3650)
                dh = parse_int(f.get("hours"), 0, 0, 23)
                dm = parse_int(f.get("minutes"), 0, 0, 59)
                ds = parse_int(f.get("seconds"), 0, 0, 59)
                msg_val = (f.get("msg") or "").strip()[:240]
                sup_until = calc_expires(dd, dh, dm, ds) or ""
                db().execute(
                    "UPDATE devices SET suspend_until=%s, device_message=%s, force_kick=%s WHERE hwid=%s",
                    (sup_until, msg_val, int(time.time()), hwid),
                )
                db().execute("UPDATE config_online SET online_ts=0 WHERE hwid=%s", (hwid,))
                audit("Appareil suspendu", hwid, f"jusqu'au {sup_until}")
            elif f.get("unsuspend"):
                db().execute("UPDATE devices SET suspend_until='' WHERE hwid=%s", (hwid,))
                audit("Suspension levée", hwid)
            elif f.get("clear_msg"):
                db().execute("UPDATE devices SET device_message='' WHERE hwid=%s", (hwid,))
                audit("Message effacé", hwid)
            elif f.get("reset_bal") and is_sup:
                db().execute('UPDATE devices SET total=0, "left"=0, used_bytes=0 WHERE hwid=%s', (hwid,))
                audit("Solde & conso réinitialisés", hwid)
            elif f.get("save_note"):
                note = (f.get("note_val") or "").strip()[:80]
                db().execute("UPDATE devices SET note=%s WHERE hwid=%s", (note, hwid))
                audit("Note appareil", hwid, note)
            elif f.get("rev_all"):
                if is_sup:
                    db().execute("UPDATE configs SET revoked=TRUE, state='revoque', online_ts=0 WHERE hwid=%s", (hwid,))
                    db().execute("DELETE FROM config_devices WHERE hwid=%s", (hwid,))
                    db().execute("UPDATE config_online SET online_ts=0 WHERE hwid=%s", (hwid,))
                else:
                    my_cids = admin_scope(cur_aid)["cfg_ids"]
                    for mc in my_cids:
                        db().execute("UPDATE configs SET revoked=TRUE, state='revoque', online_ts=0 WHERE id=%s AND hwid=%s", (mc, hwid))
                        db().execute("DELETE FROM config_devices WHERE config_id=%s AND hwid=%s", (mc, hwid))
                        db().execute("UPDATE config_online SET online_ts=0 WHERE config_id=%s AND hwid=%s", (mc, hwid))
                db().execute("UPDATE devices SET force_kick=%s WHERE hwid=%s", (int(time.time()), hwid))
                audit("Configs révoquées (HWID)", hwid)
            elif f.get("del") and is_sup:
                db().execute("DELETE FROM config_online WHERE hwid=%s", (hwid,))
                db().execute("DELETE FROM config_devices WHERE hwid=%s", (hwid,))
                db().execute("DELETE FROM devices WHERE hwid=%s", (hwid,))
                audit("Appareil supprimé", hwid)
            db().commit()
        return redirect(url_for("devices"))

    nowts = int(time.time())
    all_devs_raw = query_all('SELECT hwid, promo, total, "left" AS left_b, used_bytes, created, banned, suspend_until, device_message, note FROM devices ORDER BY created DESC LIMIT 300')
    cfg_cols = "id, hwid, client, plan_name, server_name, gb, used, quota_mode, is_broadcast, group_id, group_name, revoked, state, expires, admin_id, reseller_id, server_id, client_uuid, relay_host, npv_id, online_ts, created"
    if is_sup:
        devs = all_devs_raw
        all_cfgs = query_all(f"SELECT {cfg_cols} FROM configs")
    else:
        sc = admin_scope(cur_aid)
        devs = [d for d in all_devs_raw if (d["hwid"] or "").upper() in sc["hwids"]]
        all_cfgs = [c for c in query_all(f"SELECT {cfg_cols} FROM configs") if int(c["id"]) in sc["cfg_ids"]]
    cfg_by_id = {c["id"]: c for c in all_cfgs}
    bcast_cfgs = [c for c in all_cfgs if c["is_broadcast"] and cstatus(c) in ("actif", "pause")]
    hwid_cfgs = {}
    grp_cfgs = {}
    for c in all_cfgs:
        if c["hwid"] and not c["is_broadcast"]:
            hwid_cfgs.setdefault(c["hwid"], []).append(c)
        gid_c = c["group_id"] if "group_id" in c.keys() else None
        if gid_c:
            grp_cfgs.setdefault(int(gid_c), []).append(c)

    cd_map = {}
    cd_used_map = {}
    for x in query_all("SELECT config_id, hwid, used FROM config_devices"):
        cd_map.setdefault(x["hwid"], []).append(x)
        cd_used_map[(int(x["config_id"]), (x["hwid"] or "").upper())] = int(x["used"] or 0)

    gm_map = {}
    for m_row in query_all("SELECT group_id, hwid FROM group_members"):
        if m_row["hwid"]:
            gm_map.setdefault(m_row["hwid"].upper(), []).append(int(m_row["group_id"]))

    on_map = {}
    for o in query_all("SELECT hwid, model, online_ts, last_seen FROM config_online ORDER BY last_seen DESC"):
        cur = on_map.get(o["hwid"])
        is_on = (o["online_ts"] or 0) > nowts
        if not cur:
            on_map[o["hwid"]] = {"online": is_on, "model": o["model"] or "", "last_seen": o["last_seen"] or ""}
        else:
            if is_on:
                cur["online"] = True
            if not cur["model"] and o["model"]:
                cur["model"] = o["model"]

    rows = []
    sum_online = 0
    sum_with_cfg = 0
    sum_used = 0
    for d in devs:
        hw = d["hwid"]
        hw_up = (hw or "").upper()
        seen_ids = set()
        active_cfgs = []

        for c in hwid_cfgs.get(hw, []):
            if cstatus(c) in ("actif", "pause") and c["id"] not in seen_ids:
                seen_ids.add(c["id"])
                active_cfgs.append({
                    "id": c["id"],
                    "label": c["client"] or c["plan_name"] or c["server_name"] or f"#{c['id']}",
                    "gb": float(c["gb"] or 0),
                    "used": int(c["used"] or 0),
                    "is_broadcast": False,
                    "is_group": False,
                    "is_npv": bool((c["client_uuid"] if "client_uuid" in c.keys() else "") or ""),
                })

        for gid_m in gm_map.get(hw_up, []):
            for c in grp_cfgs.get(gid_m, []):
                if cstatus(c) in ("actif", "pause") and c["id"] not in seen_ids:
                    seen_ids.add(c["id"])
                    u_c = cd_used_map.get((int(c["id"]), hw_up), 0) if c["quota_mode"] == "individual" else int(c["used"] or 0)
                    active_cfgs.append({
                        "id": c["id"],
                        "label": c["client"] or (c["group_name"] if "group_name" in c.keys() else "") or c["server_name"] or f"#{c['id']}",
                        "gb": float(c["gb"] or 0),
                        "used": u_c,
                        "is_broadcast": False,
                        "is_group": True,
                        "is_npv": bool((c["client_uuid"] if "client_uuid" in c.keys() else "") or ""),
                    })

        for x in cd_map.get(hw, []):
            c = cfg_by_id.get(x["config_id"])
            if c and cstatus(c) in ("actif", "pause") and c["id"] not in seen_ids:
                seen_ids.add(c["id"])
                u_c = int(x["used"] or 0) if c["quota_mode"] == "individual" else int(c["used"] or 0)
                active_cfgs.append({
                    "id": c["id"],
                    "label": c["client"] or c["plan_name"] or c["server_name"] or f"#{c['id']}",
                    "gb": float(c["gb"] or 0),
                    "used": u_c,
                    "is_broadcast": bool(c["is_broadcast"]),
                    "is_group": bool(c["group_id"] if "group_id" in c.keys() else False),
                    "is_npv": bool((c["client_uuid"] if "client_uuid" in c.keys() else "") or ""),
                })

        for c in bcast_cfgs:
            if c["id"] not in seen_ids:
                seen_ids.add(c["id"])
                active_cfgs.append({
                    "id": c["id"],
                    "label": c["client"] or "Cadeau global",
                    "gb": float(c["gb"] or 0),
                    "used": int(c["used"] or 0),
                    "is_broadcast": True,
                    "is_group": False,
                })

        bonus_tot = int(d["total"] or 0)
        bonus_left = int(d["left_b"] or 0)
        lifetime_used = int(d["used_bytes"] or 0)
        unlimited = any(ac["gb"] <= 0 for ac in active_cfgs)
        cfg_quota_tot = sum(int(ac["gb"] * 1024**3) for ac in active_cfgs if ac["gb"] > 0)
        active_used = sum(int(ac["used"] or 0) for ac in active_cfgs)
        if active_cfgs:
            quota_total = cfg_quota_tot
            used_display = active_used
            quota_left = max(0, quota_total - used_display) if (not unlimited and quota_total > 0) else 0
            pct = min(100.0, (100.0 * used_display / quota_total)) if (not unlimited and quota_total > 0) else 0.0
        elif bonus_tot > 0:
            quota_total = bonus_tot
            used_display = max(0, bonus_tot - bonus_left)
            quota_left = max(0, bonus_left)
            pct = min(100.0, (100.0 * used_display / quota_total)) if quota_total > 0 else 0.0
        else:
            quota_total = 0
            used_display = lifetime_used
            quota_left = 0
            pct = 0.0

        oinfo = on_map.get(hw) or {"online": False, "model": "", "last_seen": ""}
        if oinfo["online"]:
            sum_online += 1
        if active_cfgs:
            sum_with_cfg += 1
        sum_used += max(lifetime_used, active_used)

        rows.append({
            "hwid": hw,
            "promo": d["promo"],
            "bonus_total": bonus_tot,
            "bonus_left": bonus_left,
            "quota_total": quota_total,
            "quota_left": quota_left,
            "unlimited": unlimited,
            "used": used_display,
            "lifetime_used": lifetime_used,
            "pct": pct,
            "nb": len(active_cfgs),
            "active_cfgs": active_cfgs,
            "created": d["created"],
            "banned": d["banned"],
            "suspend_until": d["suspend_until"],
            "device_message": d["device_message"],
            "note": d["note"],
            "is_online": oinfo["online"],
            "model": oinfo["model"],
            "last_seen": oinfo["last_seen"],
            "has_npv": any(ac.get("is_npv") for ac in active_cfgs),
            "is_npv_only": False,
            "npv_cid": 0,
            "npv_uri": "",
        })

    # Inclure aussi les profils NPV Tunnel autonomes (sans HWID Android/PC) avec leur badge NPV
    srv_map_dev = {s["id"]: s for s in query_all("SELECT * FROM servers")}
    for c in all_cfgs:
        cu_d = ((c["client_uuid"] if "client_uuid" in c.keys() else "") or "").strip()
        if not cu_d or (c["hwid"] or "").strip():
            continue
        st_n = cstatus(c)
        if st_n in ("revoque", "srvdel"):
            continue
        gb_n = float(c["gb"] or 0)
        u_n = int(c["used"] or 0)
        q_tot = int(gb_n * 1024**3) if gb_n > 0 else 0
        q_left = max(0, q_tot - u_n) if q_tot > 0 else 0
        pct_n = min(100.0, 100.0 * u_n / q_tot) if q_tot > 0 else 0.0
        is_on_n = int(c["online_ts"] or 0) > nowts and st_n == "actif" and not is_npv_global_blocked()
        if is_on_n:
            sum_online += 1
        if st_n in ("actif", "pause"):
            sum_with_cfg += 1
        sum_used += u_n
        sobj_d = srv_map_dev.get(c["server_id"])
        rh_d = ((c["relay_host"] if "relay_host" in c.keys() else "") or "").strip()
        nid_d = ((c["npv_id"] if "npv_id" in c.keys() else "") or "").strip()
        uri_d = build_npv_vless_uri(sobj_d, cu_d, cid=c["id"], label=c["client"] or f"DevsVpn-NPV-{c['id']}", relay_host=rh_d) if sobj_d else ""
        rows.append({
            "hwid": nid_d or f"NPV-{cu_d[:8].upper()}",
            "promo": "",
            "bonus_total": 0,
            "bonus_left": 0,
            "quota_total": q_tot,
            "quota_left": q_left,
            "unlimited": gb_n <= 0,
            "used": u_n,
            "lifetime_used": u_n,
            "pct": pct_n,
            "nb": 1 if st_n in ("actif", "pause") else 0,
            "active_cfgs": [{
                "id": c["id"],
                "label": c["client"] or c["plan_name"] or c["server_name"] or f"NPV #{c['id']}",
                "gb": gb_n,
                "used": u_n,
                "is_broadcast": False,
                "is_group": bool(c["group_id"] if "group_id" in c.keys() else False),
                "group_name": (c["group_name"] if "group_name" in c.keys() else "") or "",
                "is_npv": True,
            }],
            "created": c["created"],
            "banned": False,
            "suspend_until": "",
            "device_message": "",
            "note": c["client"] or f"Client NPV #{c['id']}",
            "is_online": is_on_n,
            "model": f"App NPV Tunnel · {c['server_name'] or 'VLESS'}",
            "last_seen": "En ligne (VPS)" if is_on_n else "",
            "has_npv": True,
            "is_npv_only": True,
            "npv_cid": c["id"],
            "npv_uri": uri_d,
            "npv_state": st_n,
        })

    rows.sort(key=lambda r: (1 if r["is_online"] else 0, r["created"] or ""), reverse=True)
    summary = {
        "total": len(rows),
        "online": sum_online,
        "with_cfg": sum_with_cfg,
        "used": sum_used,
    }
    return render_template("devices.html", rows=rows, summary=summary, now_s=now_sec())


@app.route("/npv", methods=["GET", "POST"])
@admin
def npv_users():
    """Centre de gestion complet des utilisateurs NPV Tunnel (quotas, groupes, révocation, blocage global)."""
    _ensure_config_admin_col()
    is_sup = is_superadmin()
    cur_aid = current_admin_id()
    err = ok_msg = new_vless = new_client = new_code = None

    def _can_npv(cid_c):
        rc = query_one("SELECT * FROM configs WHERE id=%s", (cid_c,))
        return bool(rc and can_admin_access_cfg(rc))

    if request.method == "POST":
        if not verify_csrf():
            return "CSRF invalide", 403
        f = request.form
        if f.get("toggle_global_block") and is_sup:
            cur_vid_b = current_vps_id()
            v_sids_b = vps_server_ids(cur_vid_b)
            cur_b = is_npv_global_blocked(cur_vid_b)
            new_v = "0" if cur_b else "1"
            set_setting(npv_global_block_key(cur_vid_b), new_v)
            if new_v == "1":
                for rc_b in query_all("SELECT id, server_id FROM configs WHERE client_uuid IS NOT NULL AND client_uuid != ''"):
                    if is_cfg_in_vps(rc_b, cur_vid_b, v_sids_b):
                        db().execute("UPDATE configs SET online_ts=0 WHERE id=%s", (rc_b["id"],))
            audit(f"Blocage global NPV (VPS #{cur_vid_b})", "BLOQUÉ" if new_v == "1" else "DÉBLOQUÉ")
            db().commit()
            return redirect(url_for("npv_users", msg=(f"Tous les utilisateurs NPV de VPS #{cur_vid_b} sont BLOQUÉS (coupure < 15s)." if new_v == "1" else f"Utilisateurs NPV de VPS #{cur_vid_b} débloqués (reconnexion auto < 15s).")))

        if f.get("bulk_npv_state") in ("pause_all", "resume_all"):
            want_pause = f["bulk_npv_state"] == "pause_all"
            cand = query_all("SELECT * FROM configs WHERE client_uuid IS NOT NULL AND client_uuid != '' AND revoked=FALSE AND state NOT IN ('revoque','srvdel')")
            cnt_chg = 0
            for rc in cand:
                if not can_admin_access_cfg(rc):
                    continue
                if want_pause and rc["state"] == "actif":
                    db().execute("UPDATE configs SET state='pause', online_ts=0 WHERE id=%s", (rc["id"],))
                    cnt_chg += 1
                elif (not want_pause) and rc["state"] == "pause":
                    db().execute("UPDATE configs SET state='actif' WHERE id=%s", (rc["id"],))
                    cnt_chg += 1
            audit("Action masse NPV", f"{'Pause' if want_pause else 'Reprise'} ({cnt_chg})")
            db().commit()
            return redirect(url_for("npv_users", msg=f"{cnt_chg} utilisateur(s) NPV {'mis en pause' if want_pause else 'réactivé(s)'}."))

        if f.get("bulk_action"):
            bact = f["bulk_action"]
            ids = [parse_int(x, 0) for x in f.getlist("ids")]
            ids = [i for i in ids if i > 0 and _can_npv(i)]
            if ids:
                if bact == "revoke":
                    for i in ids:
                        db().execute("UPDATE configs SET revoked=TRUE, state='revoque', online_ts=0 WHERE id=%s", (i,))
                elif bact == "pause":
                    for i in ids:
                        db().execute("UPDATE configs SET state=CASE WHEN state='pause' THEN 'actif' ELSE 'pause' END, online_ts=0 WHERE id=%s AND revoked=FALSE AND state NOT IN ('revoque','srvdel')", (i,))
                elif bact == "extend30":
                    for i in ids:
                        r0 = query_one("SELECT expires FROM configs WHERE id=%s", (i,))
                        if r0:
                            base_ts = max(int(time.time()), ts_of(r0["expires"]))
                            exp_n = datetime.fromtimestamp(base_ts + 30 * 86400, tz=timezone.utc).strftime("%Y-%m-%d %H:%M")
                            db().execute("UPDATE configs SET expires=%s, rev=COALESCE(rev,1)+1 WHERE id=%s", (exp_n, i))
                elif bact == "delete":
                    for i in ids:
                        db().execute("DELETE FROM config_devices WHERE config_id=%s", (i,))
                        db().execute("DELETE FROM config_online WHERE config_id=%s", (i,))
                        db().execute("DELETE FROM configs WHERE id=%s", (i,))
                audit("Action groupée NPV", f"{bact} ({len(ids)})")
                db().commit()
            return redirect(url_for("npv_users", msg=f"Action appliquée sur {len(ids)} utilisateur(s) NPV."))

        if f.get("set_gb"):
            cid = parse_int(f["set_gb"], 0)
            if _can_npv(cid):
                raw_g = (f.get("gb_val") or "").strip()
                if raw_g.startswith("+"):
                    add_g = max(0.0, parse_float(raw_g[1:], 0.0))
                    db().execute("UPDATE configs SET gb=COALESCE(gb,0)+%s, rev=COALESCE(rev,1)+1 WHERE id=%s", (add_g, cid))
                    audit("NPV +Go", f"ID {cid}", f"+{add_g:g} Go")
                    msg_g = f"+{add_g:g} Go ajoutés."
                else:
                    new_g = max(0.0, parse_float(raw_g, 0.0))
                    db().execute("UPDATE configs SET gb=%s, rev=COALESCE(rev,1)+1 WHERE id=%s", (new_g, cid))
                    audit("NPV quota modifié", f"ID {cid}", f"{new_g:g} Go")
                    msg_g = f"Quota défini à {new_g:g} Go." if new_g > 0 else "Quota défini sur Illimité."
                db().commit()
                return redirect(url_for("npv_users", msg=msg_g))

        if f.get("ext"):
            cid = parse_int(f["ext"], 0)
            add_d = parse_int(f.get("add_days"), 7, 1, 3650)
            if _can_npv(cid):
                r0 = query_one("SELECT expires FROM configs WHERE id=%s", (cid,))
                base_ts = max(int(time.time()), ts_of(r0["expires"]) if r0 else 0)
                exp_n = datetime.fromtimestamp(base_ts + add_d * 86400, tz=timezone.utc).strftime("%Y-%m-%d %H:%M")
                db().execute("UPDATE configs SET expires=%s, rev=COALESCE(rev,1)+1 WHERE id=%s", (exp_n, cid))
                audit("NPV prolongé", f"ID {cid}", f"+{add_d}j")
                db().commit()
                return redirect(url_for("npv_users", msg=f"+{add_d} jours ajoutés."))

        if f.get("set_group"):
            cid = parse_int(f["set_group"], 0)
            gid = parse_int(f.get("gid"), 0)
            if _can_npv(cid):
                grp = (query_one("SELECT id, name FROM groups WHERE id=%s", (gid,)) if is_sup else query_one("SELECT id, name FROM groups WHERE id=%s AND admin_id=%s", (gid, cur_aid))) if gid else None
                db().execute("UPDATE configs SET group_id=%s, group_name=%s, rev=COALESCE(rev,1)+1 WHERE id=%s", (grp["id"] if grp else None, grp["name"] if grp else "", cid))
                audit("NPV groupe modifié", f"ID {cid}", grp["name"] if grp else "Aucun")
                db().commit()
                return redirect(url_for("npv_users", msg=f"Groupe mis à jour ({grp['name'] if grp else 'Aucun'})."))

        if f.get("pau"):
            cid = parse_int(f["pau"], 0)
            if _can_npv(cid):
                db().execute(
                    "UPDATE configs SET state=CASE WHEN state='pause' THEN 'actif' ELSE 'pause' END, "
                    "share_alert=CASE WHEN state='pause' THEN '' ELSE share_alert END, "
                    "online_ts=0 WHERE id=%s AND revoked=FALSE AND state NOT IN ('revoque','srvdel')",
                    (cid,),
                )
                audit("NPV pause/reprise", f"ID {cid}")
                db().commit()
            return redirect(url_for("npv_users", msg="État mis à jour (synchro VPS < 10s)."))

        if f.get("clear_share_alert"):
            cid = parse_int(f["clear_share_alert"], 0)
            if _can_npv(cid):
                db().execute(
                    "UPDATE configs SET state='actif', share_alert='', online_ts=0 WHERE id=%s AND revoked=FALSE AND state NOT IN ('revoque','srvdel')",
                    (cid,),
                )
                audit("Alerte partage NPV levée", f"ID {cid}")
                db().commit()
            return redirect(url_for("npv_users", msg="Alerte partage levée et utilisateur réactivé."))

        if f.get("reset"):
            cid = parse_int(f["reset"], 0)
            if _can_npv(cid):
                db().execute("UPDATE configs SET used=0, rev=COALESCE(rev,1)+1 WHERE id=%s", (cid,))
                db().execute("UPDATE config_devices SET used=0, blob_base_used=0, blob_rev=COALESCE(blob_rev,0)+1 WHERE config_id=%s", (cid,))
                audit("NPV trafic réinitialisé", f"ID {cid}")
                db().commit()
            return redirect(url_for("npv_users", msg="Consommation remise à 0."))

        if f.get("regen_uuid") or f.get("regen_unblock"):
            cid = parse_int(f.get("regen_uuid") or f.get("regen_unblock"), 0)
            if _can_npv(cid):
                nu = str(uuid.uuid4())
                db().execute(
                    "UPDATE configs SET client_uuid=%s, state=CASE WHEN state='pause' THEN 'actif' ELSE state END, "
                    "share_alert='', online_ts=0, rev=COALESCE(rev,1)+1 WHERE id=%s",
                    (nu, cid),
                )
                audit("NPV UUID régénéré (anti-partage)" if f.get("regen_unblock") else "NPV UUID régénéré", f"ID {cid}")
                db().commit()
                r_rg = query_one("SELECT * FROM configs WHERE id=%s", (cid,))
                s_rg = query_one("SELECT * FROM servers WHERE id=%s", (r_rg["server_id"],)) if r_rg else None
                rh_rg = _clean_relay_host((r_rg["relay_host"] if r_rg and "relay_host" in r_rg.keys() else "") or "")
                vless_rg = build_npv_vless_uri(s_rg, nu, cid=cid, label=(r_rg["client"] if r_rg else "") or f"DevsVpn-NPV-{cid}", relay_host=rh_rg) if (r_rg and s_rg) else ""
                if vless_rg:
                    return redirect(url_for("npv_users", msg=f"Nouvel UUID généré et compte réactivé ! Ancien lien piraté coupé (< 10s).", new_cid=cid))
            return redirect(url_for("npv_users", msg="Nouveau lien vless:// généré (ancien lien coupé < 10s)."))

        if f.get("rev"):
            cid = parse_int(f["rev"], 0)
            if _can_npv(cid):
                db().execute("UPDATE configs SET revoked=TRUE, state='revoque', online_ts=0 WHERE id=%s", (cid,))
                audit("NPV révoqué", f"ID {cid}")
                db().commit()
            return redirect(url_for("npv_users", msg="Utilisateur NPV révoqué (coupure VPS < 20s)."))

        if f.get("del"):
            cid = parse_int(f["del"], 0)
            if _can_npv(cid):
                db().execute("DELETE FROM config_devices WHERE config_id=%s", (cid,))
                db().execute("DELETE FROM config_online WHERE config_id=%s", (cid,))
                db().execute("DELETE FROM configs WHERE id=%s", (cid,))
                audit("NPV supprimé", f"ID {cid}")
                db().commit()
            return redirect(url_for("npv_users", msg="Utilisateur NPV supprimé."))

        if f.get("set_npv_id"):
            cid = parse_int(f["set_npv_id"], 0)
            nid_new = _clean_npv_id(f.get("new_npv_id") or "")
            if _can_npv(cid):
                db().execute("UPDATE configs SET npv_id=%s WHERE id=%s", (nid_new, cid))
                audit("ID NPV modifié", f"ID {cid}", nid_new or "(vide)")
                db().commit()
            return redirect(url_for("npv_users", msg=f"ID NPV mis à jour ({nid_new or 'effacé'})."))

        if f.get("create_npv"):
            cname = (f.get("client") or "").strip()[:60]
            hwid_n = (f.get("hwid") or "").strip().upper()
            npv_id_n = _clean_npv_id(f.get("npv_id") or "")
            gb = max(0.0, parse_float(f.get("gb"), 10.0))
            days = parse_int(f.get("days"), 0, 0, 3650)
            hours = parse_int(f.get("hours"), 0, 0, 23)
            minutes = parse_int(f.get("minutes"), 0, 0, 59)
            plan_lbl = (f.get("plan_name") or "").strip()[:60]
            gid = parse_int(f.get("group_id"), 0)
            grp = (query_one("SELECT id, name FROM groups WHERE id=%s", (gid,)) if is_sup else query_one("SELECT id, name FROM groups WHERE id=%s AND admin_id=%s", (gid, cur_aid))) if gid else None
            srv_id_in = parse_int(f.get("server_id"), 0)
            srv = query_one("SELECT * FROM servers WHERE id=%s AND enabled=TRUE AND LOWER(COALESCE(protocol,''))='vless'", (srv_id_in,)) if srv_id_in else None
            if not srv:
                srv, _ = _pick_balanced_server_across_vps(npv_mode=True)
            _dup_npv = _find_duplicate_active_client(cname, hwid_n, npv_only=True) if (cname or hwid_n) else None
            if hwid_n and not HWID_RE.match(hwid_n):
                err = "HWID invalide (format attendu : XXXX-XXXX-XXXX-XXXX)."
            elif _dup_npv:
                err = f"Doublon bloqué : un utilisateur NPV nommé « {_dup_npv['client']} » existe déjà (#{_dup_npv['id']} · {_dup_npv['state']} · {_dup_npv['server_name']})."
            elif not srv:
                err = "Aucun serveur VLESS actif disponible."
            elif days == 0 and hours == 0 and minutes == 0:
                err = "Indiquez une durée (Jours, Heures ou Minutes)."
            elif _admin_quota_info(cur_aid) is not None and gb <= 0:
                err = "Admin Cat. B : un quota Go (> 0) est obligatoire (illimité réservé à Cat. A)."
            elif _admin_quota_info(cur_aid) is not None and not _admin_spend_gb(cur_aid, gb):
                _aq_n = _admin_quota_info(cur_aid)
                err = f"Quota Admin Cat. B insuffisant ({_aq_n['rem_gb']:.1f} Go restants, {gb:.1f} Go requis)."
            else:
                exp_s = calc_expires(days, hours, minutes, 0)
                code_i = gen_code9()
                tok_i = secrets.token_urlsafe(16)
                cu_i = str(uuid.uuid4())
                lbl_i = cname or (f"Groupe {grp['name']} · NPV" if grp else f"Client NPV")
                picked_relay_n = _validate_srv_relay(srv, f.get("relay_host") or "") or pick_balanced_relay(srv)
                max_u_n = parse_int(f.get("max_users"), 1, 1, 500)
                qmode_n = "shared" if (f.get("quota_mode") or "").strip().lower() == "shared" else "individual"
                db().execute(
                    "INSERT INTO configs(hwid,server_id,server_name,created,expires,gb,plan_name,client,code9,max_users,quota_mode,group_id,group_name,carrier,client_uuid,relay_host,npv_id,admin_id,link_token) "
                    "VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,'orange',%s,%s,%s,%s,%s)",
                    (hwid_n, srv["id"], srv["name"], now_sec(), exp_s, gb, plan_lbl, lbl_i, code_i, max_u_n, qmode_n, grp["id"] if grp else None, grp["name"] if grp else "", cu_i, picked_relay_n, npv_id_n, cur_aid, tok_i),
                )
                if hwid_n:
                    device(hwid_n)
                cr = query_one("SELECT id FROM configs WHERE code9=%s", (code_i,))
                cid_i = cr["id"] if cr else 0
                new_vless = build_npv_vless_uri(srv, cu_i, cid=cid_i, label=lbl_i, relay_host=picked_relay_n)
                new_client = lbl_i
                new_code = code_i
                audit("Utilisateur NPV créé", lbl_i, f"{gb:g} Go · {days}j {hours}h {minutes}m" + (f" · ID={npv_id_n}" if npv_id_n else "") + (f" · {picked_relay_n}" if picked_relay_n else ""))
                db().commit()

    ok_msg = ok_msg or (request.args.get("msg") or "").strip()[:160]
    now_t = int(time.time())
    cur_vid_n = current_vps_id()
    v_sids_n = vps_server_ids(cur_vid_n)
    global_blocked = is_npv_global_blocked(cur_vid_n)
    srv_map = {s["id"]: s for s in query_all("SELECT * FROM servers")}
    vless_srvs = [
        s for s in srv_map.values()
        if s["enabled"]
        and (s["protocol"] or "").lower() == "vless"
        and int((s["vps_id"] if "vps_id" in s.keys() else 1) or 1) == cur_vid_n
    ]
    if not is_sup:
        allow_s = allowed_server_ids_for_admin(cur_aid)
        vless_srvs = [s for s in vless_srvs if int((s["admin_id"] if "admin_id" in s.keys() else 0) or 0) == cur_aid or int(s["id"]) in allow_s]

    raw_npv = query_all("SELECT * FROM configs WHERE client_uuid IS NOT NULL AND client_uuid != '' ORDER BY id DESC LIMIT 400")
    rows = []
    sum_online = sum_active = sum_paused = sum_revoked = 0
    sum_used = 0
    for r in raw_npv:
        if not is_cfg_in_vps(r, cur_vid_n, v_sids_n):
            continue
        if not can_admin_access_cfg(r):
            continue
        rd = dict(r)
        st = cstatus(r)
        gb_v = float(rd.get("gb") or 0)
        u_v = int(rd.get("used") or 0)
        if gb_v > 0 and u_v >= int(gb_v * 1024**3) and st == "actif":
            st = "quota"
        rd["eff_state"] = st
        rd["is_online"] = int(rd.get("online_ts") or 0) > now_t and st == "actif" and not global_blocked
        rd["quota_bytes"] = int(gb_v * 1024**3) if gb_v > 0 else 0
        rd["left_bytes"] = max(0, rd["quota_bytes"] - u_v) if rd["quota_bytes"] > 0 else 0
        rd["pct"] = min(100.0, 100.0 * u_v / rd["quota_bytes"]) if rd["quota_bytes"] > 0 else 0.0
        sobj = srv_map.get(rd.get("server_id"))
        rh_stored = _clean_relay_host(rd.get("relay_host") or "")
        rd["npv_vless_uri"] = build_npv_vless_uri(sobj, rd["client_uuid"], cid=rd["id"], label=rd.get("client") or f"DevsVpn-NPV-{rd['id']}", relay_host=rh_stored) if sobj else ""
        # Relais assigné (cohérent avec le lien vless://)
        relays = _srv_relay_hosts(sobj) if sobj else []
        rd["assigned_relay"] = rh_stored or (relays[abs(int(rd["id"])) % len(relays)] if relays else (sobj["host"] if sobj else ""))
        sa_raw = (rd.get("share_alert") or "").strip()
        sa_info = None
        if sa_raw:
            try:
                sa_d = json.loads(sa_raw)
                if isinstance(sa_d, dict):
                    sa_info = {
                        "ips": sa_d.get("ips") or [],
                        "count": int(sa_d.get("count") or len(sa_d.get("ips") or [])),
                        "max_ip": int(sa_d.get("max_ip") or 1),
                        "at_cmr": to_cmr(sa_d.get("at") or sa_d.get("ts") or ""),
                    }
            except Exception:
                sa_info = {"ips": [], "count": 2, "max_ip": 1, "at_cmr": ""}
        rd["share_info"] = sa_info
        if rd["is_online"]:
            sum_online += 1
        if st == "actif":
            sum_active += 1
        elif st == "pause":
            sum_paused += 1
        elif st in ("revoque", "expire", "quota", "admin_off", "srvdel"):
            sum_revoked += 1
        sum_used += u_v
        rows.append(rd)

    new_cid_q = parse_int(request.args.get("new_cid"), 0)
    if new_cid_q and not new_vless:
        hit_nc = next((x for x in rows if int(x["id"]) == new_cid_q), None)
        if hit_nc and hit_nc.get("npv_vless_uri"):
            new_vless = hit_nc["npv_vless_uri"]
            new_client = hit_nc.get("client") or f"NPV #{new_cid_q}"
            new_code = hit_nc.get("code9") or ""

    alerted_rows = [x for x in rows if x.get("share_info")]
    rows.sort(key=lambda x: (2 if x.get("share_info") else (1 if x["is_online"] else 0), x["id"]), reverse=True)
    groups_list = query_all("SELECT id, name FROM groups WHERE COALESCE(vps_id,1)=%s ORDER BY id DESC", (cur_vid_n,)) if is_sup else query_all("SELECT id, name FROM groups WHERE admin_id=%s AND COALESCE(vps_id,1)=%s ORDER BY id DESC", (cur_aid, cur_vid_n))
    plans_list = query_all("SELECT id, name, price, gb, duration_days, duration_hours, duration_minutes FROM plans WHERE enabled=TRUE ORDER BY id ASC")
    last_sync_ts = parse_int(get_setting(vps_sync_ts_key(cur_vid_n), "0"), 0)
    sync_age = (now_t - last_sync_ts) if last_sync_ts > 0 else -1
    summary = {
        "total": len(rows),
        "online": sum_online,
        "active": sum_active,
        "paused": sum_paused,
        "blocked_or_exp": sum_revoked,
        "share_alerts": len(alerted_rows),
        "used": sum_used,
        "global_blocked": global_blocked,
        "vps_sync_age": sync_age,
        "vps_sync_ok": (0 <= sync_age <= 90),
    }
    return render_template(
        "npv_users.html",
        rows=rows, alerted_rows=alerted_rows, summary=summary, groups=groups_list, plans=plans_list, vless_srvs=vless_srvs,
        err=err, ok_msg=ok_msg, new_vless=new_vless, new_client=new_client, new_code=new_code, base=base_url(),
    )


@app.get("/hwid")
@app.get("/hwid/<path:hw_param>")
@admin
def hwid_lookup(hw_param=""):
    """Recherche 360° sur un HWID (ou par nom client / note / promo / préfixe HWID)."""
    is_sup = is_superadmin()
    cur_aid = current_admin_id()
    raw_q = (hw_param or request.args.get("q") or "").strip()
    q_up = raw_q.upper()
    q_low = raw_q.lower()
    nowts = int(time.time())

    scope = None if is_sup else admin_scope(cur_aid)
    all_devs = query_all('SELECT hwid, promo, total, "left" AS left_b, used_bytes, created, banned, suspend_until, device_message, note FROM devices ORDER BY created DESC LIMIT 500')
    if not is_sup:
        all_devs = [d for d in all_devs if (d["hwid"] or "").upper() in scope["hwids"]]

    matches = []
    target_dev = None
    if raw_q:
        # 1. Exact HWID match first
        for d in all_devs:
            if (d["hwid"] or "").upper() == q_up:
                target_dev = dict(d)
                break
        if not target_dev:
            # 2. Match by partial HWID, note, promo, model (config_online), or config client name
            hw_models = {}
            for o in query_all("SELECT hwid, model, online_ts, last_seen FROM config_online ORDER BY last_seen DESC"):
                h_u = (o["hwid"] or "").upper()
                if h_u and h_u not in hw_models:
                    hw_models[h_u] = (o["model"] or "", (o["online_ts"] or 0) > nowts, o["last_seen"] or "")
            cfg_hw_hit = set()
            for c_r in query_all("SELECT id, hwid, client, code9 FROM configs"):
                if not is_sup and int(c_r["id"]) not in scope["cfg_ids"]:
                    continue
                if q_low in (c_r["client"] or "").lower() or q_up in (c_r["code9"] or "").upper():
                    if c_r["hwid"]:
                        cfg_hw_hit.add(c_r["hwid"].upper())
            for d in all_devs:
                h_u = (d["hwid"] or "").upper()
                mdl, is_on, lseen = hw_models.get(h_u, ("", False, ""))
                if (
                    q_up in h_u
                    or q_up in (d["promo"] or "").upper()
                    or q_low in (d["note"] or "").lower()
                    or q_low in mdl.lower()
                    or h_u in cfg_hw_hit
                ):
                    dm = dict(d)
                    dm["model"] = mdl
                    dm["is_online"] = is_on
                    dm["last_seen"] = lseen
                    matches.append(dm)
            if len(matches) == 1:
                target_dev = matches[0]
                matches = []

    profile = None
    if target_dev:
        hw = target_dev["hwid"]
        hw_up = hw.upper()
        srv_map = {s["id"]: dict(s) for s in query_all("SELECT id, name, country, protocol, carrier, host, port FROM servers")}

        # Groups containing this HWID
        if is_sup:
            grp_rows = query_all(
                "SELECT g.id, g.name, g.note, gm.added_at FROM group_members gm "
                "JOIN groups g ON g.id = gm.group_id WHERE UPPER(gm.hwid)=%s ORDER BY gm.added_at DESC",
                (hw_up,),
            )
        else:
            grp_rows = query_all(
                "SELECT g.id, g.name, g.note, gm.added_at FROM group_members gm "
                "JOIN groups g ON g.id = gm.group_id WHERE UPPER(gm.hwid)=%s AND g.admin_id=%s ORDER BY gm.added_at DESC",
                (hw_up, cur_aid),
            )
        grp_ids = {int(g_r["id"]) for g_r in grp_rows}

        # Config devices (shared)
        cd_rows = {int(x["config_id"]): dict(x) for x in query_all("SELECT config_id, hwid, created, device_type, used FROM config_devices WHERE UPPER(hwid)=%s", (hw_up,))}

        # Online sessions for this HWID
        on_rows_raw = query_all(
            "SELECT o.config_id, o.model, o.online_ts, o.last_seen, c.client, c.server_name "
            "FROM config_online o LEFT JOIN configs c ON c.id = o.config_id "
            "WHERE UPPER(o.hwid)=%s ORDER BY o.online_ts DESC, o.last_seen DESC",
            (hw_up,),
        )
        sessions = []
        model_best = ""
        last_seen_best = ""
        is_online_now = False
        for o in on_rows_raw:
            if not is_sup and int(o["config_id"] or 0) not in scope["cfg_ids"]:
                continue
            on_now = (o["online_ts"] or 0) > nowts
            if on_now:
                is_online_now = True
            if not model_best and o["model"]:
                model_best = o["model"]
            if not last_seen_best and o["last_seen"]:
                last_seen_best = o["last_seen"]
            sessions.append({
                "config_id": o["config_id"],
                "client": o["client"] or f"Config #{o['config_id']}",
                "server_name": o["server_name"] or "",
                "model": o["model"] or "Appareil",
                "online": on_now,
                "last_seen": o["last_seen"] or "",
            })

        # All configs touching this HWID (dedicated, group, shared, broadcast)
        all_cfgs = query_all("SELECT * FROM configs ORDER BY id DESC")
        dev_cfgs = []
        carriers_active = []
        seen_car = set()
        for c in all_cfgs:
            if not is_sup and int(c["id"]) not in scope["cfg_ids"]:
                continue
            cid_c = int(c["id"])
            c_gid = int(c["group_id"]) if ("group_id" in c.keys() and c["group_id"]) else 0
            source = None
            if (c["hwid"] or "").upper() == hw_up:
                source = "Dédiée"
            elif c_gid and c_gid in grp_ids:
                source = f"👥 Groupe {c['group_name'] or ('#' + str(c_gid))}"
            elif cid_c in cd_rows:
                source = "Partagée"
            elif c["is_broadcast"]:
                source = "🎁 Pour tous"
            if not source:
                continue
            st = cstatus(c)
            s_obj = srv_map.get(c["server_id"])
            eff_car = _clean_carrier(
                (c["carrier"] if "carrier" in c.keys() else "") or (s_obj.get("carrier", "") if s_obj else ""),
                allow_empty=True,
            )
            if st in ("actif", "pause"):
                ck = eff_car or "all"
                if ck not in seen_car:
                    seen_car.add(ck)
                    carriers_active.append(ck)
            u_c = cfg_used_for(c, hw_up)
            gb_c = float(c["gb"] or 0)
            tot_c = int(gb_c * 1024**3) if gb_c > 0 else 0
            left_c = max(0, tot_c - u_c) if tot_c > 0 else 0
            if st == "actif" and gb_c > 0 and u_c >= tot_c:
                st = "quota"
            dev_cfgs.append({
                "id": cid_c,
                "client": c["client"] or c["plan_name"] or f"Config #{cid_c}",
                "plan_name": c["plan_name"] or "",
                "code9": c["code9"] or "",
                "source": source,
                "server_name": (s_obj["name"] if s_obj else c["server_name"]) or "—",
                "protocol": (s_obj["protocol"] if s_obj else "") or "",
                "carrier": eff_car,
                "gb": gb_c,
                "used": u_c,
                "left": left_c,
                "quota_mode": c["quota_mode"] or "common",
                "expires": c["expires"] or "Illimitée",
                "created": c["created"] or "",
                "state": st,
            })

        active_cfgs = [x for x in dev_cfgs if x["state"] in ("actif", "pause")]
        unlimited = any(x["gb"] <= 0 for x in active_cfgs)
        quota_total = sum(int(x["gb"] * 1024**3) for x in active_cfgs if x["gb"] > 0)
        active_used = sum(int(x["used"] or 0) for x in active_cfgs)
        quota_left = max(0, quota_total - active_used) if (not unlimited and quota_total > 0) else 0
        pct = min(100.0, 100.0 * active_used / quota_total) if (not unlimited and quota_total > 0) else 0.0

        # Topup codes for this HWID
        if is_sup:
            topup_codes = [dict(x) for x in query_all("SELECT * FROM codes WHERE UPPER(hwid)=%s ORDER BY created DESC LIMIT 50", (hw_up,))]
        else:
            topup_codes = [dict(x) for x in query_all("SELECT * FROM codes WHERE UPPER(hwid)=%s AND admin_id=%s ORDER BY created DESC LIMIT 50", (hw_up, cur_aid))]

        # Orders & Ads (Super Admin only)
        dev_orders = []
        dev_ads = []
        if is_sup:
            try:
                dev_orders = [dict(x) for x in query_all("SELECT id, plan_name, amount, payment_method, sender_phone, status, admin_note, created, reviewed_at FROM orders WHERE UPPER(hwid)=%s ORDER BY id DESC LIMIT 30", (hw_up,))]
            except Exception:
                try: db().rollback()
                except Exception: pass
            try:
                dev_ads = [dict(x) for x in query_all("SELECT id, title, duration_days, payment_method, status, views, clicks, expires_at, created FROM ads WHERE UPPER(hwid)=%s ORDER BY id DESC LIMIT 20", (hw_up,))]
            except Exception:
                try: db().rollback()
                except Exception: pass

        # Audit logs mentioning this HWID
        if is_sup:
            aud_rows = query_all("SELECT action, target, detail, created FROM audit_logs WHERE UPPER(target) LIKE %s OR UPPER(detail) LIKE %s ORDER BY id DESC LIMIT 25", (f"%{hw_up}%", f"%{hw_up}%"))
        else:
            aud_rows = query_all("SELECT action, target, detail, created FROM audit_logs WHERE admin_id=%s AND (UPPER(target) LIKE %s OR UPPER(detail) LIKE %s) ORDER BY id DESC LIMIT 25", (cur_aid, f"%{hw_up}%", f"%{hw_up}%"))

        profile = {
            "device": target_dev,
            "hwid": hw,
            "is_online": is_online_now,
            "model": model_best or "Appareil non identifié",
            "last_seen": last_seen_best,
            "is_suspended": bool(target_dev.get("suspend_until") and target_dev["suspend_until"] > now_sec()),
            "configs": dev_cfgs,
            "active_count": len(active_cfgs),
            "carriers_active": carriers_active,
            "unlimited": unlimited,
            "quota_total": quota_total,
            "active_used": active_used,
            "quota_left": quota_left,
            "pct": pct,
            "lifetime_used": int(target_dev.get("used_bytes") or 0),
            "bonus_total": int(target_dev.get("total") or 0),
            "bonus_left": int(target_dev.get("left_b") or 0),
            "groups": [dict(g_r) for g_r in grp_rows],
            "sessions": sessions,
            "codes": topup_codes,
            "orders": dev_orders,
            "ads": dev_ads,
            "audits": [dict(a_r) for a_r in aud_rows],
        }

    npv_matches = []
    if raw_q:
        srv_map_npv = {s["id"]: s for s in query_all("SELECT * FROM servers")}
        for nc in query_all("SELECT * FROM configs WHERE (COALESCE(client_uuid,'') != '' OR COALESCE(npv_id,'') != '') ORDER BY id DESC LIMIT 500"):
            if not is_sup and int(nc["id"]) not in scope["cfg_ids"]:
                continue
            nid_v = (nc["npv_id"] if "npv_id" in nc.keys() else "") or ""
            cu_v = (nc["client_uuid"] if "client_uuid" in nc.keys() else "") or ""
            cli_v = nc["client"] or ""
            c9_v = nc["code9"] or ""
            if (
                (nid_v and q_low in nid_v.lower())
                or (cu_v and q_low in cu_v.lower())
                or (q_low in cli_v.lower() and (nid_v or cu_v))
                or (q_up in c9_v.upper() and (nid_v or cu_v))
            ):
                st_nm = cstatus(nc)
                gb_nm = float(nc["gb"] or 0)
                u_nm = int(nc["used"] or 0)
                q_tot_nm = int(gb_nm * 1024**3) if gb_nm > 0 else 0
                q_left_nm = max(0, q_tot_nm - u_nm) if q_tot_nm > 0 else 0
                pct_nm = min(100.0, 100.0 * u_nm / q_tot_nm) if q_tot_nm > 0 else 0.0
                if gb_nm > 0 and u_nm >= q_tot_nm and st_nm == "actif":
                    st_nm = "quota"
                sobj_nm = srv_map_npv.get(nc["server_id"])
                rh_nm = _clean_relay_host((nc["relay_host"] if "relay_host" in nc.keys() else "") or "")
                npv_matches.append({
                    "id": nc["id"],
                    "client": cli_v or f"Client NPV #{nc['id']}",
                    "npv_id": nid_v,
                    "client_uuid": cu_v,
                    "code9": c9_v,
                    "server_name": nc["server_name"] or (sobj_nm["name"] if sobj_nm else ""),
                    "relay_host": rh_nm or (sobj_nm["host"] if sobj_nm else ""),
                    "gb": gb_nm,
                    "used": u_nm,
                    "left_bytes": q_left_nm,
                    "pct": pct_nm,
                    "expires": nc["expires"] or "Illimitée",
                    "state": st_nm,
                    "is_online": int(nc["online_ts"] or 0) > nowts and st_nm == "actif" and not is_npv_global_blocked(),
                    "vless_uri": build_npv_vless_uri(sobj_nm, cu_v, cid=nc["id"], label=cli_v or f"DevsVpn-NPV-{nc['id']}", relay_host=rh_nm) if (sobj_nm and cu_v) else "",
                })

    return render_template("hwid_lookup.html", q=raw_q, profile=profile, matches=matches, npv_matches=npv_matches, now_s=now_sec())


# ---------------------------------------------------------------------------
# Portail Client & Téléchargement APK
# ---------------------------------------------------------------------------
CLIENT_STATUS = {
    "actif": ("Actif", "b-ok"),
    "quota": ("Quota atteint", "b-bad"),
    "expire": ("Config expirée", "b-gold"),
    "pause": ("En pause", "b-gold"),
    "revoque": ("Révoqué", "b-bad"),
    "admin_off": ("Suspendu (Admin désactivé)", "b-bad"),
    "srvdel": ("Serveur supprimé", "b-bad"),
}


def cfg_by_token(token):
    if not token or len(token) > 64:
        return None
    return query_one("SELECT * FROM configs WHERE link_token=%s", (token,))


@app.route("/backup", methods=["GET", "POST"])
@superadmin
def backup():
    msg = ""
    if request.method == "POST":
        if not verify_csrf():
            return "CSRF invalide", 403
        f = request.form
        if "save_notice" in f:
            set_setting("announcement", (f.get("announcement") or "").strip()[:4000])
            audit("Annonce globale", "Mise à jour")
            db().commit()
            msg = "Annonce enregistrée."
        elif "save_site_cfg" in f:
            set_setting("site_brand", (f.get("site_brand") or BRAND_NAME).strip()[:60])
            set_setting("login_subtitle", (f.get("login_subtitle") or "").strip()[:120])
            set_setting("login_message", (f.get("login_message") or "").strip()[:400])
            set_setting("login_phone", (f.get("login_phone") or "").strip()[:60])
            audit("Paramètres site & connexion", "Mise à jour")
            db().commit()
            msg = "Paramètres du site et de la page de connexion enregistrés !"
        elif "save_payment" in f:
            om_n = (f.get("om_number") or "").strip()[:60]
            om_nm = (f.get("om_name") or "").strip()[:80]
            mm_n = (f.get("momo_number") or "").strip()[:60]
            mm_nm = (f.get("momo_name") or "").strip()[:80]
            set_setting("om_number", om_n)
            set_setting("om_name", om_nm)
            set_setting("momo_number", mm_n)
            set_setting("momo_name", mm_nm)
            set_setting("payment_instructions", (f.get("payment_instructions") or "").strip()[:300])
            audit("Paiements configurés", f"par {session.get('a_user') or ADMIN_USER}", f"OM={om_n} ({om_nm}) · MoMo={mm_n} ({mm_nm})")
            db().commit()
            msg = "Numéros et messages de paiement OM / MoMo enregistrés !"
        elif "save_carriers" in f:
            raw_c = (f.get("custom_carriers") or "").strip()[:500]
            cleaned = []
            seen_c = {"orange", "mtn", "camtel", "all", "tous"}
            for part in re.split(r"[,;\r\n]+", raw_c):
                lbl = part.strip()[:24]
                slug = _clean_carrier(lbl, allow_empty=True)
                if lbl and slug and slug not in seen_c:
                    seen_c.add(slug)
                    cleaned.append(lbl)
            set_setting("custom_carriers", ", ".join(cleaned))
            audit("Onglets opérateurs", ", ".join(cleaned) or "Par défaut (Orange, MTN, Camtel)")
            db().commit()
            msg = "Onglets opérateurs & catégories enregistrés !"
        elif "save_socials" in f:
            for k in ("whatsapp", "telegram", "facebook"):
                val = (f.get(f"social_{k}") or "").strip()[:400]
                if val and not val.lower().startswith(("http://", "https://", "tg://")):
                    val = "https://" + val
                set_setting(f"social_{k}", val)
            audit("Réseaux créateur", "Mise à jour")
            db().commit()
            msg = "Liens réseaux enregistrés."
        elif request.files.get("backup_file"):
            raw = request.files["backup_file"].read(5 * 1024 * 1024)
            try:
                data = json.loads(raw.decode("utf-8"))
                for s in data.get("servers", []):
                    db().execute(
                        "INSERT INTO servers(name,country,host,port,ssh_user,ssh_pass,payload,sni,mode,enabled) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                        (s["name"], s["country"], s["host"], s["port"], s["ssh_user"], s["ssh_pass"], s.get("payload", ""), s.get("sni", ""), s.get("mode", ""), bool(s.get("enabled", True))),
                    )
                for p in data.get("plans", []):
                    db().execute(
                        "INSERT INTO plans(name,price,badge_color,description,duration_days,duration_hours,duration_minutes,duration_seconds,gb,down_mbps,up_mbps,max_users,protocols,block_p2p,enabled,created) "
                        "VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                        (p["name"], p.get("price", ""), p.get("badge_color", "#00e5ff"), p.get("description", ""), p.get("duration_days", 30), p.get("duration_hours", 0), p.get("duration_minutes", 0), p.get("duration_seconds", 0), p.get("gb", 0), p.get("down_mbps", 0), p.get("up_mbps", 0), p.get("max_users", 1), p.get("protocols", "SSH,WS"), bool(p.get("block_p2p", True)), bool(p.get("enabled", True)), p.get("created", now())),
                    )
                audit("Backup restauré", f"{len(data.get('servers',[]))} srv, {len(data.get('plans',[]))} forfaits")
                db().commit()
                msg = "Sauvegarde importée avec succès !"
            except Exception as exc:
                msg = f"Erreur d'import : {exc}"
    return render_template(
        "backup.html",
        announcement=get_setting("announcement", ""),
        custom_carriers=get_setting("custom_carriers", ""),
        socials=get_socials(),
        scfg=get_site_config(),
        pay=get_payment_settings(),
        msg=msg,
    )


@app.get("/backup/export.json")
@superadmin
def export_backup_json():
    payload = {
        "exported_at": now_sec(),
        "brand": BRAND_NAME,
        "servers": [dict(r) for r in query_all("SELECT id,name,country,host,port,ssh_user,ssh_pass,payload,sni,mode,enabled FROM servers")],
        "plans": [dict(r) for r in query_all("SELECT id,name,price,badge_color,description,duration_days,duration_hours,duration_minutes,duration_seconds,gb,down_mbps,up_mbps,max_users,protocols,block_p2p,enabled,created FROM plans")],
        "configs": [dict(r) for r in query_all("SELECT id,hwid,server_id,server_name,created,expires,revoked,gb,down_mbps,up_mbps,plan_name,client,code9,state,used,max_users,link_token FROM configs")],
        "codes": [dict(r) for r in query_all("SELECT code,hwid,mb,note,created,expires,used_at FROM codes")],
        "app_updates": [dict(r) for r in query_all("SELECT * FROM app_updates")],
    }
    return Response(json.dumps(payload, indent=2, ensure_ascii=False), mimetype="application/json", headers={"Content-Disposition": "attachment; filename=devs-vpn-backup.json"})


@app.get("/sub/<token>")
def sub_endpoint(token):
    """Endpoint d'abonnement universel style 3X-UI."""
    if limited("sub:" + ip(), 60):
        return jsonify(ok=False, error="Trop de requêtes"), 429
    r = cfg_by_token(token)
    if not r:
        return jsonify(ok=False, error="Lien invalide"), 404
    st = cstatus(r)
    gb = r["gb"] or 0
    tot = int(gb * 1024**3)
    return jsonify(
        ok=True,
        brand=BRAND_NAME,
        client=r["client"] or BRAND_NAME,
        plan=r["plan_name"] or "",
        code=r["code9"] or "",
        state=st,
        expires=r["expires"] or "",
        used_bytes=r["used"] or 0,
        total_bytes=tot,
        unlimited=gb <= 0,
        down_mbps=r["down_mbps"] or 0,
        up_mbps=r["up_mbps"] or 0,
        server=r["server_name"] or "",
        portal_url=base_url() + "c/" + token,
    )


@app.get("/c/<token>")
def client_page(token):
    if limited("c:" + ip(), 60):
        return "Trop de requêtes", 429
    r = cfg_by_token(token)
    if not r:
        return "Lien invalide", 404
    st = cstatus(r)
    gb = r["gb"] or 0
    quota_exhausted = bool(gb > 0 and (r["used"] or 0) >= int(gb * 1024**3))
    if st == "actif" and quota_exhausted:
        st = "quota"
    label, cls = CLIENT_STATUS[st]
    n = query_one("SELECT COUNT(*) AS c FROM config_devices WHERE config_id=%s", (r["id"],))["c"]
    on = query_one("SELECT COUNT(*) AS c FROM config_online WHERE config_id=%s AND online_ts>%s", (r["id"], int(time.time())))["c"]
    pct = min(100, 100 * (r["used"] or 0) / (gb * 1073741824)) if gb else 0
    devs = f"{n}/{max(1, r['max_users'] or 1)}" if is_shared(r) else "1/1 (verrouillé)"
    can_dl = bool(r["npvs"]) and st == "actif" and not quota_exhausted
    if quota_exhausted:
        msg = "QUOTA ATTEINT pour cette configuration. Contactez l'administrateur."
    elif st == "admin_off":
        msg = "Ce fichier est désactivé car le compte administrateur est suspendu."
    elif st == "expire":
        msg = "CONFIG EXPIRÉE. Contactez l'administrateur pour renouveler."
    elif st in ("revoque", "srvdel"):
        msg = "Ce fichier n'est plus actif. Contactez l'administrateur."
    else:
        msg = ""
    npv_uri = ""
    cu_p = (r["client_uuid"] if "client_uuid" in r.keys() else "") or ""
    if cu_p.strip() and st == "actif" and not quota_exhausted:
        srv_p = query_one("SELECT * FROM servers WHERE id=%s", (r["server_id"],))
        if srv_p:
            npv_uri = build_npv_vless_uri(
                srv_p, cu_p.strip(), cid=r["id"],
                label=(r["client"] or f"DevsVpn-NPV-{r['id']}"),
                relay_host=(r["relay_host"] if "relay_host" in r.keys() else "") or "",
            )
    return render_template(
        "client_portal.html",
        name=(r["client"] or "").strip() or BRAND_NAME,
        cls=cls, label=label, expires=r["expires"], used=r["used"] or 0,
        gb=gb, pct=round(pct, 2), devs=devs, online=on, created=r["created"],
        down_mbps=r["down_mbps"] or 0, up_mbps=r["up_mbps"] or 0, plan_name=r["plan_name"] or "",
        can_dl=can_dl, file_url=url_for("client_file", token=token), msg=msg,
        code9=(r["code9"] if st == "actif" and not quota_exhausted else ""),
        npv_vless_uri=npv_uri,
        router_xray_url=url_for("client_router_config", token=token, fmt="xray") if npv_uri else "",
        router_singbox_url=url_for("client_router_config", token=token, fmt="singbox") if npv_uri else "",
    )


def _vless_uri_to_router_cfg(uri, fmt="xray"):
    """Convertit un lien vless:// Devs-Vpn en JSON prêt pour routeur OpenWrt / GL.iNet (Xray ou sing-box)."""
    from urllib.parse import urlparse, parse_qs, unquote
    p = urlparse(uri)
    uid = unquote(p.username or "")
    host = p.hostname or ""
    port = int(p.port or 443)
    q = parse_qs(p.query)
    sni = (q.get("sni") or [host])[0]
    ws_host = (q.get("host") or [sni])[0]
    ws_path = unquote((q.get("path") or ["/vless"])[0])
    use_tls = ((q.get("security") or ["tls"])[0]).lower() == "tls"
    if fmt == "singbox":
        out = {
            "log": {"level": "warn"},
            "inbounds": [
                {"type": "mixed", "tag": "mixed-in", "listen": "0.0.0.0", "listen_port": 10808}
            ],
            "outbounds": [
                {
                    "type": "vless",
                    "tag": "proxy",
                    "server": host,
                    "server_port": port,
                    "uuid": uid,
                    "tls": {"enabled": use_tls, "server_name": sni, "insecure": True},
                    "transport": {"type": "ws", "path": ws_path, "headers": {"Host": ws_host}},
                },
                {"type": "direct", "tag": "direct"},
                {"type": "block", "tag": "block"},
            ],
            "route": {"final": "proxy"},
        }
        return out
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {"tag": "socks-in", "listen": "0.0.0.0", "port": 10808, "protocol": "socks", "settings": {"udp": True}},
            {"tag": "http-in", "listen": "0.0.0.0", "port": 10809, "protocol": "http"},
        ],
        "outbounds": [
            {
                "tag": "proxy",
                "protocol": "vless",
                "settings": {"vnext": [{"address": host, "port": port, "users": [{"id": uid, "encryption": "none"}]}]},
                "streamSettings": {
                    "network": "ws",
                    "security": "tls" if use_tls else "none",
                    "tlsSettings": {"serverName": sni, "allowInsecure": True} if use_tls else None,
                    "wsSettings": {"path": ws_path, "headers": {"Host": ws_host}},
                },
            },
            {"tag": "direct", "protocol": "freedom"},
        ],
    }


@app.get("/c/<token>/router/<fmt>.json")
def client_router_config(token, fmt):
    if fmt not in ("xray", "singbox"):
        return "Format invalide", 400
    if limited("rf:" + ip(), 30):
        return "Trop de requêtes", 429
    r = cfg_by_token(token)
    if not r:
        return "Introuvable", 404
    if cstatus(r) != "actif":
        return "Configuration non active", 403
    gb_cf = float(r["gb"] or 0)
    if gb_cf > 0 and (r["used"] or 0) >= int(gb_cf * 1024**3):
        return "Quota épuisé", 403
    cu_p = (r["client_uuid"] if "client_uuid" in r.keys() else "") or ""
    srv_p = query_one("SELECT * FROM servers WHERE id=%s", (r["server_id"],)) if cu_p.strip() else None
    if not srv_p or not cu_p.strip():
        return "Cette configuration ne possède pas encore de lien VLESS/NPV pour routeur.", 404
    uri = build_npv_vless_uri(
        srv_p, cu_p.strip(), cid=r["id"],
        label=(r["client"] or f"DevsVpn-{r['id']}"),
        relay_host=(r["relay_host"] if "relay_host" in r.keys() else "") or "",
    )
    cfg = _vless_uri_to_router_cfg(uri, fmt=fmt)
    if fmt == "xray" and cfg["outbounds"][0]["streamSettings"].get("tlsSettings") is None:
        del cfg["outbounds"][0]["streamSettings"]["tlsSettings"]
    return json.dumps(cfg, indent=2), 200, {
        "Content-Type": "application/json; charset=utf-8",
        "Content-Disposition": f'attachment; filename="devsvpn-{r["id"]}-{fmt}.json"',
        "Cache-Control": "no-store",
    }


@app.get("/manifest.webmanifest")
def pwa_manifest():
    return app.send_static_file("manifest.webmanifest")


@app.get("/sw.js")
def pwa_sw():
    resp = app.send_static_file("sw.js")
    resp.headers["Service-Worker-Allowed"] = "/"
    resp.headers["Cache-Control"] = "no-cache"
    return resp


@app.get("/c/<token>/file")
def client_file(token):
    if limited("f:" + ip(), 30):
        return "Trop de requêtes", 429
    r = cfg_by_token(token)
    if not r or not r["npvs"]:
        return "Introuvable", 404
    if cstatus(r) != "actif":
        return "Fichier non actif", 403
    gb_cf = float(r["gb"] or 0)
    if gb_cf > 0 and (r["used"] or 0) >= int(gb_cf * 1024**3):
        return "Quota épuisé", 403
    name = r["npvs_name"] or "config.npvs"
    if not name.lower().endswith(".npvs"):
        name += ".npvs"
    return bytes(r["npvs"]), 200, {
        "Content-Type": "application/octet-stream",
        "Content-Disposition": f'attachment; filename="{name}"',
        "Cache-Control": "no-store",
    }


@app.get("/telecharger")
@app.get("/telecharger.html")
@app.get("/download")
def telecharger():
    plat = (request.args.get("platform") or "").strip().lower()
    if plat not in ("ubuntu", "android", "windows"):
        plat = ""
    ref_code = re.sub(r"[^A-Z0-9]", "", (request.args.get("ref") or "").strip().upper())[:12]
    rows = {r["platform"]: dict(r) for r in query_all("SELECT * FROM app_updates")}
    return render_template("download.html", rows=rows, only_plat=plat, ref_code=ref_code, bonus_gb=_get_referral_bonus_gb())


# ---------------------------------------------------------------------------
# Exports CSV (Admin)
# ---------------------------------------------------------------------------
@app.get("/export/devices.csv")
@admin
def export_devices_csv():
    import csv
    import io
    all_rows = query_all('SELECT hwid, promo, total, "left" AS left_b, used_bytes, banned, note, created FROM devices ORDER BY created DESC')
    rows = all_rows if is_superadmin() else [r for r in all_rows if can_admin_access_hwid(r["hwid"])]
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["HWID", "Promo", "Solde Total", "Solde Restant", "Conso Totale", "Banni", "Note", "Créé le"])
    for r in rows:
        w.writerow([r["hwid"], r["promo"], r["total"], r["left_b"], r["used_bytes"], "Oui" if r["banned"] else "Non", r["note"], r["created"]])
    return buf.getvalue(), 200, {
        "Content-Type": "text/csv; charset=utf-8",
        "Content-Disposition": 'attachment; filename="devs-vpn-devices.csv"',
    }


# ---------------------------------------------------------------------------
# Système Revendeurs (Admin + Portail Revendeur)
# ---------------------------------------------------------------------------
def _hash_pw(pw):
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), salt.encode("utf-8"), 120000).hex()
    return f"pbkdf2:{salt}:{dk}"


def _verify_pw(pw, stored):
    if not stored or not stored.startswith("pbkdf2:"):
        return False
    parts = stored.split(":")
    if len(parts) != 3:
        return False
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), parts[1].encode("utf-8"), 120000).hex()
    return secrets.compare_digest(dk, parts[2])


def reseller_required(f):
    @wraps(f)
    def w(*a, **k):
        rid = session.get("reseller_id")
        if not rid:
            return redirect(url_for("reseller_login"))
        is_imp = bool(session.get("reseller_impersonated_by") and is_superadmin())
        if is_imp:
            r = query_one("SELECT * FROM resellers WHERE id=%s", (rid,))
            if not r:
                session.pop("reseller_id", None)
                session.pop("reseller_impersonated_by", None)
                return redirect(url_for("resellers"))
        else:
            r = query_one("SELECT * FROM resellers WHERE id=%s AND enabled=TRUE", (rid,))
            parent_aid = int((r["admin_id"] if r and "admin_id" in r.keys() else 0) or 0)
            if not r or (parent_aid > 0 and parent_aid in disabled_admin_ids()):
                session.pop("reseller_id", None)
                return redirect(url_for("reseller_login"))
        g.reseller = r
        return f(*a, **k)
    return w


@app.post("/resellers/view/<int:rid>")
@superadmin
def resellers_view(rid):
    if not verify_csrf():
        return "CSRF invalide", 403
    r = query_one("SELECT * FROM resellers WHERE id=%s", (rid,))
    if not r:
        return redirect(url_for("resellers"))
    session["reseller_id"] = r["id"]
    session["reseller_impersonated_by"] = ADMIN_USER
    audit("Inspection revendeur", r["username"], f"par {ADMIN_USER}")
    db().commit()
    return redirect(url_for("reseller_portal"))


@app.post("/resellers/exit-view")
def resellers_exit_view():
    if not verify_csrf():
        return "CSRF invalide", 403
    session.pop("reseller_id", None)
    session.pop("reseller_impersonated_by", None)
    if session.get("a"):
        return redirect(url_for("resellers"))
    return redirect(url_for("reseller_login"))


@app.route("/resellers", methods=["GET", "POST"])
@admin
def resellers():
    _ensure_admins_table()
    _ensure_reseller_admin_col()
    is_sup = is_superadmin()
    cur_aid = current_admin_id()
    err = None
    if request.method == "POST":
        if not verify_csrf():
            return "CSRF invalide", 403
        f = request.form
        if f.get("del_req_id") and is_sup:
            req_id = parse_int(f.get("del_req_id"), 0)
            if req_id > 0:
                db().execute("DELETE FROM reseller_requests WHERE id=%s", (req_id,))
                db().commit()
            return redirect(url_for("resellers"))
        if f.get("del"):
            rid = parse_int(f["del"], 0)
            if is_sup:
                db().execute("DELETE FROM resellers WHERE id=%s", (rid,))
            else:
                db().execute("DELETE FROM resellers WHERE id=%s AND admin_id=%s", (rid, cur_aid))
            audit("Revendeur supprimé", f"ID {rid}")
            db().commit()
            return redirect(url_for("resellers"))
        if f.get("tog"):
            rid = parse_int(f["tog"], 0)
            if is_sup:
                db().execute("UPDATE resellers SET enabled=NOT enabled WHERE id=%s", (rid,))
            else:
                db().execute("UPDATE resellers SET enabled=NOT enabled WHERE id=%s AND admin_id=%s", (rid, cur_aid))
            audit("Statut revendeur", f"ID {rid}")
            db().commit()
            return redirect(url_for("resellers"))
        if f.get("add_gb"):
            rid = parse_int(f["add_gb"], 0)
            add_v = parse_float(f.get("gbv"), 0.0)
            if add_v != 0:
                if is_sup:
                    db().execute("UPDATE resellers SET credit_gb=CASE WHEN credit_gb+%s < 0 THEN 0 ELSE credit_gb+%s END WHERE id=%s", (add_v, add_v, rid))
                else:
                    _r_cur = query_one("SELECT credit_gb FROM resellers WHERE id=%s AND admin_id=%s", (rid, cur_aid))
                    if _r_cur:
                        if add_v > 0 and not _admin_spend_gb(cur_aid, add_v):
                            _aq_r = _admin_quota_info(cur_aid)
                            err = f"Quota Admin Cat. B insuffisant ({_aq_r['rem_gb']:.1f} Go restants, {add_v:.1f} Go requis)."
                            db().rollback()
                        else:
                            if add_v < 0:
                                _admin_refund_gb(cur_aid, min(abs(add_v), float(_r_cur["credit_gb"] or 0)))
                            db().execute("UPDATE resellers SET credit_gb=CASE WHEN credit_gb+%s < 0 THEN 0 ELSE credit_gb+%s END WHERE id=%s AND admin_id=%s", (add_v, add_v, rid, cur_aid))
                            audit("Crédit revendeur", f"ID {rid}", f"{add_v:+.1f} Go")
                            db().commit()
                            return redirect(url_for("resellers"))
                    return redirect(url_for("resellers"))
                if not err:
                    audit("Crédit revendeur", f"ID {rid}", f"{add_v:+.1f} Go")
                    db().commit()
                    return redirect(url_for("resellers"))
        if f.get("rid"):
            rid = parse_int(f["rid"], 0)
            dname = (f.get("display_name") or "").strip()[:60]
            cgb = max(0.0, parse_float(f.get("credit_gb"), 0.0))
            mcodes = max(1, parse_int(f.get("max_codes"), 100))
            note = (f.get("note") or "").strip()[:160]
            pw = (f.get("password") or "").strip()
            if not is_sup and _admin_quota_info(cur_aid) is not None:
                _r_prev = query_one("SELECT credit_gb FROM resellers WHERE id=%s AND admin_id=%s", (rid, cur_aid))
                if _r_prev:
                    _delta_gb = cgb - float(_r_prev["credit_gb"] or 0.0)
                    if _delta_gb > 1e-6 and not _admin_spend_gb(cur_aid, _delta_gb):
                        _aq_re = _admin_quota_info(cur_aid)
                        err = f"Quota Admin Cat. B insuffisant ({_aq_re['rem_gb']:.1f} Go restants, {_delta_gb:.1f} Go requis)."
                        db().rollback()
                        return redirect(url_for("resellers"))
                    elif _delta_gb < -1e-6:
                        _admin_refund_gb(cur_aid, abs(_delta_gb))
            if pw:
                if is_sup:
                    db().execute(
                        "UPDATE resellers SET display_name=%s,credit_gb=%s,max_codes=%s,note=%s,password_hash=%s WHERE id=%s",
                        (dname, cgb, mcodes, note, _hash_pw(pw), rid),
                    )
                else:
                    db().execute(
                        "UPDATE resellers SET display_name=%s,credit_gb=%s,max_codes=%s,note=%s,password_hash=%s WHERE id=%s AND admin_id=%s",
                        (dname, cgb, mcodes, note, _hash_pw(pw), rid, cur_aid),
                    )
            else:
                if is_sup:
                    db().execute(
                        "UPDATE resellers SET display_name=%s,credit_gb=%s,max_codes=%s,note=%s WHERE id=%s",
                        (dname, cgb, mcodes, note, rid),
                    )
                else:
                    db().execute(
                        "UPDATE resellers SET display_name=%s,credit_gb=%s,max_codes=%s,note=%s WHERE id=%s AND admin_id=%s",
                        (dname, cgb, mcodes, note, rid, cur_aid),
                    )
            audit("Revendeur modifié", f"ID {rid}", f"{dname} · {cgb} Go")
            db().commit()
            return redirect(url_for("resellers"))
        uname = re.sub(r"[^a-zA-Z0-9_.\-]", "", (f.get("username") or "").strip().lower())[:40]
        pw = (f.get("password") or "").strip()
        dname = (f.get("display_name") or uname).strip()[:60]
        cgb = max(0.0, parse_float(f.get("credit_gb"), 50.0))
        mcodes = max(1, parse_int(f.get("max_codes"), 100))
        note = (f.get("note") or "").strip()[:160]
        if len(uname) < 3 or len(pw) < 4:
            err = "Identifiant (min 3 car.) et mot de passe (min 4 car.) requis."
        elif query_one("SELECT 1 FROM resellers WHERE username=%s", (uname,)):
            err = "Cet identifiant revendeur existe déjà."
        elif not is_sup and _admin_quota_info(cur_aid) is not None and not _admin_spend_gb(cur_aid, cgb):
            _aq_rc = _admin_quota_info(cur_aid)
            err = f"Quota Admin Cat. B insuffisant ({_aq_rc['rem_gb']:.1f} Go restants, {cgb:.1f} Go requis)."
        else:
            cur_vid_r = parse_int(f.get("vps_id"), current_vps_id()) if is_sup else current_vps_id()
            if cur_vid_r not in (1, 2, 3): cur_vid_r = current_vps_id()
            db().execute(
                "INSERT INTO resellers(username,password_hash,display_name,credit_gb,max_codes,note,admin_id,vps_id,created) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                (uname, _hash_pw(pw), dname, cgb, mcodes, note, cur_aid, cur_vid_r, now()),
            )
            audit("Revendeur créé", uname, f"{cgb} Go · max {mcodes} codes · VPS #{cur_vid_r} · par {session.get('a_user') or ADMIN_USER}")
            db().commit()
            return redirect(url_for("resellers"))
    cur_vid_r = current_vps_id()
    now_str_r = now()
    if is_sup:
        rows = query_all(
            "SELECT r.*, a.username AS owner_username, a.display_name AS owner_display_name, "
            "(SELECT COUNT(*) FROM configs c WHERE c.reseller_id=r.id AND NOT c.revoked AND COALESCE(c.state,'actif')='actif' AND LOWER(COALESCE(c.plan_name,''))!='bonus mtn 1 go' AND (c.expires='' OR c.expires IS NULL OR c.expires > %s) AND (COALESCE(c.gb,0)<=0 OR COALESCE(c.used,0) < c.gb * 1073741824.0)) AS nb_codes, "
            "(SELECT COALESCE(SUM(used),0) FROM configs c WHERE c.reseller_id=r.id) AS clients_used "
            "FROM resellers r LEFT JOIN admins a ON a.id = r.admin_id "
            "ORDER BY r.id DESC",
            (now_str_r,),
        )
        all_admins = query_all("SELECT id, username, display_name FROM admins ORDER BY id DESC")
    else:
        rows = query_all(
            "SELECT r.*, (SELECT COUNT(*) FROM configs c WHERE c.reseller_id=r.id AND NOT c.revoked AND COALESCE(c.state,'actif')='actif' AND LOWER(COALESCE(c.plan_name,''))!='bonus mtn 1 go' AND (c.expires='' OR c.expires IS NULL OR c.expires > %s) AND (COALESCE(c.gb,0)<=0 OR COALESCE(c.used,0) < c.gb * 1073741824.0)) AS nb_codes, "
            "(SELECT COALESCE(SUM(used),0) FROM configs c WHERE c.reseller_id=r.id) AS clients_used "
            "FROM resellers r WHERE r.admin_id=%s ORDER BY r.id DESC",
            (now_str_r, cur_aid),
        )
        all_admins = []
    edit_id = parse_int(request.args.get("edit"), 0)
    if edit_id:
        edit_res = query_one("SELECT * FROM resellers WHERE id=%s", (edit_id,)) if is_sup else query_one("SELECT * FROM resellers WHERE id=%s AND admin_id=%s", (edit_id, cur_aid))
    else:
        edit_res = None
    reseller_reqs = []
    if is_sup:
        try:
            reseller_reqs = query_all("SELECT * FROM reseller_requests ORDER BY id DESC LIMIT 50")
        except Exception:
            reseller_reqs = []
    return render_template(
        "resellers.html",
        rows=rows, err=err, e=edit_res, all_admins=all_admins,
        reseller_reqs=reseller_reqs,
        portal_url=base_url() + "reseller/login",
    )


@app.route("/reseller/login", methods=["GET", "POST"])
def reseller_login():
    if request.method == "GET" and session.get("reseller_id"):
        return redirect(url_for("reseller_portal"))
    err = ""
    if request.method == "POST":
        if not verify_csrf():
            err = "Session expirée, rechargez la page."
        elif limited("rl:" + ip(), 8):
            err = "Trop d'essais, patientez une minute."
        else:
            u = (request.form.get("u") or "").strip().lower()
            pw = request.form.get("p") or ""
            r = query_one("SELECT * FROM resellers WHERE username=%s AND enabled=TRUE", (u,))
            parent_aid = int((r["admin_id"] if r and "admin_id" in r.keys() else 0) or 0)
            if r and parent_aid > 0 and parent_aid in disabled_admin_ids():
                err = "Compte revendeur suspendu (administrateur désactivé)."
            elif r and _verify_pw(pw, r["password_hash"]):
                session.permanent = bool(request.form.get("remember"))
                session["reseller_id"] = r["id"]
                return redirect(url_for("reseller_portal"))
            else:
                err = "Identifiants revendeur invalides ou compte désactivé."
    return render_template("reseller_login.html", err=err)


@app.get("/reseller/logout")
def reseller_logout():
    session.pop("reseller_id", None)
    return redirect(url_for("reseller_login"))


@app.route("/reseller", methods=["GET", "POST"])
@reseller_required
def reseller_portal():
    _ensure_config_admin_col()
    res = g.reseller
    err = ok_msg = new_code = new_link = new_vless = new_mtn_code = new_client = new_gb = new_days = None
    new_vless_list = []
    if request.method == "POST":
        if not verify_csrf():
            return "CSRF invalide", 403
        f = request.form
        if f.get("cancel_refund") or f.get("rev"):
            cid = parse_int(f.get("cancel_refund") or f.get("rev"), 0)
            cur = query_one("SELECT * FROM configs WHERE id=%s AND reseller_id=%s", (cid, res["id"]))
            if not cur:
                err = "Compte introuvable."
            elif cur["revoked"] or (cur["state"] or "") in ("revoque", "srvdel"):
                err = "Ce compte est déjà révoqué ou annulé."
            else:
                c_ts = ts_of(cur["created"])
                used_b = int(cur["used"] or 0)
                cli_s = (cur["client"] or "").strip()
                car_s = (cur["carrier"] or "").strip().lower()
                is_free_bonus = (car_s == "mtn") and ((cur["plan_name"] or "").strip().lower() == "bonus mtn 1 go")
                is_expired = bool(cur["expires"] and (cur["expires"] or "").strip() <= now_sec())
                _cur_qm = ((cur["quota_mode"] if "quota_mode" in cur.keys() else "individual") or "individual").strip().lower()
                total_gb = float(cur["gb"] or 0) * (1 if _cur_qm == "common" else max(1, int(cur["max_users"] or 1)))
                used_gb = used_b / (1024.0 ** 3)
                # Si <= 5 Mo consommés (config n'a pas fonctionné), remboursement 100 % ; sinon remboursement du reste exact
                if is_free_bonus or is_expired:
                    refund_gb = 0.0
                else:
                    refund_gb = round(total_gb, 2) if used_b <= 5 * 1024 * 1024 else round(max(0.0, total_gb - used_gb), 2)
                new_lbl = cli_s if cli_s.startswith("[ANNULÉ]") else f"[ANNULÉ] {cli_s or cur['code9']}"
                # Collecter tous les appareils liés avant suppression pour les déconnecter immédiatement
                kick_hwids = set()
                if (cur["hwid"] or "").strip():
                    kick_hwids.add((cur["hwid"] or "").strip().upper())
                for _cd in query_all("SELECT hwid FROM config_devices WHERE config_id=%s", (cid,)):
                    if (_cd["hwid"] or "").strip():
                        kick_hwids.add((_cd["hwid"] or "").strip().upper())
                upd = db().execute(
                    "UPDATE configs SET revoked=TRUE, state='revoque', online_ts=0, hwid='', rev=COALESCE(rev,1)+1, client=%s "
                    "WHERE id=%s AND reseller_id=%s AND revoked=FALSE AND state NOT IN ('revoque','srvdel')",
                    (new_lbl[:60], cid, res["id"]),
                )
                if upd.rowcount == 1:
                    db().execute("DELETE FROM config_devices WHERE config_id=%s", (cid,))
                    db().execute("DELETE FROM config_online WHERE config_id=%s", (cid,))
                    _kick_ts = int(time.time())
                    for _kh in kick_hwids:
                        db().execute("UPDATE devices SET force_kick=%s WHERE hwid=%s", (_kick_ts, _kh))
                    if car_s != "mtn" and cli_s.endswith(" · Orange"):
                        base_p = cli_s[:-9]
                        m_twins = query_all(
                            "SELECT id, created, client FROM configs WHERE reseller_id=%s AND id!=%s AND LOWER(COALESCE(carrier,''))='mtn' AND client=%s AND revoked=FALSE",
                            (res["id"], cid, f"{base_p} · MTN"),
                        )
                        for mt in m_twins:
                            if abs(ts_of(mt["created"]) - c_ts) <= 5:
                                db().execute(
                                    "UPDATE configs SET revoked=TRUE, state='revoque', online_ts=0, hwid='', rev=COALESCE(rev,1)+1, client=%s WHERE id=%s",
                                    (f"[ANNULÉ] {mt['client']}"[:60], mt["id"]),
                                )
                                db().execute("DELETE FROM config_devices WHERE config_id=%s", (mt["id"],))
                                db().execute("DELETE FROM config_online WHERE config_id=%s", (mt["id"],))
                    if refund_gb >= 0.05:
                        db().execute(
                            "UPDATE resellers SET used_gb=GREATEST(0, COALESCE(used_gb,0)-%s) WHERE id=%s",
                            (refund_gb, res["id"]),
                        )
                        audit("Revendeur reprise Go", res["username"], f"ID {cid} · {cli_s or cur['code9']} · +{refund_gb:g} Go récupérés (conso {used_gb:.2f} Go)")
                        db().commit()
                        return redirect(url_for("reseller_portal", msg=f"Config révoquée et coupée : +{refund_gb:g} Go recrédités sur votre solde panel !"))
                    audit("Revendeur révocation", res["username"], f"ID {cid} · {cli_s or cur['code9']} · 0 Go récupérable")
                    db().commit()
                    return redirect(url_for("reseller_portal", msg="Config révoquée et coupée sur l'appareil."))
                else:
                    err = "Ce compte a déjà été annulé."
        if f.get("pau"):
            cid = parse_int(f["pau"], 0)
            db().execute(
                "UPDATE configs SET state=CASE WHEN state='pause' THEN 'actif' ELSE 'pause' END, online_ts=0 "
                "WHERE id=%s AND reseller_id=%s AND revoked=FALSE AND state NOT IN ('revoque','srvdel')",
                (cid, res["id"]),
            )
            audit("Revendeur pause/reprise", res["username"], f"ID {cid}")
            db().commit()
            return redirect(url_for("reseller_portal", msg="État du client mis à jour."))
        if f.get("ext"):
            cid = parse_int(f["ext"], 0)
            add_days = parse_int(f.get("add_days"), 30, 1, 365)
            cur = query_one("SELECT expires, revoked, state FROM configs WHERE id=%s AND reseller_id=%s", (cid, res["id"]))
            if cur and not cur["revoked"] and (cur["state"] or "") not in ("revoque", "srvdel"):
                base_ts = max(int(time.time()), ts_of(cur["expires"]))
                new_exp = datetime.fromtimestamp(base_ts + add_days * 86400, tz=timezone.utc).strftime("%Y-%m-%d %H:%M")
                db().execute(
                    "UPDATE configs SET expires=%s, state=CASE WHEN state='expire' THEN 'actif' ELSE state END, "
                    "rev=COALESCE(rev,1)+1 WHERE id=%s AND reseller_id=%s",
                    (new_exp, cid, res["id"]),
                )
                audit("Revendeur prolongation", res["username"], f"ID {cid} +{add_days}j")
                db().commit()
                return redirect(url_for("reseller_portal", msg=f"Durée prolongée de +{add_days} jours."))
        if f.get("addgb"):
            cid = parse_int(f["addgb"], 0)
            g_add = max(0.0, parse_float(f.get("gbv"), 0.0))
            cur = query_one("SELECT max_users, quota_mode, carrier, plan_name, revoked, state FROM configs WHERE id=%s AND reseller_id=%s", (cid, res["id"]))
            rem_gb = max(0.0, float(res["credit_gb"] or 0) - float(res["used_gb"] or 0))
            is_free_mtn_bonus = cur and ((cur["carrier"] or "").strip().lower() == "mtn") and ((cur["plan_name"] or "").strip().lower() == "bonus mtn 1 go")
            if cur and (cur["revoked"] or (cur["state"] or "") in ("revoque", "srvdel")):
                err = "Impossible de recharger une configuration révoquée ou supprimée."
            elif is_free_mtn_bonus:
                err = "Le Bonus MTN est plafonné à 1 Go gratuit (non rechargeable côté revendeur)."
            elif cur and g_add > 0:
                cost_gb = g_add * int(cur["max_users"] or 1) if (cur["quota_mode"] or "common") == "individual" else g_add
                upd_r = db().execute(
                    "UPDATE resellers SET used_gb=COALESCE(used_gb,0)+%s WHERE id=%s AND (COALESCE(credit_gb,0)-COALESCE(used_gb,0)) >= %s",
                    (cost_gb, res["id"], cost_gb - 1e-6),
                )
                if not upd_r or getattr(upd_r, "rowcount", 0) != 1:
                    db().rollback()
                    err = f"Crédit insuffisant ({rem_gb:.1f} Go restants, {cost_gb:.1f} Go requis)."
                else:
                    db().execute(
                        "UPDATE configs SET gb=COALESCE(gb,0)+%s, state=CASE WHEN state='quota' THEN 'actif' ELSE state END, "
                        "rev=COALESCE(rev,1)+1 WHERE id=%s AND reseller_id=%s",
                        (g_add, cid, res["id"]),
                    )
                    audit("Revendeur ajout Go", res["username"], f"ID {cid} +{g_add} Go (coût {cost_gb:.1f} Go)")
                    db().commit()
                    return redirect(url_for("reseller_portal", msg=f"+{g_add:g} Go ajoutés au client."))
        if f.get("set_hwid"):
            cid = parse_int(f["set_hwid"], 0)
            nh = (f.get("new_hwid") or "").strip().upper()
            cur = query_one("SELECT id FROM configs WHERE id=%s AND reseller_id=%s", (cid, res["id"]))
            if cur:
                if nh and not HWID_RE.match(nh):
                    err = "HWID invalide (format attendu : XXXX-XXXX-XXXX-XXXX)."
                else:
                    db().execute("UPDATE configs SET hwid=%s, rev=COALESCE(rev,1)+1 WHERE id=%s AND reseller_id=%s", (nh, cid, res["id"]))
                    if nh:
                        device(nh)
                    audit("Revendeur HWID modifié", res["username"], f"ID {cid} → {nh or 'Libre'}")
                    db().commit()
                    return redirect(url_for("reseller_portal", msg=f"HWID mis à jour ({nh or 'Libre'})."))
        if f.get("set_npv_id"):
            cid = parse_int(f["set_npv_id"], 0)
            nid_r = _clean_npv_id(f.get("new_npv_id") or "")
            cur = query_one("SELECT id FROM configs WHERE id=%s AND reseller_id=%s", (cid, res["id"]))
            if cur:
                db().execute("UPDATE configs SET npv_id=%s WHERE id=%s AND reseller_id=%s", (nid_r, cid, res["id"]))
                audit("Revendeur ID NPV modifié", res["username"], f"ID {cid} → {nid_r or '(vide)'}")
                db().commit()
                return redirect(url_for("reseller_portal", msg=f"ID NPV mis à jour ({nid_r or 'effacé'})."))
        if f.get("reset_dev"):
            cid = parse_int(f["reset_dev"], 0)
            cur = query_one("SELECT id, hwid FROM configs WHERE id=%s AND reseller_id=%s", (cid, res["id"]))
            if cur:
                old_hws = {str(r_d["hwid"] or "").strip().upper() for r_d in query_all("SELECT hwid FROM config_devices WHERE config_id=%s", (cid,))}
                if (cur["hwid"] or "").strip():
                    old_hws.add(str(cur["hwid"]).strip().upper())
                now_k = int(time.time())
                for ohw in old_hws:
                    if ohw:
                        db().execute("UPDATE devices SET force_kick=%s WHERE hwid=%s", (now_k, ohw))
                db().execute("UPDATE configs SET hwid='', online_ts=0, rev=COALESCE(rev,1)+1 WHERE id=%s AND reseller_id=%s", (cid, res["id"]))
                db().execute("DELETE FROM config_devices WHERE config_id=%s", (cid,))
                db().execute("DELETE FROM config_online WHERE config_id=%s", (cid,))
                audit("Revendeur reset appareil", res["username"], f"ID {cid}")
                db().commit()
                return redirect(url_for("reseller_portal", msg="Appareils réinitialisés. Le client peut se reconnecter."))
        if f.get("enable_npv"):
            cid = parse_int(f["enable_npv"], 0)
            cur = query_one("SELECT * FROM configs WHERE id=%s AND reseller_id=%s", (cid, res["id"]))
            if cur and not cur["revoked"] and (cur["state"] or "") not in ("revoque", "srvdel"):
                srv_cur = query_one("SELECT * FROM servers WHERE id=%s", (cur["server_id"],))
                if not srv_cur or ((srv_cur["protocol"] if "protocol" in srv_cur.keys() else "") or "").lower() != "vless":
                    srv_cur = query_one(
                        "SELECT * FROM servers WHERE enabled=TRUE AND LOWER(COALESCE(protocol,''))='vless' "
                        "ORDER BY last_ok DESC, last_ms ASC, id ASC LIMIT 1"
                    )
                if srv_cur:
                    cu_ex = ((cur["client_uuid"] if "client_uuid" in cur.keys() else "") or "").strip() or str(uuid.uuid4())
                    rh_ex = _clean_relay_host((cur["relay_host"] if "relay_host" in cur.keys() else "") or "")
                    if not rh_ex:
                        try:
                            rh_ex = _clean_relay_host(rank_all_relays(force=False, server_id=int(srv_cur["id"])).get("best") or "")
                        except Exception:
                            rh_ex = ""
                    db().execute(
                        "UPDATE configs SET server_id=%s, server_name=%s, client_uuid=%s, relay_host=%s, rev=COALESCE(rev,1)+1 WHERE id=%s AND reseller_id=%s",
                        (srv_cur["id"], srv_cur["name"], cu_ex, rh_ex, cid, res["id"]),
                    )
                    audit("Revendeur activation NPV", res["username"], f"ID {cid} · {cur['client'] or cur['code9']} · {rh_ex or 'auto'}")
                    db().commit()
                    v_ex = build_npv_vless_uri(srv_cur, cu_ex, cid=cid, label=cur["client"] or f"DevsVpn-NPV-{cid}", relay_host=rh_ex)
                    new_code = cur["code9"]
                    new_link = base_url() + "c/" + (cur["link_token"] or "")
                    new_vless = v_ex
                    new_vless_list = [(cur["client"] or f"Client #{cid}", v_ex)]
                    new_client = cur["client"] or res["display_name"]
                    new_gb = cur["gb"] or 0
                    new_days = cur["expires"] or ""
                    ok_msg = f"Lien NPV Tunnel (vless://) activé gratuitement pour {new_client} !"
                else:
                    err = "Aucun serveur VLESS actif disponible pour activer NPV."
        if not err and "gb" in f:
            cname = (f.get("client") or "").strip()[:60]
            hwid_r = (f.get("hwid") or "").strip().upper()
            npv_id_r = _clean_npv_id(f.get("npv_id") or "")
            gb = max(0.5, parse_float(f.get("gb"), 10.0))
            days = parse_int(f.get("days"), 0, 0, 365)
            hours = parse_int(f.get("hours"), 0, 0, 23)
            minutes = parse_int(f.get("minutes"), 0, 0, 59)
            if days == 0 and hours == 0 and minutes == 0:
                days = 3
            nusers = 1 if hwid_r else max(1, parse_int(f.get("users"), 1, 1, 10))
            qty = 1 if hwid_r else max(1, parse_int(f.get("qty"), 1, 1, 20))
            plan_lbl = (f.get("plan_name") or "").strip()[:60]
            carrier_mode = (f.get("carrier_mode") or "orange").strip().lower()
            npv_mode = (carrier_mode == "npv") or (bool(f.get("npv_mode")) and carrier_mode != "mtn")
            qmode_in = (f.get("quota_mode") or "individual").strip().lower()
            qmode = "common" if (qmode_in == "common" and nusers > 1 and not npv_mode) else "individual"
            include_mtn = bool(f.get("include_mtn")) and carrier_mode == "orange" and not npv_mode
            cur_cnt = sum(1 for _rc in query_all("SELECT * FROM configs WHERE reseller_id=%s", (res["id"],)) if cstatus(_rc) == "actif" and (_rc["plan_name"] or "").strip().lower() != "bonus mtn 1 go")
            rem_gb = max(0.0, float(res["credit_gb"] or 0) - float(res["used_gb"] or 0))
            is_free_mtn_new = (carrier_mode == "mtn" and gb <= 1.0 and plan_lbl.strip().lower() == "bonus mtn 1 go")
            cost_gb = 0.0 if is_free_mtn_new else ((gb * qty) if qmode == "common" else (gb * nusers * qty))
            res_vps_id = int((res["vps_id"] if "vps_id" in res.keys() else 1) or 1)
            eff_car_pick = "mtn" if carrier_mode == "mtn" else "orange"
            srv, bsrv = _pick_balanced_server_across_vps(npv_mode=npv_mode, carrier=eff_car_pick)
            if hwid_r and not HWID_RE.match(hwid_r):
                err = "HWID invalide (format attendu : XXXX-XXXX-XXXX-XXXX)."
            elif qty == 1 and cname and _find_duplicate_active_client(cname, hwid_r, npv_only=npv_mode):
                _dup_r = _find_duplicate_active_client(cname, hwid_r, npv_only=npv_mode)
                err = f"Doublon bloqué : une config « {_dup_r['client']} » existe déjà (#{_dup_r['id']} · {_dup_r['state']}). Choisis un autre nom."
            elif not srv:
                err = "Aucun serveur VLESS actif disponible pour NPV Tunnel. Contactez l'administrateur." if npv_mode else "Aucun serveur actif disponible pour cet opérateur. Contactez l'administrateur."
            elif cur_cnt + qty > int(res["max_codes"] or 100):
                err = f"Limite maximale de codes atteinte ({cur_cnt}/{res['max_codes'] or 100})."
            elif cost_gb > rem_gb + 1e-6:
                err = f"Crédit insuffisant ({rem_gb:.1f} Go restants, {cost_gb:.1f} Go requis)."
            else:
                exp_s = calc_expires(days, hours, minutes, 0)
                res_aid = int((res["admin_id"] if "admin_id" in res.keys() else 0) or 0)
                mtn_srv_r = None
                if include_mtn:
                    mtn_srv_r = query_one(
                        "SELECT * FROM servers WHERE enabled=TRUE AND COALESCE(vps_id,1)=%s AND LOWER(COALESCE(carrier,''))='mtn' "
                        "ORDER BY last_ok DESC, last_ms ASC, id ASC LIMIT 1",
                        (res_vps_id,),
                    )
                    if mtn_srv_r and mtn_srv_r["id"] == srv["id"]:
                        mtn_srv_r = None
                eff_car = "mtn" if carrier_mode == "mtn" else "orange"
                manual_relay_r = _validate_srv_relay(srv, f.get("relay_host") or "")
                relay_batch_r = {}
                vps_batch_r = {}
                first_code = first_tok = first_vless = first_mtn = None
                for idx in range(qty):
                    cur_srv_r, cur_bsrv_r = _pick_balanced_server_across_vps(npv_mode=npv_mode, carrier=eff_car, batch_counts=vps_batch_r)
                    cur_srv_r = cur_srv_r or srv
                    cur_bsrv_r = cur_bsrv_r or bsrv
                    cur_is_vless_r = ((cur_srv_r["protocol"] if "protocol" in cur_srv_r.keys() else "") or "").lower() == "vless"
                    picked_relay_r = (manual_relay_r if cur_srv_r["id"] == srv["id"] else "") or (pick_balanced_relay(cur_srv_r, relay_batch_r) if cur_is_vless_r else "")
                    code_i = gen_code9()
                    tok_i = secrets.token_urlsafe(16)
                    c_uuid_i = str(uuid.uuid4()) if npv_mode else ""
                    base_c = f"{cname} #{idx+1}" if (cname and qty > 1) else (cname or res["display_name"])
                    lbl_i = base_c
                    eff_car_i = "all" if mtn_srv_r else eff_car
                    eff_plan_i = (f"{plan_lbl} · Orange+MTN" if plan_lbl else "Orange + Bonus MTN") if mtn_srv_r else plan_lbl
                    b_id_i = mtn_srv_r["id"] if mtn_srv_r else (cur_bsrv_r["id"] if cur_bsrv_r else None)
                    b_nm_i = mtn_srv_r["name"] if mtn_srv_r else (cur_bsrv_r["name"] if cur_bsrv_r else "")
                    d_gb_r = 0.0
                    d_rst_r = ""
                    db().execute(
                        "INSERT INTO configs(hwid,server_id,server_name,backup_server_id,backup_server_name,created,expires,gb,daily_gb,daily_reset_day,plan_name,client,code9,max_users,quota_mode,carrier,client_uuid,relay_host,npv_id,admin_id,reseller_id,link_token) "
                        "VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                        (hwid_r, cur_srv_r["id"], cur_srv_r["name"], b_id_i, b_nm_i, now_sec(), exp_s, gb, d_gb_r, d_rst_r, eff_plan_i, lbl_i, code_i, nusers, qmode, eff_car_i, c_uuid_i, picked_relay_r, npv_id_r, res_aid, res["id"], tok_i),
                    )
                    created_r = query_one("SELECT id FROM configs WHERE code9=%s", (code_i,))
                    cid_new = created_r["id"] if created_r else 0
                    v_uri = build_npv_vless_uri(cur_srv_r, c_uuid_i, cid=cid_new, label=lbl_i or f"DevsVpn-NPV-{cid_new}", relay_host=picked_relay_r) if c_uuid_i else ""
                    if v_uri:
                        new_vless_list.append((lbl_i or f"NPV #{cid_new}", v_uri))
                    if idx == 0:
                        first_code, first_tok, first_vless, first_mtn = code_i, tok_i, v_uri or None, None
                if hwid_r:
                    device(hwid_r)
                if cost_gb > 0:
                    upd_cr = db().execute(
                        "UPDATE resellers SET used_gb=COALESCE(used_gb,0)+%s WHERE id=%s AND (COALESCE(credit_gb,0)-COALESCE(used_gb,0)) >= %s",
                        (cost_gb, res["id"], cost_gb - 1e-6),
                    )
                    if not upd_cr or getattr(upd_cr, "rowcount", 0) != 1:
                        db().rollback()
                        err = f"Crédit insuffisant ({rem_gb:.1f} Go restants, {cost_gb:.1f} Go requis)."
                if not err:
                    audit("Vente revendeur", res["username"], f"{qty}x {cname or first_code}{' [NPV]' if npv_mode else (' [Bonus MTN 1 Go · 0 Go débité]' if carrier_mode == 'mtn' else '')}{' · ' + hwid_r if hwid_r else ''} · {gb} Go · {days}j {hours}h {minutes}m")
                    db().commit()
                res = query_one("SELECT * FROM resellers WHERE id=%s", (res["id"],))
                new_code = first_code
                new_link = base_url() + "c/" + first_tok
                new_vless = first_vless
                new_mtn_code = first_mtn
                new_client = cname or res["display_name"]
                new_gb = gb
                new_days = f"{days}j" + (f" {hours}h" if hours else "") + (f" {minutes}m" if minutes else "")

    ok_msg = ok_msg or (request.args.get("msg") or "").strip()[:120]
    raw_rows = query_all("SELECT * FROM configs WHERE reseller_id=%s ORDER BY id DESC LIMIT 300", (res["id"],))
    srv_map_r = {s["id"]: s for s in query_all("SELECT * FROM servers")}
    now_t = int(time.time())
    orange_by_base = {}
    for rr in raw_rows:
        _cs = (rr["client"] or "").strip()
        if ((rr["carrier"] or "").strip().lower() != "mtn") and _cs.endswith(" · Orange"):
            orange_by_base.setdefault(_cs[:-9], []).append(ts_of(rr["created"]))
    rows = []
    for rr in raw_rows:
        rd = dict(rr)
        _is_mtn_cfg = ((rd.get("carrier") or "").strip().lower() == "mtn") and ((rd.get("plan_name") or "").strip().lower() == "bonus mtn 1 go")
        if _is_mtn_cfg:
            # Masquer les anciens doublons "Bonus MTN 1 Go" déjà inclus dans la config Orange+MTN associée
            continue
        if (rd.get("client") or "").endswith(" · Orange"):
            rd["client"] = rd["client"][:-9]
            if not (rd.get("plan_name") or "").strip():
                rd["plan_name"] = "Orange + Bonus MTN"
        cu = (rd.get("client_uuid") or "").strip()
        sobj = srv_map_r.get(rd.get("server_id"))
        rd["is_vless_srv"] = bool(sobj and ((sobj["protocol"] if "protocol" in sobj.keys() else "") or "").lower() == "vless")
        rd["npv_vless_uri"] = build_npv_vless_uri(sobj, cu, cid=rd["id"], label=rd.get("client") or f"DevsVpn-NPV-{rd['id']}", relay_host=rd.get("relay_host") or "") if (cu and sobj) else ""
        c_ts_r = ts_of(rd.get("created"))
        rd["cancel_rem_sec"] = 0
        _rd_qm = (rd.get("quota_mode") or "individual").strip().lower()
        _tot_gb_r = float(rd.get("gb") or 0) * (1 if _rd_qm == "common" else max(1, int(rd.get("max_users") or 1)))
        _used_b_r = int(rd.get("used") or 0)
        _ref_gb_r = round(_tot_gb_r, 2) if _used_b_r <= 5 * 1024 * 1024 else round(max(0.0, _tot_gb_r - (_used_b_r / (1024.0 ** 3))), 2)
        rd["refund_gb"] = 0.0 if _is_mtn_cfg else _ref_gb_r
        _exp_r = (rd.get("expires") or "").strip()
        rd["can_cancel_refund"] = bool(
            not _is_mtn_cfg
            and not rd.get("revoked")
            and (rd.get("state") or "") not in ("revoque", "srvdel", "expire")
            and (not _exp_r or _exp_r > now_sec())
            and rd["refund_gb"] >= 0.05
        )
        rows.append(rd)
    _ack_map_r = get_delivery_map([x["id"] for x in rows if x.get("hwid") and not x.get("client_uuid")])
    for _x in rows:
        _x["delivered_at"] = _ack_map_r.get(int(_x["id"]), "")
    active_cnt = paused_cnt = expired_cnt = revoked_cnt = online_cnt = 0
    total_clients_used = 0.0
    low_clients = []
    # 7-day sales chart strictly scoped to this reseller's configs (Cameroon WAT date)
    day_keys = [(datetime.now(tz=TZ_CMR) - timedelta(days=i)).strftime("%Y-%m-%d") for i in range(6, -1, -1)]
    day_sales_gb = {k: 0.0 for k in day_keys}
    day_sales_cnt = {k: 0 for k in day_keys}
    for r in rows:
        st = cstatus(r)
        if st == "actif":
            active_cnt += 1
        elif st == "pause":
            paused_cnt += 1
        elif st == "expire":
            expired_cnt += 1
        elif st in ("revoque", "srvdel"):
            revoked_cnt += 1
        if int(r["online_ts"] or 0) >= now_t - 180 and st == "actif":
            online_cnt += 1
        used_b = float(r["used"] or 0)
        gb_v = float(r["gb"] or 0)
        total_clients_used += used_b
        if st == "actif" and gb_v > 0:
            left_pct = max(0.0, 100.0 * (gb_v * 1073741824.0 - used_b) / (gb_v * 1073741824.0))
            if left_pct < 10.0:
                low_clients.append({"name": r["client"] or r["code9"] or "Client", "pct": round(left_pct, 1)})
        c_day = to_cmr(r["created"])[:10]
        if c_day in day_sales_gb and st not in ("revoque", "srvdel") and ((r.get("carrier") or "").strip().lower() != "mtn"):
            cost_row = gb_v * int(r["max_users"] or 1) if (r["quota_mode"] or "common") == "individual" else gb_v
            day_sales_gb[c_day] += cost_row
            day_sales_cnt[c_day] += 1

    low_clients.sort(key=lambda x: x["pct"])
    low_clients = low_clients[:4]
    daily_sales = [{"label": k[5:], "gb": round(day_sales_gb[k], 1), "cnt": day_sales_cnt[k]} for k in day_keys]
    top_clients = sorted(
        [{"name": (r["client"] or r["code9"] or "Client")[:18], "bytes": int(r["used"] or 0)} for r in rows if int(r["used"] or 0) > 0],
        key=lambda x: x["bytes"], reverse=True,
    )[:6]

    credit_gb = float(res["credit_gb"] or 0)
    used_gb = float(res["used_gb"] or 0)
    rem_gb = max(0.0, credit_gb - used_gb)
    pct_credit_used = min(100.0, (used_gb / credit_gb * 100.0)) if credit_gb > 0 else 0.0
    pct_credit = max(0.0, 100.0 - pct_credit_used)
    max_codes = max(1, int(res["max_codes"] or 100))
    pct_codes = min(100.0, (active_cnt / max_codes * 100.0))
    pct_online = min(100.0, (online_cnt / active_cnt * 100.0)) if active_cnt > 0 else 0.0
    used_clients_gb = total_clients_used / 1073741824.0
    pct_real_used = min(100.0, (used_clients_gb / used_gb * 100.0)) if used_gb > 0 else 0.0
    plans_r = query_all("SELECT id, name, price, gb, duration_days, duration_hours, duration_minutes FROM plans WHERE enabled=TRUE AND gb > 0 ORDER BY id ASC")
    return render_template(
        "reseller_portal.html",
        res=res, rows=rows, plans=plans_r, rem_gb=rem_gb, credit_gb=credit_gb, used_gb=used_gb,
        pct_credit=pct_credit, pct_credit_used=pct_credit_used, pct_codes=pct_codes,
        pct_online=pct_online, pct_real_used=pct_real_used, used_clients_gb=used_clients_gb,
        active_cnt=active_cnt, paused_cnt=paused_cnt, expired_cnt=expired_cnt,
        revoked_cnt=revoked_cnt, online_cnt=online_cnt,
        total_clients_used=total_clients_used,
        daily_sales=daily_sales, top_clients=top_clients, low_clients=low_clients,
        err=err, ok_msg=ok_msg, new_code=new_code, new_link=new_link, new_vless=new_vless, new_vless_list=new_vless_list, new_mtn_code=new_mtn_code,
        new_client=new_client, new_gb=new_gb, new_days=new_days, base=base_url(),
    )


# ---------------------------------------------------------------------------
# Gestion Multi-Admins (Super Admin uniquement)
# ---------------------------------------------------------------------------
@app.route("/admins", methods=["GET", "POST"])
@superadmin
def admins_mgmt():
    err = _ensure_admins_table() or ""
    rows = []
    edit_adm = None
    if not err:
        try:
            if request.method == "POST":
                if not verify_csrf():
                    return "CSRF invalide", 403
                f = request.form
                if f.get("del"):
                    aid = parse_int(f["del"], 0)
                    _ensure_config_admin_col()
                    db().execute(
                        "UPDATE configs SET state='admin_off', revoked=TRUE, rev=COALESCE(rev,1)+1, online_ts=0 "
                        "WHERE admin_id=%s OR reseller_id IN (SELECT id FROM resellers WHERE admin_id=%s)",
                        (aid, aid),
                    )
                    db().execute("UPDATE resellers SET enabled=FALSE WHERE admin_id=%s", (aid,))
                    db().execute("DELETE FROM admin_servers WHERE admin_id=%s", (aid,))
                    db().execute("DELETE FROM admins WHERE id=%s", (aid,))
                    audit("Admin supprimé", f"ID {aid}", "Configs associées désactivées")
                    db().commit()
                    return redirect(url_for("admins_mgmt"))
                if f.get("tog"):
                    aid = parse_int(f["tog"], 0)
                    _ensure_config_admin_col()
                    db().execute("UPDATE admins SET enabled=NOT enabled WHERE id=%s", (aid,))
                    row_a = query_one("SELECT enabled, username FROM admins WHERE id=%s", (aid,))
                    if row_a and not row_a["enabled"]:
                        cur_upd = db().execute(
                            "UPDATE configs SET state='admin_off', rev=COALESCE(rev,1)+1, online_ts=0 "
                            "WHERE (admin_id=%s OR reseller_id IN (SELECT id FROM resellers WHERE admin_id=%s)) "
                            "AND revoked=FALSE AND state='actif'",
                            (aid, aid),
                        )
                        n_aff = getattr(cur_upd, "rowcount", 0) or 0
                        audit("Admin désactivé", row_a["username"], f"{n_aff} config(s) désactivée(s) auto")
                    elif row_a and row_a["enabled"]:
                        cur_upd = db().execute(
                            "UPDATE configs SET state='actif', rev=COALESCE(rev,1)+1 "
                            "WHERE (admin_id=%s OR reseller_id IN (SELECT id FROM resellers WHERE admin_id=%s)) "
                            "AND revoked=FALSE AND state='admin_off'",
                            (aid, aid),
                        )
                        n_aff = getattr(cur_upd, "rowcount", 0) or 0
                        audit("Admin réactivé", row_a["username"], f"{n_aff} config(s) réactivée(s) auto")
                    else:
                        audit("Admin statut modifié", f"ID {aid}")
                    db().commit()
                    return redirect(url_for("admins_mgmt"))
                if f.get("aid"):
                    aid = parse_int(f["aid"], 0)
                    dname = (f.get("display_name") or "").strip()[:60]
                    note = (f.get("note") or "").strip()[:160]
                    pw = (f.get("password") or "").strip()
                    a_cat = "B" if (f.get("admin_cat") or "A").strip().upper() == "B" else "A"
                    a_qgb = max(0.0, parse_float(f.get("quota_gb"), 0.0)) if a_cat == "B" else 0.0
                    if pw:
                        db().execute(
                            "UPDATE admins SET display_name=%s, note=%s, admin_cat=%s, quota_gb=%s, password_hash=%s WHERE id=%s",
                            (dname, note, a_cat, a_qgb, _hash_pw(pw), aid),
                        )
                    else:
                        db().execute(
                            "UPDATE admins SET display_name=%s, note=%s, admin_cat=%s, quota_gb=%s WHERE id=%s",
                            (dname, note, a_cat, a_qgb, aid),
                        )
                    db().execute("DELETE FROM admin_servers WHERE admin_id=%s", (aid,))
                    for s_id in [parse_int(x, 0) for x in f.getlist("allowed_sids")]:
                        if s_id > 0:
                            db().execute("INSERT INTO admin_servers(admin_id, server_id) VALUES(%s,%s) ON CONFLICT DO NOTHING", (aid, s_id))
                    audit("Admin modifié", f"ID {aid}", f"{dname} · Cat.{a_cat}" + (f" ({a_qgb:g} Go)" if a_cat == "B" else ""))
                    db().commit()
                    return redirect(url_for("admins_mgmt"))
                uname = re.sub(r"[^a-zA-Z0-9_.\-]", "", (f.get("username") or "").strip().lower())[:40]
                pw = (f.get("password") or "").strip()
                dname = (f.get("display_name") or uname).strip()[:60]
                note = (f.get("note") or "").strip()[:160]
                a_cat = "B" if (f.get("admin_cat") or "A").strip().upper() == "B" else "A"
                a_qgb = max(0.0, parse_float(f.get("quota_gb"), 0.0)) if a_cat == "B" else 0.0
                if len(uname) < 3 or len(pw) < 4:
                    err = "Identifiant (min 3 car.) et mot de passe (min 4 car.) requis."
                elif uname == ADMIN_USER.lower() or query_one("SELECT 1 FROM admins WHERE username=%s", (uname,)):
                    err = "Cet identifiant administrateur existe déjà."
                else:
                    cur_vid_a = parse_int(f.get("vps_id"), current_vps_id())
                    if cur_vid_a not in (1, 2, 3):
                        cur_vid_a = current_vps_id()
                    db().execute(
                        "INSERT INTO admins(username,password_hash,display_name,enabled,note,admin_cat,quota_gb,used_gb,vps_id,last_login,created) VALUES(%s,%s,%s,TRUE,%s,%s,%s,0,%s,'',%s)",
                        (uname, _hash_pw(pw), dname, note, a_cat, a_qgb, cur_vid_a, now()),
                    )
                    new_row = query_one("SELECT id FROM admins WHERE username=%s", (uname,))
                    if new_row:
                        picked_sids = [parse_int(x, 0) for x in f.getlist("allowed_sids") if parse_int(x, 0) > 0]
                        if a_cat == "B":
                            # Class B admin: strictly confined to their single assigned VPS
                            vps_sids = [int(x["id"]) for x in query_all("SELECT id FROM servers WHERE COALESCE(vps_id,1)=%s AND enabled=TRUE", (cur_vid_a,))]
                            picked_sids = [sid for sid in picked_sids if sid in vps_sids] or vps_sids
                        for s_id in picked_sids:
                            db().execute("INSERT INTO admin_servers(admin_id, server_id) VALUES(%s,%s) ON CONFLICT DO NOTHING", (new_row["id"], s_id))
                    audit("Admin créé", uname, f"{dname} · Cat.{a_cat}" + (f" ({a_qgb:g} Go)" if a_cat == "B" else "") + f" · VPS #{cur_vid_a}")
                    db().commit()
                    return redirect(url_for("admins_mgmt"))
            rows = query_all("SELECT * FROM admins WHERE COALESCE(vps_id, 1)=%s ORDER BY id DESC", (current_vps_id(),))
            edit_id = parse_int(request.args.get("edit"), 0)
            edit_adm = query_one("SELECT * FROM admins WHERE id=%s", (edit_id,)) if edit_id else None
        except Exception as ex:
            try:
                db().rollback()
            except Exception:
                pass
            err = f"Erreur base de données : {type(ex).__name__}: {ex}"
    global_srvs = []
    srv_counts = {}
    cfg_counts = {}
    edit_allowed = set()
    try:
        _ensure_config_admin_col()
        global_srvs = query_all("SELECT id, name, country, protocol, COALESCE(vps_id,1) AS vps_id FROM servers WHERE COALESCE(admin_id,0)=0 ORDER BY COALESCE(vps_id,1) ASC, id ASC")
        for x in query_all("SELECT admin_id, COUNT(*) AS c FROM admin_servers GROUP BY admin_id"):
            srv_counts[int(x["admin_id"])] = int(x["c"])
        for x in query_all(
            "SELECT COALESCE(NULLIF(c.admin_id,0), r.admin_id, 0) AS owner_aid, COUNT(*) AS c "
            "FROM configs c LEFT JOIN resellers r ON r.id = c.reseller_id "
            "WHERE COALESCE(NULLIF(c.admin_id,0), r.admin_id, 0) > 0 "
            "GROUP BY COALESCE(NULLIF(c.admin_id,0), r.admin_id, 0)"
        ):
            cfg_counts[int(x["owner_aid"])] = int(x["c"])
        if edit_adm:
            edit_allowed = allowed_server_ids_for_admin(edit_adm["id"])
    except Exception:
        try:
            db().rollback()
        except Exception:
            pass
    return render_template(
        "admins.html",
        rows=rows, err=err, e=edit_adm, login_url=base_url() + "login",
        global_srvs=global_srvs, srv_counts=srv_counts, cfg_counts=cfg_counts, edit_allowed=edit_allowed,
    )


@app.post("/admins/view/<int:aid>")
@superadmin
def admins_view(aid):
    if not verify_csrf():
        return "CSRF invalide", 403
    _ensure_admins_table()
    r = query_one("SELECT * FROM admins WHERE id=%s", (aid,))
    if not r:
        return redirect(url_for("admins_mgmt"))
    session["impersonated_by"] = ADMIN_USER
    session["a_role"] = "admin"
    session["a_id"] = r["id"]
    session["a_user"] = r["username"]
    session["a_name"] = r["display_name"] or r["username"]
    audit("Inspection admin", r["username"], f"par {ADMIN_USER}")
    db().commit()
    return redirect(url_for("home"))


@app.post("/admins/exit-view")
@admin
def admins_exit_view():
    if not verify_csrf():
        return "CSRF invalide", 403
    if session.get("impersonated_by"):
        session["a_role"] = "super"
        session["a_id"] = 0
        session["a_user"] = ADMIN_USER
        session["a_name"] = ADMIN_USER
        session.pop("impersonated_by", None)
    return redirect(url_for("admins_mgmt"))


# ---------------------------------------------------------------------------
# Commandes & Paiements Mobile Money (Orange Money / MTN MoMo)
# ---------------------------------------------------------------------------
def _get_referral_bonus_gb():
    try:
        val = float(str(get_setting("referral_bonus_gb", "1") or "1").replace(",", "."))
        return max(0.1, min(500.0, round(val, 2)))
    except Exception:
        return 1.0


def _grant_referral_bonus(buyer_hwid, order_id, plan_name=""):
    buyer = query_one("SELECT hwid, referred_by FROM devices WHERE hwid=%s", (buyer_hwid,))
    ref_hwid = ((buyer["referred_by"] if buyer else "") or "").strip().upper()
    if not ref_hwid or ref_hwid == buyer_hwid:
        return None
    ref_dev = query_one("SELECT * FROM devices WHERE hwid=%s", (ref_hwid,))
    if not ref_dev:
        return None
    bonus_gb = _get_referral_bonus_gb()
    bonus_bytes = int(bonus_gb * 1024**3)
    db().execute(
        'UPDATE devices SET total = total + %s, "left" = "left" + %s WHERE hwid=%s',
        (bonus_bytes, bonus_bytes, ref_hwid),
    )
    active_cfg = query_one(
        "SELECT * FROM configs WHERE hwid=%s AND revoked=FALSE AND state='actif' "
        "AND is_broadcast=FALSE AND gb > 0 AND (expires IS NULL OR expires='' OR expires > %s) "
        "ORDER BY id DESC LIMIT 1",
        (ref_hwid, now_sec()),
    )
    if active_cfg:
        db().execute(
            "UPDATE configs SET gb = gb + %s, rev = COALESCE(rev, 1) + 1 WHERE id=%s",
            (bonus_gb, active_cfg["id"]),
        )
    else:
        srv, _ = _pick_balanced_server_across_vps(npv_mode=False, carrier="orange")
        if srv:
            bal_r_ref = pick_balanced_relay(srv)
            db().execute(
                "INSERT INTO configs(hwid,server_id,server_name,backup_server_id,backup_server_name,created,expires,gb,down_mbps,up_mbps,plan_name,client,code9,max_users,quota_mode,is_broadcast,carrier,relay_host,admin_id,link_token) "
                "VALUES(%s,%s,%s,NULL,'',%s,%s,%s,0,0,%s,%s,%s,1,'individual',FALSE,'orange',%s,%s,%s)",
                (
                    ref_hwid,
                    srv["id"],
                    srv["name"],
                    now_sec(),
                    calc_expires(30, 0, 0, 0),
                    bonus_gb,
                    f"Bonus Parrainage (+{bonus_gb:g} Go)",
                    "🎁 Bonus Parrainage",
                    gen_code9(),
                    bal_r_ref,
                    current_admin_id(),
                    secrets.token_urlsafe(16),
                ),
            )
    db().execute(
        "UPDATE devices SET device_message=%s WHERE hwid=%s",
        (
            f"🎁 Bonus Parrainage ! Votre filleul a validé son forfait ({plan_name or 'Forfait'}) : +{bonus_gb:g} Go de connexion ajoutés !",
            ref_hwid,
        ),
    )
    audit("Bonus parrainage", ref_hwid, f"+{bonus_gb:g} Go (filleul {buyer_hwid}, commande #{order_id})")
    return (ref_hwid, ref_dev["promo"], bonus_gb)


def get_payment_settings():
    return {
        "om_number": get_setting("om_number", ""),
        "om_name": get_setting("om_name", ""),
        "momo_number": get_setting("momo_number", ""),
        "momo_name": get_setting("momo_name", ""),
        "instructions": get_setting(
            "payment_instructions",
            "Effectuez le transfert du montant exact sur le numéro affiché, puis envoyez la capture d'écran de confirmation.",
        ),
        "referral_bonus_gb": f"{_get_referral_bonus_gb():g}",
    }


def _get_referrals_for_hwid(hwid):
    hw = (hwid or "").strip().upper()
    out = []
    seen = set()
    # 1. Devices referred_by hw
    for r in query_all(
        "SELECT d.hwid, d.note, d.created, "
        "(SELECT COUNT(*) FROM orders o WHERE o.hwid=d.hwid AND o.status='approved') AS paid_cnt "
        "FROM devices d WHERE d.referred_by=%s ORDER BY d.created DESC LIMIT 100",
        (hw,),
    ):
        rhw = (r["hwid"] or "").strip().upper()
        if not rhw or rhw in seen:
            continue
        seen.add(rhw)
        out.append({
            "name": (r["note"] or "").strip() or (rhw[:4] + "••••" + rhw[-4:]),
            "hwid_short": rhw[:4] + "…" + rhw[-4:],
            "created": r["created"] or "",
            "paid": int(r["paid_cnt"] or 0) > 0,
            "bonus_mb": 250,
        })
    # 2. User accounts referred_by_id = my account id (even before Android login!)
    try:
        my_acc = query_one("SELECT id FROM user_accounts WHERE android_hwid=%s LIMIT 1", (hw,))
        if my_acc:
            for a in query_all(
                "SELECT full_name, phone, android_hwid, created FROM user_accounts WHERE referred_by_id=%s ORDER BY id DESC LIMIT 100",
                (int(my_acc["id"]),),
            ):
                ahw = (a["android_hwid"] or "").strip().upper()
                if ahw and ahw in seen:
                    continue
                key = ahw or ("tel:" + (a["phone"] or ""))
                if key in seen:
                    continue
                seen.add(key)
                paid_flag = False
                if ahw:
                    pc = query_one("SELECT COUNT(*) AS c FROM orders WHERE hwid=%s AND status='approved'", (ahw,))
                    paid_flag = int((pc["c"] if pc else 0) or 0) > 0
                out.append({
                    "name": (a["full_name"] or "").strip() or "Filleul",
                    "hwid_short": (ahw[:4] + "…" + ahw[-4:]) if ahw else "Inscrit",
                    "created": a["created"] or "",
                    "paid": paid_flag,
                    "bonus_mb": 250,
                })
    except Exception:
        pass
    return out


@app.get("/api/referral/status")
def api_referral_status():
    hwid = (request.args.get("hwid") or "").strip().upper()
    if not HWID_RE.match(hwid):
        return jsonify(ok=False, error="HWID invalide"), 400
    d = device(hwid)
    ref_hwid = (d["referred_by"] or "").strip().upper()
    ref_promo = ""
    if ref_hwid:
        rd = query_one("SELECT promo FROM devices WHERE hwid=%s", (ref_hwid,))
        ref_promo = (rd["promo"] if rd else "") or ""
    referrals = _get_referrals_for_hwid(hwid)
    refs_cnt = len(referrals)
    paid_cnt = sum(1 for x in referrals if x["paid"])
    per_ref_mb = 250
    total_ref_mb = refs_cnt * per_ref_mb
    bonus_gb = _get_referral_bonus_gb()
    base_url = (get_setting("referral_site_url", "") or "").strip()
    if not base_url:
        base_url = request.url_root.rstrip("/") + "/telecharger"
    sep = "&" if "?" in base_url else "?"
    invite_url = f"{base_url}{sep}ref={d['promo']}"

    bcfg = query_one(
        "SELECT id, gb, used, expires, state FROM configs "
        "WHERE hwid=%s AND revoked=FALSE AND plan_name LIKE 'Bonus Parrainage%%' ORDER BY id DESC LIMIT 1",
        (hwid,),
    )
    bcfg_info = None
    if bcfg:
        bcfg_info = {
            "cid": int(bcfg["id"]),
            "gb": round(float(bcfg["gb"] or 0), 3),
            "mb": int(round(float(bcfg["gb"] or 0) * 1024)),
            "used_mb": int(round(int(bcfg["used"] or 0) / (1024 * 1024))),
            "expires": bcfg["expires"] or "",
            "state": cstatus(bcfg),
        }

    return jsonify(
        ok=True,
        hwid=hwid,
        promo=d["promo"],
        invite_url=invite_url,
        referred_by=ref_hwid,
        referred_by_promo=ref_promo,
        bonus_gb=bonus_gb,
        per_referral_mb=per_ref_mb,
        referrals_count=refs_cnt,
        paid_referrals_count=paid_cnt,
        total_referral_mb=total_ref_mb,
        total_bonus_gb=round((total_ref_mb / 1024.0) + (paid_cnt * bonus_gb), 2),
        referrals=referrals,
        bonus_config=bcfg_info,
    )


@app.post("/api/referral/claim-bonus")
def api_referral_claim_bonus():
    j = request.get_json(silent=True) or {}
    hwid = (j.get("hwid") or "").strip().upper()
    if not HWID_RE.match(hwid):
        return jsonify(ok=False, error="HWID invalide"), 400
    if limited("refclaim:" + hwid, 10):
        return jsonify(ok=False, error="Trop de demandes, patientez une minute."), 429
    device(hwid)
    referrals = _get_referrals_for_hwid(hwid)
    refs_cnt = len(referrals)
    if refs_cnt <= 0:
        return jsonify(ok=False, error="Invitez au moins 1 filleul pour activer votre Config Bonus (+250 Mo par filleul)."), 400

    earned_mb = refs_cnt * 250
    earned_gb = round(earned_mb / 1024.0, 3)
    exp_s = calc_expires(30, 0, 0, 0)

    bcfg = query_one(
        "SELECT * FROM configs WHERE hwid=%s AND revoked=FALSE AND plan_name LIKE 'Bonus Parrainage%%' ORDER BY id DESC LIMIT 1",
        (hwid,),
    )
    if bcfg:
        cur_gb = float(bcfg["gb"] or 0)
        new_gb = max(cur_gb, earned_gb)
        if new_gb > cur_gb:
            db().execute(
                "UPDATE configs SET gb=%s, expires=%s, state='actif', plan_name=%s, rev=COALESCE(rev,1)+1 WHERE id=%s",
                (new_gb, exp_s, f"Bonus Parrainage ({int(round(new_gb * 1024))} Mo)", bcfg["id"]),
            )
            msg = f"Config Bonus mise à jour : {int(round(new_gb * 1024))} Mo ({refs_cnt} filleul{'s' if refs_cnt > 1 else ''}) !"
        else:
            msg = f"Config Bonus déjà à jour : {int(round(cur_gb * 1024))} Mo ({refs_cnt} filleul{'s' if refs_cnt > 1 else ''})."
        cid_out = int(bcfg["id"])
    else:
        srv, _ = _pick_balanced_server_across_vps(npv_mode=False, carrier="orange")
        if not srv:
            return jsonify(ok=False, error="Aucun serveur actif disponible pour le moment."), 503
        code_i = gen_code9()
        bal_r_b = pick_balanced_relay(srv)
        db().execute(
            "INSERT INTO configs(hwid,server_id,server_name,backup_server_id,backup_server_name,created,expires,gb,down_mbps,up_mbps,plan_name,client,code9,max_users,quota_mode,is_broadcast,carrier,relay_host,admin_id,link_token) "
            "VALUES(%s,%s,%s,NULL,'',%s,%s,%s,0,0,%s,%s,%s,1,'individual',FALSE,'orange',%s,0,%s)",
            (hwid, srv["id"], srv["name"], now_sec(), exp_s, earned_gb, f"Bonus Parrainage ({earned_mb} Mo)", "🎁 Bonus Parrainage", code_i, bal_r_b, secrets.token_urlsafe(16)),
        )
        row_new = query_one("SELECT id FROM configs WHERE code9=%s", (code_i,))
        cid_out = int(row_new["id"]) if row_new else 0
        msg = f"Config Bonus Parrainage activée ({earned_mb} Mo pour {refs_cnt} filleul{'s' if refs_cnt > 1 else ''}) !"

    audit("Activation Config Bonus", hwid, f"{refs_cnt} filleul(s) -> {earned_mb} Mo (cid #{cid_out})")
    db().commit()
    return jsonify(ok=True, config_id=cid_out, total_mb=earned_mb, bonus_gb=earned_gb, referrals_count=refs_cnt, message=msg)


@app.post("/api/referral/apply")
def api_referral_apply():
    j = request.get_json(silent=True) or {}
    hwid = (j.get("hwid") or "").strip().upper()
    if not HWID_RE.match(hwid):
        return jsonify(ok=False, error="HWID invalide"), 400
    if limited("ref:" + hwid, 15):
        return jsonify(ok=False, error="Trop de tentatives, patientez une minute."), 429
    promo = re.sub(r"[^A-Z0-9]", "", (j.get("promo") or "").strip().upper())
    if not promo or len(promo) < 3:
        return jsonify(ok=False, error="Veuillez saisir un code promo parrain valide."), 400
    d = device(hwid)
    if (d["referred_by"] or "").strip():
        return jsonify(ok=False, error="Vous avez déjà un code parrain enregistré sur cet appareil."), 400
    ref = query_one("SELECT hwid, promo FROM devices WHERE UPPER(promo)=%s LIMIT 1", (promo,))
    if not ref:
        return jsonify(ok=False, error="Code promo parrain introuvable. Vérifiez l'orthographe."), 404
    if ref["hwid"] == hwid:
        return jsonify(ok=False, error="Vous ne pouvez pas utiliser votre propre code promo."), 400
    db().execute("UPDATE devices SET referred_by=%s WHERE hwid=%s", (ref["hwid"], hwid))
    audit("Parrainage validé", hwid, f"Parrain {ref['hwid']} (code {ref['promo']})")
    db().commit()
    bonus_gb = _get_referral_bonus_gb()
    return jsonify(
        ok=True,
        referred_by_promo=ref["promo"],
        bonus_gb=bonus_gb,
        message=f"Code parrain {ref['promo']} validé ! Dès votre paiement, votre parrain recevra +{bonus_gb:g} Go de connexion.",
    )


@app.post("/api/reseller-apply")
def api_reseller_apply():
    j = request.get_json(silent=True) or {}
    hwid = (j.get("hwid") or "").strip().upper()
    if limited("resreq:" + (hwid or ip()), 5):
        return jsonify(ok=False, error="Trop de demandes, patientez une minute."), 429
    name = (j.get("name") or "").strip()[:80]
    whatsapp = (j.get("whatsapp") or "").strip()[:40]
    city = (j.get("city") or "").strip()[:60]
    note = (j.get("note") or "").strip()[:240]
    if len(name) < 2 or len(whatsapp) < 6:
        return jsonify(ok=False, error="Indiquez votre nom et votre numéro WhatsApp."), 400
    try:
        db().execute(
            "INSERT INTO reseller_requests(hwid,name,whatsapp,city,note,status,created) VALUES(%s,%s,%s,%s,%s,'pending',%s)",
            (hwid, name, whatsapp, city, note, now()),
        )
        audit("Demande revendeur", name, f"WA={whatsapp} · Ville={city} · HWID={hwid}")
        db().commit()
    except Exception as e:
        return jsonify(ok=False, error=f"Erreur serveur : {e}"), 500
    return jsonify(ok=True, message="Demande envoyée ! L'équipe Devs-Vpn vous contactera rapidement sur WhatsApp.")


@app.get("/api/speedtest")
def api_speedtest():
    kb = parse_int(request.args.get("kb"), 1024, 64, 3072)
    payload = b"D" * (kb * 1024)
    return payload, 200, {
        "Content-Type": "application/octet-stream",
        "Cache-Control": "no-store, no-cache, must-revalidate",
        "Access-Control-Allow-Origin": "*",
        "Content-Length": str(len(payload)),
    }


# ---------------------------------------------------------------------------
# Comptes Utilisateurs (Inscription site -> Code d'accès Android -> HWID fixe -> Lien PC -> Mon Espace)
# ---------------------------------------------------------------------------
def _cors_json(payload, status=200):
    resp = jsonify(payload)
    resp.status_code = status
    resp.headers["Access-Control-Allow-Origin"] = "*"
    resp.headers["Access-Control-Allow-Headers"] = "Content-Type"
    resp.headers["Access-Control-Allow-Methods"] = "GET,POST,OPTIONS"
    return resp


def _gen_access_code():
    for _ in range(20):
        c = "DV-" + "".join(secrets.choice(CODE_ALPHA) for _ in range(4)) + "-" + "".join(secrets.choice(CODE_ALPHA) for _ in range(4))
        if not query_one("SELECT 1 FROM user_accounts WHERE access_code=%s", (c,)):
            return c
    return "DV-" + secrets.token_hex(4).upper()


def _gen_promo_code():
    for _ in range(30):
        p = "".join(secrets.choice(CODE_ALPHA) for _ in range(5))
        if not query_one("SELECT 1 FROM user_accounts WHERE promo_code=%s", (p,)) and not query_one("SELECT 1 FROM devices WHERE UPPER(promo)=%s", (p,)):
            return p
    return secrets.token_hex(3).upper()[:5]


def _invite_url_for(promo):
    base_url_s = (get_setting("referral_site_url", "") or "https://vpn.devs-dylan.site:8443/").strip()
    sep = "&" if "?" in base_url_s else "?"
    return f"{base_url_s}{sep}ref={promo}"


@app.route("/api/account/register", methods=["POST", "OPTIONS"])
def api_account_register():
    if request.method == "OPTIONS":
        return _cors_json({"ok": True}, 200)
    j = request.get_json(silent=True) or {}
    if limited("accreg:" + ip(), 12):
        return _cors_json({"ok": False, "error": "Trop de tentatives, patientez une minute."}, 429)
    full_name = (j.get("full_name") or "").strip()[:80]
    phone_raw = (j.get("phone") or "").strip()
    phone = re.sub(r"[^0-9]", "", phone_raw)[:20]
    ref_promo = re.sub(r"[^A-Z0-9]", "", (j.get("ref_promo") or "").strip().upper())[:12]
    if len(full_name) < 2 or len(phone) < 8:
        return _cors_json({"ok": False, "error": "Indiquez votre nom complet et votre numéro WhatsApp (min 8 chiffres)."}, 400)

    existing = query_one("SELECT id FROM user_accounts WHERE phone=%s", (phone,))
    if existing:
        return _cors_json({
            "ok": False,
            "existing": True,
            "error": "Ce numéro WhatsApp est déjà inscrit. Contactez le support Devs-Vpn si vous avez perdu votre code d'accès.",
        }, 409)

    ref_id = 0
    if ref_promo:
        ra = query_one("SELECT id FROM user_accounts WHERE UPPER(promo_code)=%s LIMIT 1", (ref_promo,))
        if ra:
            ref_id = int(ra["id"])

    acode = _gen_access_code()
    pcode = _gen_promo_code()
    db().execute(
        "INSERT INTO user_accounts(full_name,phone,access_code,android_hwid,linked_pc_hwid,promo_code,referred_by_id,created) "
        "VALUES(%s,%s,%s,'','',%s,%s,%s)",
        (full_name, phone, acode, pcode, ref_id, now()),
    )
    audit("Compte inscrit", full_name, f"Tel={phone} · Code={acode} · Promo={pcode}" + (f" · Parrain={ref_promo}" if ref_promo else ""))
    db().commit()
    return _cors_json({
        "ok": True,
        "existing": False,
        "full_name": full_name,
        "access_code": acode,
        "promo_code": pcode,
        "invite_url": _invite_url_for(pcode),
        "message": "Inscription réussie ! Saisissez ce code dans l'application Android pour vous connecter.",
    })


@app.route("/api/account/new-code", methods=["POST", "OPTIONS"])
def api_account_new_code():
    """Permet à un utilisateur déjà inscrit d'obtenir un nouveau compte + code depuis le site."""
    if request.method == "OPTIONS":
        return _cors_json({"ok": True}, 200)
    j = request.get_json(silent=True) or {}
    if limited("accnew:" + ip(), 6):
        return _cors_json({"ok": False, "error": "Trop de tentatives, patientez une minute."}, 429)
    phone_raw = (j.get("phone") or "").strip()
    phone = re.sub(r"[^0-9]", "", phone_raw)[:20]
    if len(phone) < 8:
        return _cors_json({"ok": False, "error": "Indiquez le numéro WhatsApp utilisé lors de votre inscription (min 8 chiffres)."}, 400)
    orig = query_one("SELECT id, full_name, phone FROM user_accounts WHERE phone=%s ORDER BY id ASC LIMIT 1", (phone,))
    if not orig:
        return _cors_json({
            "ok": False,
            "error": "Aucun compte trouvé avec ce numéro WhatsApp. Utilisez l'onglet Inscription pour créer votre premier compte.",
        }, 404)
    cnt_r = query_one("SELECT COUNT(*) AS c FROM user_accounts WHERE phone=%s OR phone LIKE %s", (phone, phone + "#%"))
    n_existing = int(cnt_r["c"] or 1) if cnt_r else 1
    if n_existing >= 5:
        return _cors_json({
            "ok": False,
            "error": "Limite maximale de nouveaux codes atteinte pour ce numéro (5). Contactez le support Devs-Vpn.",
        }, 429)
    acode = _gen_access_code()
    pcode = _gen_promo_code()
    new_phone_key = f"{phone}#{n_existing + 1}"
    full_name = (orig["full_name"] or "Client").strip()[:80]
    db().execute(
        "INSERT INTO user_accounts(full_name,phone,access_code,android_hwid,linked_pc_hwid,promo_code,referred_by_id,created) "
        "VALUES(%s,%s,%s,'','',%s,0,%s)",
        (full_name, new_phone_key, acode, pcode, now()),
    )
    new_acc = query_one("SELECT id FROM user_accounts WHERE access_code=%s", (acode,))
    new_aid = int(new_acc["id"]) if new_acc else int(orig["id"])
    db().execute(
        "INSERT INTO support_requests(hwid,account_id,sender_name,target_type,target_id,target_name,req_type,config_id,message,status,created) "
        "VALUES('',%s,%s,'admin',0,'Support','new_code',0,%s,'open',%s)",
        (new_aid, full_name, f"Nouveau compte généré depuis le site (tel: {phone}) → Code: {acode}", now()),
    )
    audit("Nouveau code site", full_name, f"Tel={phone} -> {new_phone_key} · Code={acode}")
    db().commit()
    return _cors_json({
        "ok": True,
        "full_name": full_name,
        "access_code": acode,
        "promo_code": pcode,
        "invite_url": _invite_url_for(pcode),
        "message": "Nouveau compte créé ! Saisissez ce nouveau code dans l'application Android.",
    })


@app.route("/user-requests", methods=["GET", "POST"])
@superadmin
def user_requests():
    msg = err = ""
    if request.method == "POST":
        if not verify_csrf():
            return "CSRF invalide", 403
        f = request.form
        if f.get("resolve"):
            rid = parse_int(f["resolve"], 0)
            db().execute("UPDATE support_requests SET status='resolved' WHERE id=%s", (rid,))
            audit("Requête traitée", f"ID {rid}")
            db().commit()
            return redirect(url_for("user_requests", msg="Requête marquée comme traitée."))
        if f.get("del"):
            rid = parse_int(f["del"], 0)
            db().execute("DELETE FROM support_requests WHERE id=%s", (rid,))
            audit("Requête supprimée", f"ID {rid}")
            db().commit()
            return redirect(url_for("user_requests", msg="Requête supprimée."))
        if f.get("regen_acc"):
            acc_id = parse_int(f["regen_acc"], 0)
            acc = query_one("SELECT id, full_name, phone FROM user_accounts WHERE id=%s", (acc_id,))
            if acc:
                new_c = _gen_access_code()
                db().execute("UPDATE user_accounts SET access_code=%s WHERE id=%s", (new_c, acc_id))
                audit("Code compte régénéré", acc["full_name"] or f"ID {acc_id}", f"Tel={acc['phone']} · Nouveau={new_c}")
                db().commit()
                return redirect(url_for("user_requests", q=(acc["phone"] or "").split("#")[0], msg=f"Nouveau code généré : {new_c}"))
    q = (request.args.get("q") or "").strip()[:60]
    msg = msg or (request.args.get("msg") or "").strip()[:160]
    reqs = query_all("SELECT * FROM support_requests ORDER BY (CASE WHEN status IN ('open','pending') THEN 0 ELSE 1 END), id DESC LIMIT 100")
    accs = []
    if q:
        like_q = f"%{q}%"
        accs = query_all(
            "SELECT * FROM user_accounts WHERE full_name ILIKE %s OR phone ILIKE %s OR access_code ILIKE %s OR android_hwid ILIKE %s OR linked_pc_hwid ILIKE %s ORDER BY id DESC LIMIT 40",
            (like_q, like_q, like_q, like_q, like_q),
        )
    else:
        accs = query_all("SELECT * FROM user_accounts ORDER BY id DESC LIMIT 25")
    return render_template("user_requests.html", reqs=reqs, accs=accs, q=q, msg=msg, err=err)


@app.post("/api/account/login")
def api_account_login():
    j = request.get_json(silent=True) or {}
    hwid = (j.get("hwid") or "").strip().upper()
    raw_code = (j.get("access_code") or "").strip().upper().replace("–", "-").replace("—", "-")
    norm = re.sub(r"[^A-Z0-9]", "", raw_code)
    if not HWID_RE.match(hwid):
        return jsonify(ok=False, error="HWID invalide"), 400
    if limited("acclog:" + hwid, 15):
        return jsonify(ok=False, error="Trop d'essais, patientez une minute."), 429
    if norm.startswith("DV") and len(norm) == 10:
        acode = f"DV-{norm[2:6]}-{norm[6:10]}"
    else:
        acode = raw_code
    acc = query_one("SELECT * FROM user_accounts WHERE UPPER(access_code)=%s", (acode,))
    if not acc:
        return jsonify(ok=False, error="Code d'accès invalide. Inscrivez-vous sur le site officiel pour obtenir votre code."), 404

    cur_hw = (acc["android_hwid"] or "").strip().upper()
    if cur_hw and cur_hw != hwid:
        return jsonify(ok=False, error="Ce compte est déjà verrouillé sur un autre téléphone Android (HWID fixe)."), 403

    d = device(hwid)
    if not cur_hw:
        # Vérifier que ce HWID n'est pas déjà lié à un autre compte
        other = query_one("SELECT id FROM user_accounts WHERE android_hwid=%s AND id<>%s", (hwid, acc["id"]))
        if other:
            return jsonify(ok=False, error="Cet appareil Android est déjà connecté à un autre compte."), 403
        db().execute("UPDATE user_accounts SET android_hwid=%s WHERE id=%s", (hwid, acc["id"]))
        # Synchroniser promo_code + referred_by + note sur devices
        ref_hwid = ""
        if int(acc["referred_by_id"] or 0) > 0:
            r_acc = query_one("SELECT android_hwid FROM user_accounts WHERE id=%s", (int(acc["referred_by_id"]),))
            if r_acc and (r_acc["android_hwid"] or "").strip():
                ref_hwid = r_acc["android_hwid"].strip().upper()
        db().execute(
            "UPDATE devices SET promo=%s, platform='android', note=CASE WHEN COALESCE(note,'')='' THEN %s ELSE note END, "
            "referred_by=CASE WHEN COALESCE(referred_by,'')='' AND %s<>'' AND %s<>%s THEN %s ELSE referred_by END WHERE hwid=%s",
            (acc["promo_code"], acc["full_name"], ref_hwid, ref_hwid, hwid, ref_hwid, hwid),
        )
        audit("Connexion compte Android", acc["full_name"], f"HWID={hwid} · Code={acc['access_code']}")
        db().commit()

    return jsonify(
        ok=True,
        account={
            "id": acc["id"],
            "full_name": acc["full_name"],
            "phone": acc["phone"],
            "access_code": acc["access_code"],
            "promo_code": acc["promo_code"],
            "invite_url": _invite_url_for(acc["promo_code"]),
            "android_hwid": hwid,
            "linked_pc_hwid": acc["linked_pc_hwid"] or "",
        },
    )


@app.get("/api/account/me")
def api_account_me():
    hwid = (request.args.get("hwid") or "").strip().upper()
    if not HWID_RE.match(hwid):
        return jsonify(ok=False, error="HWID invalide"), 400
    acc = query_one("SELECT * FROM user_accounts WHERE android_hwid=%s OR linked_pc_hwid=%s LIMIT 1", (hwid, hwid))
    recipients = [{"type": "superadmin", "id": 0, "name": f"👑 Super Admin ({ADMIN_USER})"}]
    try:
        for a in query_all("SELECT id, username, display_name FROM admins WHERE enabled=TRUE ORDER BY id ASC"):
            recipients.append({"type": "admin", "id": int(a["id"]), "name": f"🛡️ Admin · {a['display_name'] or a['username']}"})
        for r in query_all("SELECT id, username, display_name FROM resellers WHERE enabled=TRUE ORDER BY id ASC LIMIT 50"):
            recipients.append({"type": "reseller", "id": int(r["id"]), "name": f"🤝 Revendeur · {r['display_name'] or r['username']}"})
    except Exception:
        pass
    my_reqs = []
    try:
        my_reqs = [dict(x) for x in query_all("SELECT id, target_name, req_type, config_id, message, status, created FROM support_requests WHERE hwid=%s ORDER BY id DESC LIMIT 10", (hwid,))]
    except Exception:
        pass
    if not acc:
        return jsonify(ok=True, logged_in=False, account=None, recipients=recipients, my_requests=my_reqs)
    return jsonify(
        ok=True,
        logged_in=True,
        account={
            "id": acc["id"],
            "full_name": acc["full_name"],
            "phone": acc["phone"],
            "access_code": acc["access_code"],
            "promo_code": acc["promo_code"],
            "invite_url": _invite_url_for(acc["promo_code"]),
            "android_hwid": acc["android_hwid"],
            "linked_pc_hwid": acc["linked_pc_hwid"] or "",
        },
        recipients=recipients,
        my_requests=my_reqs,
    )


@app.post("/api/account/link-pc")
def api_account_link_pc():
    j = request.get_json(silent=True) or {}
    hwid = (j.get("hwid") or "").strip().upper()
    pc_hwid = (j.get("pc_hwid") or "").strip().upper()
    if not HWID_RE.match(hwid):
        return jsonify(ok=False, error="HWID Android invalide"), 400
    acc = query_one("SELECT * FROM user_accounts WHERE android_hwid=%s LIMIT 1", (hwid,))
    if not acc:
        return jsonify(ok=False, error="Connectez d'abord votre compte Android."), 403
    if not pc_hwid:
        db().execute("UPDATE user_accounts SET linked_pc_hwid='' WHERE id=%s", (acc["id"],))
        audit("PC dissocié", acc["full_name"], f"Android={hwid}")
        db().commit()
        return jsonify(ok=True, linked_pc_hwid="", message="Ordinateur dissocié.")
    if not HWID_RE.match(pc_hwid):
        return jsonify(ok=False, error="Format HWID ordinateur invalide (ex: XXXX-XXXX-XXXX-XXXX)."), 400
    if pc_hwid == hwid:
        return jsonify(ok=False, error="Vous ne pouvez pas lier votre propre téléphone Android."), 400
    # Vérifier que ce HWID n'appartient PAS à un téléphone Android !
    dev_pc = query_one("SELECT platform FROM devices WHERE hwid=%s", (pc_hwid,))
    if dev_pc and (dev_pc["platform"] or "").strip().lower() in ("android", "mobile", "ios"):
        return jsonify(ok=False, error="Refusé : cet HWID appartient à un téléphone Android ! Seul un ordinateur (Windows / Linux) peut être associé."), 400
    if query_one("SELECT 1 FROM user_accounts WHERE android_hwid=%s", (pc_hwid,)):
        return jsonify(ok=False, error="Refusé : cet HWID est déjà un téléphone Android enregistré."), 400
    if query_one("SELECT 1 FROM user_accounts WHERE linked_pc_hwid=%s AND id<>%s", (pc_hwid, acc["id"])):
        return jsonify(ok=False, error="Refusé : cet ordinateur est déjà associé à un autre compte."), 409
    db().execute("UPDATE user_accounts SET linked_pc_hwid=%s WHERE id=%s", (pc_hwid, acc["id"]))
    audit("PC lié au compte", acc["full_name"], f"Android={hwid} -> PC={pc_hwid}")
    db().commit()
    return jsonify(ok=True, linked_pc_hwid=pc_hwid, message=f"Ordinateur {pc_hwid} associé ! Cliquez sur Synchroniser sur votre PC pour voir vos configs.")


@app.post("/api/account/request")
def api_account_request():
    j = request.get_json(silent=True) or {}
    hwid = (j.get("hwid") or "").strip().upper()
    if not HWID_RE.match(hwid):
        return jsonify(ok=False, error="HWID invalide"), 400
    if limited("supreq:" + hwid, 8):
        return jsonify(ok=False, error="Trop de requêtes, patientez une minute."), 429
    acc = query_one("SELECT * FROM user_accounts WHERE android_hwid=%s LIMIT 1", (hwid,))
    target_type = (j.get("target_type") or "superadmin").strip().lower()
    if target_type not in ("superadmin", "admin", "reseller"):
        target_type = "superadmin"
    target_id = parse_int(j.get("target_id"), 0)
    req_type = (j.get("req_type") or "message").strip().lower()
    if req_type not in ("message", "renewal"):
        req_type = "message"
    config_id = parse_int(j.get("config_id"), 0)
    msg = (j.get("message") or "").strip()[:500]
    if len(msg) < 3:
        return jsonify(ok=False, error="Écrivez un message (minimum 3 caractères)."), 400

    tname = f"Super Admin ({ADMIN_USER})"
    if target_type == "admin" and target_id > 0:
        a = query_one("SELECT username, display_name FROM admins WHERE id=%s", (target_id,))
        if a:
            tname = f"Admin {a['display_name'] or a['username']}"
    elif target_type == "reseller" and target_id > 0:
        r = query_one("SELECT username, display_name FROM resellers WHERE id=%s", (target_id,))
        if r:
            tname = f"Revendeur {r['display_name'] or r['username']}"

    sname = (acc["full_name"] if acc else "") or hwid
    db().execute(
        "INSERT INTO support_requests(hwid,account_id,sender_name,target_type,target_id,target_name,req_type,config_id,message,status,created) "
        "VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,'open',%s)",
        (hwid, int(acc["id"]) if acc else 0, sname, target_type, target_id, tname, req_type, config_id, msg, now()),
    )
    audit("Requête client" if req_type == "message" else "Demande réabonnement", sname, f"Pour {tname} · {msg[:100]}")
    db().commit()
    return jsonify(ok=True, message=f"Requête envoyée à {tname} ✓")


@app.get("/api/plans")
def api_plans():
    rows = query_all("SELECT * FROM plans WHERE enabled=TRUE ORDER BY id ASC")
    plans_out = []
    for p in rows:
        plans_out.append({
            "id": p["id"],
            "name": p["name"],
            "price": p["price"] or "",
            "badge_color": p["badge_color"] or "#00e5ff",
            "description": p["description"] or "",
            "duration_days": int(p["duration_days"] or 0),
            "duration_hours": int(p["duration_hours"] or 0),
            "duration_minutes": int(p["duration_minutes"] or 0),
            "duration_seconds": int(p["duration_seconds"] or 0),
            "gb": float(p["gb"] or 0),
            "daily_gb": float((p["daily_gb"] if "daily_gb" in p.keys() else 0) or 0),
            "carrier": ((p["carrier"] if "carrier" in p.keys() else "all") or "all").lower(),
            "down_mbps": float(p["down_mbps"] or 0),
            "up_mbps": float(p["up_mbps"] or 0),
            "max_users": int(p["max_users"] or 1),
            "image_b64": (p["image_b64"] if "image_b64" in p.keys() else "") or "",
        })
    return jsonify(ok=True, plans=plans_out, payment=get_payment_settings())


@app.post("/api/orders")
def api_create_order():
    j = request.get_json(silent=True) or {}
    hwid = (j.get("hwid") or "").strip().upper()
    if not HWID_RE.match(hwid):
        return jsonify(ok=False, error="HWID invalide"), 400
    if limited("ord:" + hwid, 8):
        return jsonify(ok=False, error="Trop de demandes, patientez une minute."), 429
    plan_id = parse_int(j.get("plan_id"), 0)
    plan = query_one("SELECT * FROM plans WHERE id=%s AND enabled=TRUE", (plan_id,))
    if not plan:
        return jsonify(ok=False, error="Forfait introuvable ou inactif"), 404
    method = (j.get("payment_method") or "OM").strip().upper()
    if method not in ("OM", "MOMO"):
        method = "OM"
    sender_phone = (j.get("sender_phone") or "").strip()[:80]
    proof_b64 = (j.get("proof_b64") or "").strip()
    if not proof_b64 or len(proof_b64) < 60:
        return jsonify(ok=False, error="Veuillez joindre la capture d'écran du paiement."), 400
    if len(proof_b64) > 1_500_000:
        return jsonify(ok=False, error="Capture trop lourde (max 1 Mo)."), 400
    if not proof_b64.startswith("data:image/"):
        proof_b64 = "data:image/jpeg;base64," + proof_b64

    device(hwid)
    ts_now = now_sec()
    db().execute(
        "INSERT INTO orders(hwid,plan_id,plan_name,amount,payment_method,sender_phone,proof_b64,status,created) "
        "VALUES(%s,%s,%s,%s,%s,%s,%s,'pending',%s)",
        (hwid, plan["id"], plan["name"], plan["price"] or "", method, sender_phone, proof_b64, ts_now),
    )
    audit("Nouvelle commande", hwid, f"{plan['name']} ({plan['price'] or '—'}) · {method}")
    db().commit()
    row = query_one("SELECT id FROM orders WHERE hwid=%s AND created=%s ORDER BY id DESC LIMIT 1", (hwid, ts_now))
    return jsonify(ok=True, order_id=row["id"] if row else 0, status="pending")


@app.get("/api/orders/my")
def api_my_orders():
    hwid = (request.args.get("hwid") or "").strip().upper()
    if not HWID_RE.match(hwid):
        return jsonify(ok=False, error="HWID invalide"), 400
    rows = query_all(
        "SELECT id, plan_id, plan_name, amount, payment_method, sender_phone, status, admin_note, config_id, created, reviewed_at "
        "FROM orders WHERE hwid=%s ORDER BY id DESC LIMIT 20",
        (hwid,),
    )
    return jsonify(ok=True, orders=[dict(r) for r in rows])


@app.route("/orders", methods=["GET", "POST"])
@superadmin
def orders():
    if request.method == "POST":
        if not verify_csrf():
            return "CSRF invalide", 403
        f = request.form
        if f.get("save_payment"):
            om_n = (f.get("om_number") or "").strip()[:60]
            om_nm = (f.get("om_name") or "").strip()[:80]
            mm_n = (f.get("momo_number") or "").strip()[:60]
            mm_nm = (f.get("momo_name") or "").strip()[:80]
            set_setting("om_number", om_n)
            set_setting("om_name", om_nm)
            set_setting("momo_number", mm_n)
            set_setting("momo_name", mm_nm)
            set_setting("payment_instructions", (f.get("payment_instructions") or "").strip()[:300])
            ref_gb_raw = (f.get("referral_bonus_gb") or "").strip().replace(",", ".")
            if ref_gb_raw:
                try:
                    ref_gb_v = max(0.1, min(500.0, round(float(ref_gb_raw), 2)))
                    set_setting("referral_bonus_gb", f"{ref_gb_v:g}")
                except Exception:
                    pass
            audit("Paiements configurés", f"par {session.get('a_user') or ADMIN_USER}", f"OM={om_n} ({om_nm}) · MoMo={mm_n} ({mm_nm}) · Bonus parrain={get_setting('referral_bonus_gb','1')} Go")
            db().commit()
            return redirect(url_for("orders"))
        oid = parse_int(f.get("oid"), 0)
        if oid > 0:
            ord_row = query_one("SELECT * FROM orders WHERE id=%s", (oid,))
            if f.get("del"):
                db().execute("DELETE FROM orders WHERE id=%s", (oid,))
                audit("Commande supprimée", f"#{oid}")
                db().commit()
                return redirect(url_for("orders"))
            if ord_row and f.get("approve") and ord_row["status"] != "approved":
                _appr_c = db().execute(
                    "UPDATE orders SET status='approved', reviewed_at=%s WHERE id=%s AND status<>'approved'",
                    (now_sec(), oid),
                )
                if not _appr_c or getattr(_appr_c, "rowcount", 0) != 1:
                    db().rollback()
                    return redirect(url_for("orders"))
                plan = query_one("SELECT * FROM plans WHERE id=%s", (ord_row["plan_id"],)) if ord_row["plan_id"] else None
                dd = int(plan["duration_days"] or 30) if plan else 30
                dh = int(plan["duration_hours"] or 0) if plan else 0
                dm = int(plan["duration_minutes"] or 0) if plan else 0
                ds = int(plan["duration_seconds"] or 0) if plan else 0
                gb = float(plan["gb"] or 0) if plan else 10.0
                daily_gb = float((plan["daily_gb"] if (plan and "daily_gb" in plan.keys()) else 0) or 0)
                if daily_gb > 0:
                    gb = daily_gb
                plan_carrier = ((plan["carrier"] if (plan and "carrier" in plan.keys()) else "all") or "all").strip().lower()
                down_m = float(plan["down_mbps"] or 0) if plan else 0.0
                up_m = float(plan["up_mbps"] or 0) if plan else 0.0
                plan_name = plan["name"] if plan else (ord_row["plan_name"] or "Forfait")

                s = None
                bs = None
                if plan and plan["server_id"]:
                    s = query_one("SELECT * FROM servers WHERE id=%s AND enabled=TRUE", (plan["server_id"],))
                if not s and plan_carrier == "mtn":
                    s = query_one(
                        "SELECT * FROM servers WHERE enabled=TRUE AND LOWER(COALESCE(carrier,''))='mtn' "
                        "ORDER BY last_ok DESC, last_ms ASC, id ASC LIMIT 1"
                    )
                if not s:
                    s, bs = _pick_balanced_server_across_vps(npv_mode=False, carrier=plan_carrier)
                if s and not bs and plan_carrier != "mtn":
                    b_list = pick_best_servers(limit=1, exclude_id=s["id"], ensure_fresh=False)
                    bs = b_list[0] if b_list else None

                if s:
                    cfg_carrier = "mtn" if (plan_carrier == "mtn" or (s["carrier"] or "").lower() == "mtn") else "orange"
                    code_i = gen_code9()
                    tok_i = secrets.token_urlsafe(16)
                    exp_s = calc_expires(dd, dh, dm, ds)
                    dev_row = query_one("SELECT note FROM devices WHERE hwid=%s", (ord_row["hwid"],))
                    client_lbl = (dev_row["note"] if (dev_row and dev_row["note"]) else "") or plan_name
                    reset_day = datetime.now(TZ_CMR).strftime("%Y-%m-%d") if daily_gb > 0 else ""
                    bal_r_o = pick_balanced_relay(s) if ((s["protocol"] if "protocol" in s.keys() else "") or "").lower() == "vless" else ""
                    db().execute(
                        "INSERT INTO configs(hwid,server_id,server_name,backup_server_id,backup_server_name,created,expires,gb,daily_gb,daily_reset_day,down_mbps,up_mbps,plan_name,client,code9,max_users,quota_mode,is_broadcast,carrier,relay_host,admin_id,link_token) "
                        "VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,1,'individual',FALSE,%s,%s,%s,%s)",
                        (ord_row["hwid"], s["id"], s["name"], bs["id"] if bs else None, bs["name"] if bs else "", now_sec(), exp_s, gb, daily_gb, reset_day, down_m, up_m, plan_name, client_lbl, code_i, cfg_carrier, bal_r_o, current_admin_id(), tok_i),
                    )
                    cfg_created = query_one("SELECT id FROM configs WHERE code9=%s", (code_i,))
                    cid_new = cfg_created["id"] if cfg_created else None
                    note_ok = (f.get("note") or "").strip()[:200] or f"Forfait {plan_name} activé !"
                    db().execute(
                        "UPDATE orders SET status='approved', admin_note=%s, config_id=%s, reviewed_at=%s WHERE id=%s",
                        (note_ok, cid_new, now_sec(), oid),
                    )
                    db().execute(
                        "UPDATE devices SET device_message=%s WHERE hwid=%s",
                        (f"✅ Paiement validé ! Votre forfait {plan_name} est prêt dans l'application.", ord_row["hwid"]),
                    )
                    ref_res = _grant_referral_bonus(ord_row["hwid"], oid, plan_name)
                    ref_txt = f" · Bonus parrain +{ref_res[2]:g} Go -> {ref_res[1]}" if ref_res else ""
                    audit("Commande validée", f"#{oid} · {ord_row['hwid']}", f"{plan_name} -> {s['name']}{ref_txt}")
                    db().commit()
                else:
                    db().rollback()
                return redirect(url_for("orders"))
            if ord_row and f.get("reject"):
                reason = (f.get("reason") or "Capture non valide ou montant introuvable.").strip()[:200]
                db().execute(
                    "UPDATE orders SET status='rejected', admin_note=%s, reviewed_at=%s WHERE id=%s",
                    (reason, now_sec(), oid),
                )
                db().execute(
                    "UPDATE devices SET device_message=%s WHERE hwid=%s",
                    (f"❌ Commande #{oid} refusée : {reason}", ord_row["hwid"]),
                )
                audit("Commande refusée", f"#{oid} · {ord_row['hwid']}", reason)
                db().commit()
                return redirect(url_for("orders"))

    rows = query_all(
        "SELECT o.*, d.note AS dev_note, refd.promo AS ref_promo FROM orders o "
        "LEFT JOIN devices d ON d.hwid=o.hwid "
        "LEFT JOIN devices refd ON refd.hwid=d.referred_by "
        "ORDER BY CASE WHEN o.status='pending' THEN 0 ELSE 1 END, o.id DESC LIMIT 200"
    )
    sup_reqs = []
    try:
        sup_reqs = query_all("SELECT * FROM support_requests ORDER BY id DESC LIMIT 50")
    except Exception:
        sup_reqs = []
    return render_template("orders.html", rows=rows, pay=get_payment_settings(), sup_reqs=sup_reqs)




@app.route("/api/sni-profile", methods=["GET", "POST"])
def api_sni_profile():
    """Permet à chaque revendeur, admin ou super admin de définir son SNI & Host personnalisés."""
    res_id = int(session.get("reseller_id") or 0)
    adm_id = int(session.get("admin_id") or 0)
    is_super = bool(session.get("auth")) and not res_id and not adm_id
    if not res_id and not adm_id and not is_super:
        return jsonify(ok=False, error="Non authentifié"), 401
    if request.method == "GET":
        if res_id:
            r = query_one("SELECT COALESCE(custom_sni,'') AS s, COALESCE(custom_host,'') AS h FROM resellers WHERE id=%s", (res_id,))
            return jsonify(ok=True, role="reseller", custom_sni=(r["s"] if r else ""), custom_host=(r["h"] if r else ""))
        if adm_id:
            r = query_one("SELECT COALESCE(custom_sni,'') AS s, COALESCE(custom_host,'') AS h FROM admins WHERE id=%s", (adm_id,))
            return jsonify(ok=True, role="admin", custom_sni=(r["s"] if r else ""), custom_host=(r["h"] if r else ""))
        srow = query_one("SELECT COALESCE(value,'') AS v FROM app_settings WHERE key='super_custom_sni'")
        hrow = query_one("SELECT COALESCE(value,'') AS v FROM app_settings WHERE key='super_custom_host'")
        return jsonify(ok=True, role="super", custom_sni=(srow["v"] if srow else ""), custom_host=(hrow["v"] if hrow else ""))
    j = request.get_json(silent=True) or request.form or {}
    csni = str(j.get("custom_sni") or "").strip()[:190]
    chost = str(j.get("custom_host") or "").strip()[:190]
    if is_super and j.get("target_type") in ("reseller", "admin") and j.get("target_id"):
        tid = parse_int(j.get("target_id"), 0)
        tbl = "resellers" if j.get("target_type") == "reseller" else "admins"
        db().execute(f"UPDATE {tbl} SET custom_sni=%s, custom_host=%s WHERE id=%s", (csni, chost, tid))
        db().commit()
        return jsonify(ok=True, custom_sni=csni, custom_host=chost)
    if res_id:
        db().execute("UPDATE resellers SET custom_sni=%s, custom_host=%s WHERE id=%s", (csni, chost, res_id))
        db().commit()
        return jsonify(ok=True, role="reseller", custom_sni=csni, custom_host=chost)
    if adm_id:
        db().execute("UPDATE admins SET custom_sni=%s, custom_host=%s WHERE id=%s", (csni, chost, adm_id))
        db().commit()
        return jsonify(ok=True, role="admin", custom_sni=csni, custom_host=chost)
    db().execute("INSERT INTO app_settings (key, value) VALUES ('super_custom_sni', %s) ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value", (csni,))
    db().execute("INSERT INTO app_settings (key, value) VALUES ('super_custom_host', %s) ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value", (chost,))
    db().commit()
    return jsonify(ok=True, role="super", custom_sni=csni, custom_host=chost)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 8000)))
