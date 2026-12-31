-- Devs-Vpn Panel Go — Clean Optimized Schema (PostgreSQL 16)
CREATE SCHEMA IF NOT EXISTS devs_vpn;
SET search_path TO devs_vpn, public;

CREATE TABLE IF NOT EXISTS admins (
  id           BIGSERIAL PRIMARY KEY,
  username     TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  role         TEXT NOT NULL DEFAULT 'superadmin',
  enabled      BOOLEAN NOT NULL DEFAULT true,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS servers (
  id           BIGSERIAL PRIMARY KEY,
  name         TEXT NOT NULL,
  country      TEXT NOT NULL DEFAULT '',
  carrier      TEXT NOT NULL DEFAULT '',
  protocol     TEXT NOT NULL DEFAULT 'vless',
  host         TEXT NOT NULL,
  port         INTEGER NOT NULL DEFAULT 443,
  sni          TEXT NOT NULL DEFAULT '',
  mode         TEXT NOT NULL DEFAULT 'ws',
  ssh_user     TEXT NOT NULL DEFAULT '',
  ssh_pass     TEXT NOT NULL DEFAULT '',
  payload      TEXT NOT NULL DEFAULT '',
  vless_cfg    JSONB NOT NULL DEFAULT '{}'::jsonb,
  enabled      BOOLEAN NOT NULL DEFAULT true,
  last_ok      BOOLEAN NOT NULL DEFAULT true,
  last_ms      DOUBLE PRECISION NOT NULL DEFAULT 0,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS plans (
  id            BIGSERIAL PRIMARY KEY,
  name          TEXT NOT NULL,
  price         TEXT NOT NULL DEFAULT '',
  badge_color   TEXT NOT NULL DEFAULT '#8b5cf6',
  description   TEXT NOT NULL DEFAULT '',
  duration_days INTEGER NOT NULL DEFAULT 30,
  gb            DOUBLE PRECISION NOT NULL DEFAULT 0,
  daily_gb      DOUBLE PRECISION NOT NULL DEFAULT 0,
  carrier       TEXT NOT NULL DEFAULT '',
  server_id     BIGINT REFERENCES servers(id) ON DELETE SET NULL,
  max_users     INTEGER NOT NULL DEFAULT 1,
  enabled       BOOLEAN NOT NULL DEFAULT true,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS devices (
  hwid       TEXT PRIMARY KEY,
  platform   TEXT NOT NULL DEFAULT '',
  version    TEXT NOT NULL DEFAULT '',
  blocked    BOOLEAN NOT NULL DEFAULT false,
  last_seen  TIMESTAMPTZ NOT NULL DEFAULT now(),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS user_accounts (
  hwid           TEXT PRIMARY KEY,
  phone          TEXT NOT NULL DEFAULT '',
  linked_pc_hwid TEXT NOT NULL DEFAULT '',
  promo_code     TEXT UNIQUE,
  referred_by    TEXT NOT NULL DEFAULT '',
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS configs (
  id          BIGSERIAL PRIMARY KEY,
  hwid        TEXT NOT NULL DEFAULT '',
  code9       TEXT UNIQUE,
  name        TEXT NOT NULL DEFAULT 'Devs-Vpn',
  carrier     TEXT NOT NULL DEFAULT '',
  plan_id     BIGINT REFERENCES plans(id) ON DELETE SET NULL,
  server_id   BIGINT REFERENCES servers(id) ON DELETE SET NULL,
  gb          DOUBLE PRECISION NOT NULL DEFAULT 0,
  used_bytes  BIGINT NOT NULL DEFAULT 0,
  max_users   INTEGER NOT NULL DEFAULT 1,
  state       TEXT NOT NULL DEFAULT 'actif',
  exp_ts      BIGINT NOT NULL DEFAULT 0,
  blob        TEXT NOT NULL DEFAULT '',
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_configs_hwid ON configs(hwid);
CREATE INDEX IF NOT EXISTS idx_configs_state ON configs(state);

CREATE TABLE IF NOT EXISTS config_online (
  config_id  BIGINT REFERENCES configs(id) ON DELETE CASCADE,
  hwid       TEXT NOT NULL,
  last_seen  TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (config_id, hwid)
);

CREATE TABLE IF NOT EXISTS codes (
  code        TEXT PRIMARY KEY,
  plan_id     BIGINT REFERENCES plans(id) ON DELETE SET NULL,
  used_by     TEXT NOT NULL DEFAULT '',
  used_at     TIMESTAMPTZ,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS resellers (
  id           BIGSERIAL PRIMARY KEY,
  username     TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  balance      DOUBLE PRECISION NOT NULL DEFAULT 0,
  enabled      BOOLEAN NOT NULL DEFAULT true,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS orders (
  id         BIGSERIAL PRIMARY KEY,
  hwid       TEXT NOT NULL,
  plan_id    BIGINT REFERENCES plans(id) ON DELETE SET NULL,
  phone      TEXT NOT NULL DEFAULT '',
  status     TEXT NOT NULL DEFAULT 'pending',
  note       TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS app_updates (
  platform       TEXT PRIMARY KEY,
  latest_version TEXT NOT NULL DEFAULT '1.0.0',
  min_version    TEXT NOT NULL DEFAULT '1.0.0',
  force_update   BOOLEAN NOT NULL DEFAULT false,
  download_url   TEXT NOT NULL DEFAULT '',
  changelog      TEXT NOT NULL DEFAULT '',
  sha256         TEXT NOT NULL DEFAULT '',
  updated_at     TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS app_settings (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS audit_logs (
  id         BIGSERIAL PRIMARY KEY,
  actor      TEXT NOT NULL DEFAULT '',
  action     TEXT NOT NULL,
  detail     TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Seed essential settings & update entries
INSERT INTO app_settings (key, value) VALUES
  ('brand_name', 'Devs-Vpn'),
  ('social_telegram', 'https://t.me/devsvpnofficial'),
  ('social_whatsapp', 'https://chat.whatsapp.com/CAWSXalh9K76ZboRIEeRuc')
ON CONFLICT (key) DO NOTHING;

INSERT INTO app_updates (platform, latest_version, min_version, force_update, download_url, changelog, updated_at) VALUES
  ('android', '3.4.7', '1.0.0', false, 'https://vpn.devs-dylan.site:8443/Devs-Vpn-1.4.2.apk', 'Nouvelle architecture Go + reconnexion intelligente + speedtest SOCKS5', now()::text),
  ('ubuntu',  '1.5.0', '1.0.0', false, 'https://vpn.devs-dylan.site:8443/Devs-Vpn-1.5.0.AppImage', 'Electron + moteur Go natif + partage LAN personnalisable', now()::text),
  ('windows', '1.4.2', '1.0.0', false, 'https://vpn.devs-dylan.site:8443/Devs-Vpn-Setup-1.4.2.exe', 'Version stable Windows', now()::text)
ON CONFLICT (platform) DO NOTHING;
