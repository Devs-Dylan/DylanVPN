-- Schema PostgreSQL isolé pour Supabase (Devs-Vpn)
CREATE SCHEMA IF NOT EXISTS devs_vpn;
SET search_path TO devs_vpn;

CREATE TABLE IF NOT EXISTS servers (
  id BIGSERIAL PRIMARY KEY,
  name TEXT NOT NULL,
  country TEXT NOT NULL,
  host TEXT NOT NULL,
  port INTEGER NOT NULL DEFAULT 22,
  ssh_user TEXT NOT NULL,
  ssh_pass TEXT NOT NULL,
  payload TEXT NOT NULL DEFAULT '',
  sni TEXT NOT NULL DEFAULT '',
  mode TEXT NOT NULL DEFAULT '',
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  allow_failover BOOLEAN NOT NULL DEFAULT TRUE,
  last_ok BOOLEAN NOT NULL DEFAULT TRUE,
  last_ms DOUBLE PRECISION NOT NULL DEFAULT 9999,
  last_check_ts BIGINT NOT NULL DEFAULT 0,
  fail_streak INTEGER NOT NULL DEFAULT 0,
  admin_id BIGINT NOT NULL DEFAULT 0,
  rev INTEGER NOT NULL DEFAULT 1,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS devices (
  hwid TEXT PRIMARY KEY,
  promo TEXT NOT NULL,
  total BIGINT NOT NULL DEFAULT 0,
  "left" BIGINT NOT NULL DEFAULT 0,
  used_bytes BIGINT NOT NULL DEFAULT 0,
  created TEXT NOT NULL,
  referred_by TEXT,
  banned BOOLEAN NOT NULL DEFAULT FALSE,
  suspend_until TEXT NOT NULL DEFAULT '',
  device_message TEXT NOT NULL DEFAULT '',
  note TEXT NOT NULL DEFAULT '',
  force_kick BIGINT NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS plans (
  id BIGSERIAL PRIMARY KEY,
  name TEXT NOT NULL,
  price TEXT NOT NULL DEFAULT '',
  badge_color TEXT NOT NULL DEFAULT '#00e5ff',
  description TEXT NOT NULL DEFAULT '',
  duration_days INTEGER NOT NULL DEFAULT 30,
  duration_hours INTEGER NOT NULL DEFAULT 0,
  duration_minutes INTEGER NOT NULL DEFAULT 0,
  duration_seconds INTEGER NOT NULL DEFAULT 0,
  gb DOUBLE PRECISION NOT NULL DEFAULT 0,
  down_mbps DOUBLE PRECISION NOT NULL DEFAULT 0,
  up_mbps DOUBLE PRECISION NOT NULL DEFAULT 0,
  max_users INTEGER NOT NULL DEFAULT 1,
  server_id BIGINT REFERENCES servers(id) ON DELETE SET NULL,
  protocols TEXT NOT NULL DEFAULT 'SSH,WS,TLS,UDP',
  block_p2p BOOLEAN NOT NULL DEFAULT TRUE,
  image_b64 TEXT NOT NULL DEFAULT '',
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  created TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS admins (
  id BIGSERIAL PRIMARY KEY,
  username TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  display_name TEXT NOT NULL DEFAULT '',
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  note TEXT NOT NULL DEFAULT '',
  last_login TEXT NOT NULL DEFAULT '',
  created TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS admin_servers (
  admin_id BIGINT NOT NULL,
  server_id BIGINT NOT NULL,
  PRIMARY KEY (admin_id, server_id)
);

CREATE TABLE IF NOT EXISTS resellers (
  id BIGSERIAL PRIMARY KEY,
  username TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  display_name TEXT NOT NULL DEFAULT '',
  credit_gb DOUBLE PRECISION NOT NULL DEFAULT 0,
  used_gb DOUBLE PRECISION NOT NULL DEFAULT 0,
  max_codes INTEGER NOT NULL DEFAULT 100,
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  note TEXT NOT NULL DEFAULT '',
  admin_id BIGINT NOT NULL DEFAULT 0,
  created TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS configs (
  id BIGSERIAL PRIMARY KEY,
  hwid TEXT NOT NULL DEFAULT '',
  server_id BIGINT REFERENCES servers(id) ON DELETE SET NULL,
  server_name TEXT NOT NULL DEFAULT '',
  backup_server_id BIGINT REFERENCES servers(id) ON DELETE SET NULL,
  backup_server_name TEXT NOT NULL DEFAULT '',
  created TEXT NOT NULL,
  expires TEXT,
  revoked BOOLEAN NOT NULL DEFAULT FALSE,
  code TEXT,
  gb DOUBLE PRECISION NOT NULL DEFAULT 0,
  down_mbps DOUBLE PRECISION NOT NULL DEFAULT 0,
  up_mbps DOUBLE PRECISION NOT NULL DEFAULT 0,
  plan_name TEXT NOT NULL DEFAULT '',
  client TEXT NOT NULL DEFAULT '',
  code9 TEXT UNIQUE,
  state TEXT NOT NULL DEFAULT 'actif',
  used BIGINT NOT NULL DEFAULT 0,
  quota_mode TEXT NOT NULL DEFAULT 'common',
  max_users INTEGER NOT NULL DEFAULT 1,
  online_ts BIGINT NOT NULL DEFAULT 0,
  rev INTEGER NOT NULL DEFAULT 1,
  is_broadcast BOOLEAN NOT NULL DEFAULT FALSE,
  carrier TEXT NOT NULL DEFAULT '',
  reseller_id BIGINT REFERENCES resellers(id) ON DELETE SET NULL,
  link_token TEXT UNIQUE,
  npvs BYTEA,
  npvs_name TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS orders (
  id BIGSERIAL PRIMARY KEY,
  hwid TEXT NOT NULL,
  plan_id BIGINT REFERENCES plans(id) ON DELETE SET NULL,
  plan_name TEXT NOT NULL DEFAULT '',
  amount TEXT NOT NULL DEFAULT '',
  payment_method TEXT NOT NULL DEFAULT 'OM',
  sender_phone TEXT NOT NULL DEFAULT '',
  proof_b64 TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'pending',
  admin_note TEXT NOT NULL DEFAULT '',
  config_id BIGINT REFERENCES configs(id) ON DELETE SET NULL,
  created TEXT NOT NULL,
  reviewed_at TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS app_updates (
  platform TEXT PRIMARY KEY,
  latest_version TEXT NOT NULL DEFAULT '1.0.0',
  min_version TEXT NOT NULL DEFAULT '1.0.0',
  force_update BOOLEAN NOT NULL DEFAULT FALSE,
  download_url TEXT NOT NULL DEFAULT '',
  changelog TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT ''
);

INSERT INTO app_updates(platform, latest_version, min_version, force_update, download_url, changelog, updated_at)
VALUES
  ('android', '1.0.0', '1.0.0', FALSE, '', 'Version initiale Android', ''),
  ('ubuntu', '1.0.0', '1.0.0', FALSE, '', 'Version initiale Ubuntu / Linux', ''),
  ('windows', '1.0.0', '1.0.0', FALSE, '', 'Version initiale Windows', '')
ON CONFLICT (platform) DO NOTHING;

CREATE TABLE IF NOT EXISTS app_settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS ads (
  id BIGSERIAL PRIMARY KEY,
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
  views BIGINT NOT NULL DEFAULT 0,
  clicks BIGINT NOT NULL DEFAULT 0,
  starts_at BIGINT NOT NULL DEFAULT 0,
  expires_at BIGINT NOT NULL DEFAULT 0,
  created TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS config_online (
  config_id BIGINT NOT NULL REFERENCES configs(id) ON DELETE CASCADE,
  hwid TEXT NOT NULL,
  model TEXT NOT NULL DEFAULT '',
  online_ts BIGINT NOT NULL DEFAULT 0,
  last_seen TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (config_id, hwid)
);

CREATE TABLE IF NOT EXISTS config_devices (
  config_id BIGINT NOT NULL REFERENCES configs(id) ON DELETE CASCADE,
  hwid TEXT NOT NULL,
  created TEXT NOT NULL,
  device_type TEXT NOT NULL DEFAULT 'unknown',
  used BIGINT NOT NULL DEFAULT 0,
  PRIMARY KEY (config_id, hwid)
);

CREATE TABLE IF NOT EXISTS codes (
  code TEXT PRIMARY KEY,
  hwid TEXT NOT NULL,
  mb INTEGER NOT NULL,
  note TEXT NOT NULL DEFAULT '',
  created TEXT NOT NULL,
  expires TEXT,
  used_at TEXT
);

CREATE TABLE IF NOT EXISTS rate_limits (
  key TEXT PRIMARY KEY,
  hits JSONB NOT NULL DEFAULT '[]'::jsonb,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS traffic_logs (
  bucket TEXT PRIMARY KEY,
  day TEXT NOT NULL,
  hour INTEGER NOT NULL,
  bytes_used BIGINT NOT NULL DEFAULT 0,
  sync_count INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS audit_logs (
  id BIGSERIAL PRIMARY KEY,
  action TEXT NOT NULL,
  target TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '',
  created TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_traffic_logs_day ON traffic_logs(day);

CREATE INDEX IF NOT EXISTS idx_configs_code9 ON configs(code9);
CREATE INDEX IF NOT EXISTS idx_configs_link_token ON configs(link_token);
CREATE INDEX IF NOT EXISTS idx_configs_server_id ON configs(server_id);
CREATE INDEX IF NOT EXISTS idx_configs_hwid ON configs(hwid);
