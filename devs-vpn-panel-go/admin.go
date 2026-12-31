package main

import (
	"embed"
	"encoding/json"
	"io/fs"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"
)

func readSysMetrics() (ramPct float64, ramUsedMB int64, ramTotalMB int64, loadStr string) {
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		var total, avail int64
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) < 2 {
				continue
			}
			v, _ := strconv.ParseInt(f[1], 10, 64)
			if f[0] == "MemTotal:" {
				total = v
			} else if f[0] == "MemAvailable:" {
				avail = v
			}
		}
		if total > 0 {
			used := total - avail
			ramTotalMB = total / 1024
			ramUsedMB = used / 1024
			ramPct = float64(used) * 100.0 / float64(total)
		}
	}
	if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		f := strings.Fields(string(b))
		if len(f) >= 1 {
			loadStr = f[0]
		}
	}
	return
}

//go:embed admin.html
var adminHTML []byte

//go:embed static/*
var staticFS embed.FS

func registerAdminAPI(mux *http.ServeMux, db *pgxpool.Pool, auth *AuthStore) {
	// Serve static dragon assets
	sub, _ := fs.Sub(staticFS, "static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.FS(sub))))

	// Serve Admin SPA
	mux.HandleFunc("GET /admin", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(adminHTML)
	})

	// Auth
	mux.HandleFunc("POST /admin/login", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, 400, map[string]any{"ok": false, "error": "JSON invalide"})
			return
		}
		var id int64
		var hash, role string
		var enabled bool
		err := db.QueryRow(r.Context(), `SELECT id, password_hash, role, enabled FROM admins WHERE username=$1 LIMIT 1`, strings.TrimSpace(body.Username)).
			Scan(&id, &hash, &role, &enabled)
		if err != nil || !enabled || bcrypt.CompareHashAndPassword([]byte(hash), []byte(body.Password)) != nil {
			writeJSON(w, 401, map[string]any{"ok": false, "error": "Identifiants invalides"})
			return
		}
		tok := auth.create(id, strings.TrimSpace(body.Username), role)
		http.SetCookie(w, &http.Cookie{
			Name:     "dvp_sess",
			Value:    tok,
			Path:     "/",
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
			MaxAge:   86400,
		})
		logAudit(r.Context(), db, body.Username, "login", "Connexion admin Go")
		writeJSON(w, 200, map[string]any{"ok": true, "username": body.Username, "role": role})
	})

	mux.HandleFunc("POST /admin/logout", func(w http.ResponseWriter, r *http.Request) {
		auth.delete(r)
		http.SetCookie(w, &http.Cookie{Name: "dvp_sess", Value: "", Path: "/", MaxAge: -1})
		writeJSON(w, 200, map[string]any{"ok": true})
	})

	mux.HandleFunc("GET /admin/api/me", auth.requireAdmin(func(w http.ResponseWriter, r *http.Request) {
		s, _ := auth.get(r)
		writeJSON(w, 200, map[string]any{"ok": true, "username": s.Username, "role": s.Role})
	}))

	// Dashboard summary (Cyber Control Center live metrics)
	mux.HandleFunc("GET /admin/api/dashboard", auth.requireAdmin(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		t0 := time.Now()
		var configs, devices, servers, serversTotal, plans, codes, orders, online int64
		var usedBytes int64
		var quotaGB float64
		_ = db.QueryRow(ctx, `SELECT COUNT(*), COALESCE(SUM(used_bytes),0), COALESCE(SUM(gb),0) FROM configs`).Scan(&configs, &usedBytes, &quotaGB)
		_ = db.QueryRow(ctx, `SELECT COUNT(*) FROM devices`).Scan(&devices)
		_ = db.QueryRow(ctx, `SELECT COUNT(*) FROM servers WHERE enabled=true`).Scan(&servers)
		_ = db.QueryRow(ctx, `SELECT COUNT(*) FROM servers`).Scan(&serversTotal)
		_ = db.QueryRow(ctx, `SELECT COUNT(*) FROM plans WHERE enabled=true`).Scan(&plans)
		_ = db.QueryRow(ctx, `SELECT COUNT(*) FROM codes WHERE used_by=''`).Scan(&codes)
		_ = db.QueryRow(ctx, `SELECT COUNT(*) FROM orders WHERE status='pending'`).Scan(&orders)
		_ = db.QueryRow(ctx, `SELECT COUNT(*) FROM config_online`).Scan(&online)
		dbMs := time.Since(t0).Milliseconds()
		ramPct, ramUsed, ramTotal, load := readSysMetrics()

		// Alerts: configs expiring within 24h or quota >= 95%
		var alerts []string
		if rows, err := db.Query(ctx, `SELECT name, state, exp_ts, gb, used_bytes FROM configs WHERE state='actif' LIMIT 50`); err == nil {
			defer rows.Close()
			now := time.Now().Unix()
			for rows.Next() {
				var name, state string
				var exp, used int64
				var gb float64
				if rows.Scan(&name, &state, &exp, &gb, &used) == nil {
					if exp > now && exp-now <= 86400 {
						h := (exp - now) / 3600
						if h < 1 {
							h = 1
						}
						alerts = append(alerts, "⏳ Expire dans "+strconv.FormatInt(h, 10)+"h : "+name)
					} else if gb > 0 && float64(used) >= gb*1073741824*0.95 {
						alerts = append(alerts, "📊 Quota critique : "+name)
					}
				}
			}
		}
		if alerts == nil {
			alerts = []string{}
		}

		writeJSON(w, 200, map[string]any{
			"ok": true, "configs": configs, "devices": devices,
			"servers": servers, "serversTotal": serversTotal,
			"plans": plans, "codes": codes, "orders": orders, "online": online,
			"usedGB": float64(usedBytes) / 1073741824.0, "quotaGB": quotaGB,
			"dbMs": dbMs, "uptimeSec": int64(time.Since(startTime).Seconds()),
			"ramPct": ramPct, "ramUsedMB": ramUsed, "ramTotalMB": ramTotal, "load": load,
			"alerts": alerts,
		})
	}))

	// Servers CRUD
	mux.HandleFunc("GET /admin/api/servers", auth.requireAdmin(func(w http.ResponseWriter, r *http.Request) {
		rows, err := db.Query(r.Context(), `SELECT id, name, carrier, protocol, host, port, sni, enabled FROM servers ORDER BY id DESC`)
		var list []map[string]any
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var id int64
				var port int
				var enabled bool
				var name, carrier, proto, host, sni string
				if rows.Scan(&id, &name, &carrier, &proto, &host, &port, &sni, &enabled) == nil {
					list = append(list, map[string]any{"id": id, "name": name, "carrier": carrier, "protocol": proto, "host": host, "port": port, "sni": sni, "enabled": enabled})
				}
			}
		}
		if list == nil {
			list = []map[string]any{}
		}
		writeJSON(w, 200, map[string]any{"ok": true, "servers": list})
	}))

	mux.HandleFunc("POST /admin/api/servers", auth.requireAdmin(func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Name     string `json:"name"`
			Carrier  string `json:"carrier"`
			Protocol string `json:"protocol"`
			Host     string `json:"host"`
			Port     int    `json:"port"`
			SNI      string `json:"sni"`
		}
		_ = json.NewDecoder(r.Body).Decode(&b)
		if b.Name == "" || b.Host == "" {
			writeJSON(w, 400, map[string]any{"ok": false, "error": "Nom et hôte requis"})
			return
		}
		if b.Port <= 0 {
			b.Port = 443
		}
		if b.Protocol == "" {
			b.Protocol = "vless"
		}
		var id int64
		err := db.QueryRow(r.Context(), `INSERT INTO servers (name, carrier, protocol, host, port, sni) VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`,
			b.Name, b.Carrier, b.Protocol, b.Host, b.Port, b.SNI).Scan(&id)
		if err != nil {
			writeJSON(w, 500, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "id": id})
	}))

	mux.HandleFunc("DELETE /admin/api/servers/{id}", auth.requireAdmin(func(w http.ResponseWriter, r *http.Request) {
		id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
		_, _ = db.Exec(r.Context(), `DELETE FROM servers WHERE id=$1`, id)
		writeJSON(w, 200, map[string]any{"ok": true})
	}))

	// Plans CRUD
	mux.HandleFunc("GET /admin/api/plans", auth.requireAdmin(func(w http.ResponseWriter, r *http.Request) {
		rows, err := db.Query(r.Context(), `SELECT id, name, price, carrier, duration_days, gb, daily_gb, enabled FROM plans ORDER BY id DESC`)
		var list []map[string]any
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var id int64
				var dur int
				var gb, daily float64
				var enabled bool
				var name, price, carrier string
				if rows.Scan(&id, &name, &price, &carrier, &dur, &gb, &daily, &enabled) == nil {
					list = append(list, map[string]any{"id": id, "name": name, "price": price, "carrier": carrier, "duration_days": dur, "gb": gb, "daily_gb": daily, "enabled": enabled})
				}
			}
		}
		if list == nil {
			list = []map[string]any{}
		}
		writeJSON(w, 200, map[string]any{"ok": true, "plans": list})
	}))

	mux.HandleFunc("POST /admin/api/plans", auth.requireAdmin(func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Name         string  `json:"name"`
			Price        string  `json:"price"`
			Carrier      string  `json:"carrier"`
			DurationDays int     `json:"duration_days"`
			GB           float64 `json:"gb"`
			DailyGB      float64 `json:"daily_gb"`
		}
		_ = json.NewDecoder(r.Body).Decode(&b)
		if b.Name == "" {
			writeJSON(w, 400, map[string]any{"ok": false, "error": "Nom requis"})
			return
		}
		if b.DurationDays <= 0 {
			b.DurationDays = 30
		}
		var id int64
		err := db.QueryRow(r.Context(), `INSERT INTO plans (name, price, carrier, duration_days, gb, daily_gb) VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`,
			b.Name, b.Price, b.Carrier, b.DurationDays, b.GB, b.DailyGB).Scan(&id)
		if err != nil {
			writeJSON(w, 500, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "id": id})
	}))

	mux.HandleFunc("DELETE /admin/api/plans/{id}", auth.requireAdmin(func(w http.ResponseWriter, r *http.Request) {
		id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
		_, _ = db.Exec(r.Context(), `DELETE FROM plans WHERE id=$1`, id)
		writeJSON(w, 200, map[string]any{"ok": true})
	}))

	// Codes CRUD (batch generate)
	mux.HandleFunc("GET /admin/api/codes", auth.requireAdmin(func(w http.ResponseWriter, r *http.Request) {
		rows, err := db.Query(r.Context(), `SELECT c.code, COALESCE(p.name,'—'), COALESCE(c.used_by,''), c.created_at::text FROM codes c LEFT JOIN plans p ON p.id=c.plan_id ORDER BY c.created_at DESC LIMIT 100`)
		var list []map[string]any
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var code, pn, usedBy, cr string
				if rows.Scan(&code, &pn, &usedBy, &cr) == nil {
					list = append(list, map[string]any{"code": code, "plan": pn, "used_by": usedBy, "created_at": cr})
				}
			}
		}
		if list == nil {
			list = []map[string]any{}
		}
		writeJSON(w, 200, map[string]any{"ok": true, "codes": list})
	}))

	mux.HandleFunc("POST /admin/api/codes", auth.requireAdmin(func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			PlanID int64 `json:"plan_id"`
			Count  int   `json:"count"`
		}
		_ = json.NewDecoder(r.Body).Decode(&b)
		if b.Count <= 0 || b.Count > 50 {
			b.Count = 1
		}
		var planPtr *int64
		if b.PlanID > 0 {
			planPtr = &b.PlanID
		}
		var generated []string
		for i := 0; i < b.Count; i++ {
			c := genCode9()
			if _, err := db.Exec(r.Context(), `INSERT INTO codes (code, plan_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, c, planPtr); err == nil {
				generated = append(generated, c)
			}
		}
		writeJSON(w, 200, map[string]any{"ok": true, "codes": generated})
	}))

	// Configs CRUD (Codes serveur — real BLKX1 encryption + BLK-USER code)
	mux.HandleFunc("GET /admin/api/configs", auth.requireAdmin(func(w http.ResponseWriter, r *http.Request) {
		rows, err := db.Query(r.Context(), `
			SELECT c.id, COALESCE(c.code9,''), COALESCE(c.hwid,''), COALESCE(c.name,''), COALESCE(c.carrier,''),
			       COALESCE(c.gb,0), COALESCE(c.used_bytes,0), COALESCE(c.state,'actif'), COALESCE(c.exp_ts,0)
			FROM configs c WHERE c.state <> 'deleted' ORDER BY c.id DESC LIMIT 150
		`)
		var list []map[string]any
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var id, used, exp int64
				var gb float64
				var code, hwid, name, carrier, state string
				if rows.Scan(&id, &code, &hwid, &name, &carrier, &gb, &used, &state, &exp) == nil {
					list = append(list, map[string]any{
						"id": id, "code9": code, "hwid": hwid, "name": name, "carrier": carrier,
						"gb": gb, "used_bytes": used, "state": state, "exp_ts": exp,
					})
				}
			}
		}
		if list == nil {
			list = []map[string]any{}
		}
		writeJSON(w, 200, map[string]any{"ok": true, "configs": list})
	}))

	mux.HandleFunc("POST /admin/api/configs", auth.requireAdmin(func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Name     string  `json:"name"`
			HWID     string  `json:"hwid"`
			PlanID   int64   `json:"plan_id"`
			ServerID int64   `json:"server_id"`
			GB       float64 `json:"gb"`
			Days     int     `json:"days"`
		}
		if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
			writeJSON(w, 400, map[string]any{"ok": false, "error": "JSON invalide"})
			return
		}
		hwid := strings.ToUpper(strings.TrimSpace(b.HWID))
		if b.Days <= 0 {
			b.Days = 30
		}
		name := strings.TrimSpace(b.Name)
		if name == "" {
			name = "Devs-Vpn"
		}
		carrier := ""
		gb := b.GB
		srvID := b.ServerID
		ctx := r.Context()
		if b.PlanID > 0 {
			var pName, pCar string
			var pDays int
			var pGB float64
			var pSrv *int64
			if db.QueryRow(ctx, `SELECT name, carrier, duration_days, gb, server_id FROM plans WHERE id=$1`, b.PlanID).
				Scan(&pName, &pCar, &pDays, &pGB, &pSrv) == nil {
				if name == "Devs-Vpn" {
					name = pName
				}
				carrier = pCar
				if gb <= 0 {
					gb = pGB
				}
				if b.Days == 30 && pDays > 0 {
					b.Days = pDays
				}
				if srvID == 0 && pSrv != nil {
					srvID = *pSrv
				}
			}
		}
		expTS := time.Now().Add(time.Duration(b.Days) * 24 * time.Hour).Unix()
		code := genCode9()
		payload := map[string]any{"name": name, "carrier": carrier, "gb": gb, "exp": expTS}
		var srvPtr *int64
		if srvID > 0 {
			srvPtr = &srvID
			var host, sni, proto, user, pass, pl, mode, sCar string
			var port int
			var vlessRaw []byte
			if db.QueryRow(ctx, `SELECT host, port, COALESCE(sni,''), COALESCE(protocol,'vless'), COALESCE(ssh_user,''), COALESCE(ssh_pass,''), COALESCE(payload,''), COALESCE(mode,'ws'), COALESCE(carrier,''), COALESCE(vless_cfg,'{}'::jsonb) FROM servers WHERE id=$1`, srvID).
				Scan(&host, &port, &sni, &proto, &user, &pass, &pl, &mode, &sCar, &vlessRaw) == nil {
				var vless map[string]any
				_ = json.Unmarshal(vlessRaw, &vless)
				if carrier == "" {
					carrier = sCar
				}
				payload["host"] = host
				payload["port"] = port
				payload["sni"] = sni
				payload["protocol"] = proto
				payload["user"] = user
				payload["pass"] = pass
				payload["payload"] = pl
				payload["mode"] = mode
				payload["vless"] = vless
				payload["carrier"] = carrier
			}
		}
		blob := ""
		if hwid != "" {
			if eb, err := encryptBlob(payload, hwid, codePepper); err == nil {
				blob = eb
			}
		}
		var planPtr *int64
		if b.PlanID > 0 {
			planPtr = &b.PlanID
		}
		var newID int64
		err := db.QueryRow(ctx, `
			INSERT INTO configs (hwid, code9, name, carrier, plan_id, server_id, gb, state, exp_ts, blob)
			VALUES ($1,$2,$3,$4,$5,$6,$7,'actif',$8,$9) RETURNING id
		`, hwid, code, name, carrier, planPtr, srvPtr, gb, expTS, blob).Scan(&newID)
		if err != nil {
			writeJSON(w, 500, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		s, _ := auth.get(r)
		logAudit(ctx, db, s.Username, "create_config", code+" ("+name+")")
		writeJSON(w, 200, map[string]any{"ok": true, "id": newID, "code9": code, "name": name, "blob": blob})
	}))

	mux.HandleFunc("DELETE /admin/api/configs/{id}", auth.requireAdmin(func(w http.ResponseWriter, r *http.Request) {
		id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
		_, _ = db.Exec(r.Context(), `UPDATE configs SET state='deleted' WHERE id=$1`, id)
		writeJSON(w, 200, map[string]any{"ok": true})
	}))

	// Devices list
	mux.HandleFunc("GET /admin/api/devices", auth.requireAdmin(func(w http.ResponseWriter, r *http.Request) {
		rows, err := db.Query(r.Context(), `SELECT hwid, platform, version, blocked, last_seen::text FROM devices ORDER BY last_seen DESC LIMIT 150`)
		var list []map[string]any
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var h, pl, v, ls string
				var bl bool
				if rows.Scan(&h, &pl, &v, &bl, &ls) == nil {
					list = append(list, map[string]any{"hwid": h, "platform": pl, "version": v, "blocked": bl, "last_seen": ls})
				}
			}
		}
		if list == nil {
			list = []map[string]any{}
		}
		writeJSON(w, 200, map[string]any{"ok": true, "devices": list})
	}))

	// Resellers CRUD
	mux.HandleFunc("GET /admin/api/resellers", auth.requireAdmin(func(w http.ResponseWriter, r *http.Request) {
		rows, err := db.Query(r.Context(), `SELECT id, username, balance, enabled, created_at::text FROM resellers ORDER BY id DESC`)
		var list []map[string]any
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var id int64
				var u, cr string
				var bal float64
				var en bool
				if rows.Scan(&id, &u, &bal, &en, &cr) == nil {
					list = append(list, map[string]any{"id": id, "username": u, "balance": bal, "enabled": en, "created_at": cr})
				}
			}
		}
		if list == nil {
			list = []map[string]any{}
		}
		writeJSON(w, 200, map[string]any{"ok": true, "resellers": list})
	}))

	// Orders
	mux.HandleFunc("GET /admin/api/orders", auth.requireAdmin(func(w http.ResponseWriter, r *http.Request) {
		rows, err := db.Query(r.Context(), `SELECT o.id, o.hwid, COALESCE(p.name,'—'), o.phone, o.status, o.created_at::text FROM orders o LEFT JOIN plans p ON p.id=o.plan_id ORDER BY o.id DESC LIMIT 100`)
		var list []map[string]any
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var id int64
				var h, p, ph, st, cr string
				if rows.Scan(&id, &h, &p, &ph, &st, &cr) == nil {
					list = append(list, map[string]any{"id": id, "hwid": h, "plan": p, "phone": ph, "status": st, "created_at": cr})
				}
			}
		}
		if list == nil {
			list = []map[string]any{}
		}
		writeJSON(w, 200, map[string]any{"ok": true, "orders": list})
	}))

	// Updates
	mux.HandleFunc("GET /admin/api/updates", auth.requireAdmin(func(w http.ResponseWriter, r *http.Request) {
		rows, err := db.Query(r.Context(), `SELECT platform, latest_version, download_url, changelog, force_update FROM app_updates ORDER BY platform`)
		var list []map[string]any
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var p, v, u, c string
				var f bool
				if rows.Scan(&p, &v, &u, &c, &f) == nil {
					list = append(list, map[string]any{"platform": p, "latest_version": v, "download_url": u, "changelog": c, "force_update": f})
				}
			}
		}
		if list == nil {
			list = []map[string]any{}
		}
		writeJSON(w, 200, map[string]any{"ok": true, "updates": list})
	}))

	// Settings
	mux.HandleFunc("GET /admin/api/settings", auth.requireAdmin(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"ok": true, "settings": getSettingsMap(r.Context(), db)})
	}))

	mux.HandleFunc("POST /admin/api/settings", auth.requireAdmin(func(w http.ResponseWriter, r *http.Request) {
		var b map[string]string
		_ = json.NewDecoder(r.Body).Decode(&b)
		for k, v := range b {
			_, _ = db.Exec(r.Context(), `INSERT INTO app_settings (key, value) VALUES ($1,$2) ON CONFLICT (key) DO UPDATE SET value=$2`, k, v)
		}
		writeJSON(w, 200, map[string]any{"ok": true})
	}))
}
