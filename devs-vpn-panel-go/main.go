package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	hwidRe     = regexp.MustCompile(`^[A-F0-9]{4}-[A-F0-9]{4}-[A-F0-9]{4}-[A-F0-9]{4}$`)
	codePepper = envOr("CODE_PEPPER", "DevsVpn_2026_Pepper_9xK4mQ2z")
	startTime  = time.Now()
)

func envOr(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions {
			w.Header().Set("Access-Control-Allow-Origin", "*")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func getSettingsMap(ctx context.Context, db *pgxpool.Pool) map[string]string {
	out := map[string]string{}
	rows, err := db.Query(ctx, `SELECT key, COALESCE(value,'') FROM app_settings`)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var k, v string
		if rows.Scan(&k, &v) == nil {
			out[k] = v
		}
	}
	return out
}

func main() {
	listenAddr := envOr("LISTEN_ADDR", "127.0.0.1:8080")
	dbURL := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	if dbURL == "" {
		log.Fatal("DATABASE_URL requis")
	}

	cfg, err := pgxpool.ParseConfig(dbURL)
	if err != nil {
		log.Fatalf("DATABASE_URL invalide: %v", err)
	}
	cfg.MaxConns = 12
	cfg.MinConns = 2
	cfg.MaxConnLifetime = 30 * time.Minute
	cfg.ConnConfig.RuntimeParams["search_path"] = "devs_vpn,public"

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	db, err := pgxpool.NewWithConfig(ctx, cfg)
	cancel()
	if err != nil {
		log.Fatalf("Connexion Postgres échouée: %v", err)
	}
	defer db.Close()

	seedDefaultAdmin(context.Background(), db)
	auth := newAuthStore()
	mux := http.NewServeMux()
	registerClientAPI(mux, db)
	registerAdminAPI(mux, db, auth)

	// Root status dashboard (Phase 1 preview)
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "Route introuvable"})
			return
		}
		var configs, devices, servers, plans int64
		_ = db.QueryRow(r.Context(), `SELECT COUNT(*) FROM configs`).Scan(&configs)
		_ = db.QueryRow(r.Context(), `SELECT COUNT(*) FROM devices`).Scan(&devices)
		_ = db.QueryRow(r.Context(), `SELECT COUNT(*) FROM servers WHERE enabled=true`).Scan(&servers)
		_ = db.QueryRow(r.Context(), `SELECT COUNT(*) FROM plans WHERE enabled=true`).Scan(&plans)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, `<!doctype html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Devs-Vpn Panel Go</title><style>body{margin:0;background:#07060d;color:#f5f4fa;font-family:system-ui,sans-serif;display:grid;place-items:center;min-height:100vh;padding:24px}.card{max-width:560px;width:100%%;background:#120f1e;border:1px solid rgba(192,132,252,.35);border-radius:20px;padding:28px;box-shadow:0 20px 60px rgba(0,0,0,.5)}h1{margin:0 0 6px;font-size:24px}.tag{color:#c084fc;font-size:13px;margin-bottom:20px}.grid{display:grid;grid-template-columns:1fr 1fr;gap:12px}.box{background:#1b162d;border-radius:14px;padding:14px}.box b{display:block;font-size:26px;color:#fff}.box span{font-size:12px;color:#9e9bb3}.ok{color:#4ade80;font-size:13px;margin-top:18px}</style></head><body><div class="card"><h1>⚡ Devs-Vpn Panel Go</h1><div class="tag">Backend Go 1.26 · VPS #2 · Phase 1 active</div><div class="grid"><div class="box"><b>%d</b><span>Configurations</span></div><div class="box"><b>%d</b><span>Appareils</span></div><div class="box"><b>%d</b><span>Serveurs actifs</span></div><div class="box"><b>%d</b><span>Forfaits actifs</span></div></div><div class="ok">● Postgres connecté · Uptime %s</div></div></body></html>`,
			configs, devices, servers, plans, time.Since(startTime).Truncate(time.Second))
	})

	// GET /api/ping
	mux.HandleFunc("GET /api/ping", func(w http.ResponseWriter, r *http.Request) {
		t0 := time.Now()
		var one int
		err := db.QueryRow(r.Context(), `SELECT 1`).Scan(&one)
		writeJSON(w, 200, map[string]any{
			"ok":     err == nil,
			"engine": "go-1.26",
			"dbMs":   time.Since(t0).Milliseconds(),
			"ts":     time.Now().Unix(),
		})
	})

	// GET /api/status
	mux.HandleFunc("GET /api/status", func(w http.ResponseWriter, r *http.Request) {
		var configs, devices, online int64
		_ = db.QueryRow(r.Context(), `SELECT COUNT(*) FROM configs`).Scan(&configs)
		_ = db.QueryRow(r.Context(), `SELECT COUNT(*) FROM devices`).Scan(&devices)
		_ = db.QueryRow(r.Context(), `SELECT COUNT(*) FROM config_online`).Scan(&online)
		writeJSON(w, 200, map[string]any{
			"ok":        true,
			"engine":    "devs-vpn-panel-go",
			"uptimeSec": int64(time.Since(startTime).Seconds()),
			"configs":   configs,
			"devices":   devices,
			"online":    online,
		})
	})

	// GET /api/app-update?platform=android|ubuntu|windows
	mux.HandleFunc("GET /api/app-update", func(w http.ResponseWriter, r *http.Request) {
		plat := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("platform")))
		if plat == "" {
			plat = "android"
		}
		var latest, minVer, url, changelog, sha, updatedAt string
		var force bool
		err := db.QueryRow(r.Context(), `
			SELECT COALESCE(latest_version,''), COALESCE(min_version,''), COALESCE(force_update,false),
			       COALESCE(download_url,''), COALESCE(changelog,''), COALESCE(sha256,''), COALESCE(updated_at,'')
			FROM app_updates WHERE lower(platform)=$1 LIMIT 1
		`, plat).Scan(&latest, &minVer, &force, &url, &changelog, &sha, &updatedAt)
		if err != nil {
			writeJSON(w, 200, map[string]any{"ok": false, "error": "plateforme introuvable"})
			return
		}
		writeJSON(w, 200, map[string]any{
			"ok":             true,
			"platform":       plat,
			"latest_version": latest,
			"min_version":    minVer,
			"force_update":   force,
			"download_url":   url,
			"changelog":      changelog,
			"sha256":         sha,
			"updated_at":     updatedAt,
		})
	})

	// GET /api/plans
	mux.HandleFunc("GET /api/plans", func(w http.ResponseWriter, r *http.Request) {
		rows, err := db.Query(r.Context(), `
			SELECT id, COALESCE(name,''), COALESCE(price,''), COALESCE(badge_color,'#8b5cf6'),
			       COALESCE(description,''), COALESCE(duration_days,0), COALESCE(gb,0),
			       COALESCE(daily_gb,0), COALESCE(carrier,''), COALESCE(server_id,0), COALESCE(max_users,1)
			FROM plans WHERE enabled=true ORDER BY id ASC
		`)
		if err != nil {
			writeJSON(w, 500, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		defer rows.Close()
		var list []map[string]any
		for rows.Next() {
			var id, serverID int64
			var dur, maxU int
			var gb, dailyGB float64
			var name, price, badge, desc, carrier string
			if err := rows.Scan(&id, &name, &price, &badge, &desc, &dur, &gb, &dailyGB, &carrier, &serverID, &maxU); err == nil {
				list = append(list, map[string]any{
					"id":            id,
					"name":          name,
					"price":         price,
					"badge_color":   badge,
					"description":   desc,
					"duration_days": dur,
					"gb":            gb,
					"daily_gb":      dailyGB,
					"carrier":       carrier,
					"server_id":     serverID,
					"max_users":     maxU,
				})
			}
		}
		if list == nil {
			list = []map[string]any{}
		}
		writeJSON(w, 200, map[string]any{"ok": true, "plans": list})
	})

	// GET /api/account/me?hwid=...
	mux.HandleFunc("GET /api/account/me", func(w http.ResponseWriter, r *http.Request) {
		hwid := strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("hwid")))
		if !hwidRe.MatchString(hwid) {
			writeJSON(w, 400, map[string]any{"ok": false, "error": "HWID invalide"})
			return
		}
		var fullName, phone, androidHwid, linkedPC, promo string
		err := db.QueryRow(r.Context(), `
			SELECT COALESCE(full_name,''), COALESCE(phone,''), COALESCE(android_hwid,''), COALESCE(linked_pc_hwid,''), COALESCE(promo_code,'')
			FROM user_accounts WHERE upper(android_hwid)=$1 OR upper(linked_pc_hwid)=$1 LIMIT 1
		`, hwid).Scan(&fullName, &phone, &androidHwid, &linkedPC, &promo)
		if err != nil {
			writeJSON(w, 200, map[string]any{"ok": true, "account": map[string]any{"hwid": hwid, "linked_pc_hwid": ""}})
			return
		}
		writeJSON(w, 200, map[string]any{
			"ok": true,
			"account": map[string]any{
				"hwid":           hwid,
				"full_name":      fullName,
				"phone":          phone,
				"android_hwid":   androidHwid,
				"linked_pc_hwid": linkedPC,
				"promo_code":     promo,
			},
		})
	})

	// GET /api/stats/summary
	mux.HandleFunc("GET /api/stats/summary", func(w http.ResponseWriter, r *http.Request) {
		var configs, devices, servers, plans, resellers, orders int64
		_ = db.QueryRow(r.Context(), `SELECT COUNT(*) FROM configs`).Scan(&configs)
		_ = db.QueryRow(r.Context(), `SELECT COUNT(*) FROM devices`).Scan(&devices)
		_ = db.QueryRow(r.Context(), `SELECT COUNT(*) FROM servers WHERE enabled=true`).Scan(&servers)
		_ = db.QueryRow(r.Context(), `SELECT COUNT(*) FROM plans WHERE enabled=true`).Scan(&plans)
		_ = db.QueryRow(r.Context(), `SELECT COUNT(*) FROM resellers`).Scan(&resellers)
		_ = db.QueryRow(r.Context(), `SELECT COUNT(*) FROM orders`).Scan(&orders)
		settings := getSettingsMap(r.Context(), db)
		writeJSON(w, 200, map[string]any{
			"ok":        true,
			"engine":    "go-1.26",
			"configs":   configs,
			"devices":   devices,
			"servers":   servers,
			"plans":     plans,
			"resellers": resellers,
			"orders":    orders,
			"socials": map[string]string{
				"telegram": settings["social_telegram"],
				"whatsapp": settings["social_whatsapp"],
			},
		})
	})

	srv := &http.Server{
		Addr:         listenAddr,
		Handler:      withCORS(mux),
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 15 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	go func() {
		log.Printf("Devs-Vpn Panel Go actif sur %s", listenAddr)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("Erreur HTTP: %v", err)
		}
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutCancel()
	_ = srv.Shutdown(shutCtx)
}
