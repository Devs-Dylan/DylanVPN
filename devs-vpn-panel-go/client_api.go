package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func genPromo(hwid string) string {
	clean := strings.ReplaceAll(hwid, "-", "")
	if len(clean) >= 6 {
		return "DV" + clean[:6]
	}
	return "DV000000"
}

func genCode9() string {
	const chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	seg := func() string {
		b := make([]byte, 4)
		for i := range b {
			n, _ := rand.Int(rand.Reader, big.NewInt(int64(len(chars))))
			b[i] = chars[n.Int64()]
		}
		return string(b)
	}
	return fmt.Sprintf("BLK-USER-%s-%s-%s", seg(), seg(), seg())
}

func parseExpTS(expStr string) int64 {
	s := strings.TrimSpace(expStr)
	if s == "" {
		return 0
	}
	for _, layout := range []string{time.RFC3339, "2006-01-02 15:04:05", "2006-01-02T15:04:05", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.Unix()
		}
	}
	return 0
}

func buildServerEndpoints(ctx context.Context, db *pgxpool.Pool, serverID int64, clientUUID, relayHost string) ([]map[string]any, string, string) {
	var host, sni, proto, user, pass, pl, mode, vlessStr, carrier, sName string
	var port int
	err := db.QueryRow(ctx, `
		SELECT COALESCE(host,''), COALESCE(port,443), COALESCE(sni,''), COALESCE(protocol,'vless'),
		       COALESCE(ssh_user,''), COALESCE(ssh_pass,''), COALESCE(payload,''), COALESCE(mode,'ws'),
		       COALESCE(vless_cfg,''), COALESCE(carrier,''), COALESCE(name,'Devs-Vpn')
		FROM servers WHERE id=$1 LIMIT 1
	`, serverID).Scan(&host, &port, &sni, &proto, &user, &pass, &pl, &mode, &vlessStr, &carrier, &sName)
	if err != nil {
		return nil, "", ""
	}
	var vless map[string]any
	if strings.TrimSpace(vlessStr) != "" {
		_ = json.Unmarshal([]byte(vlessStr), &vless)
	}
	if vless == nil {
		vless = map[string]any{}
	}
	if clientUUID != "" && strings.ToLower(proto) == "vless" {
		vless["uuid"] = clientUUID
		user = clientUUID
	}
	if relayHost != "" {
		vless["host_hdr"] = relayHost
	}
	baseEP := map[string]any{
		"host":     host,
		"port":     port,
		"sni":      sni,
		"protocol": proto,
		"user":     user,
		"pass":     pass,
		"payload":  pl,
		"mode":     mode,
		"vless":    vless,
	}
	eps := []map[string]any{baseEP}
	if extras, ok := vless["extra_hosts"].([]any); ok {
		for _, eh := range extras {
			h, ok := eh.(string)
			if !ok || strings.TrimSpace(h) == "" {
				continue
			}
			vcCopy := map[string]any{}
			for k, v := range vless {
				if k != "extra_hosts" {
					vcCopy[k] = v
				}
			}
			vcCopy["host_hdr"] = strings.TrimSpace(h)
			epCopy := map[string]any{
				"host":     host,
				"port":     port,
				"sni":      sni,
				"protocol": proto,
				"user":     user,
				"pass":     pass,
				"payload":  pl,
				"mode":     mode,
				"vless":    vcCopy,
			}
			eps = append(eps, epCopy)
		}
	}
	if alts, ok := vless["alt_routes"].([]any); ok {
		for _, a := range alts {
			m, ok := a.(map[string]any)
			if !ok {
				continue
			}
			altHost := host
			if h, ok := m["host"].(string); ok && strings.TrimSpace(h) != "" {
				altHost = strings.TrimSpace(h)
			}
			altSni := sni
			if s, ok := m["sni"].(string); ok && strings.TrimSpace(s) != "" {
				altSni = strings.TrimSpace(s)
			}
			altPort := port
			if p, ok := m["port"].(float64); ok && p > 0 {
				altPort = int(p)
			}
			vcCopy := map[string]any{}
			for k, v := range vless {
				if k != "extra_hosts" && k != "alt_routes" {
					vcCopy[k] = v
				}
			}
			if hh, ok := m["host_hdr"].(string); ok && strings.TrimSpace(hh) != "" {
				vcCopy["host_hdr"] = strings.TrimSpace(hh)
			}
			if pth, ok := m["path"].(string); ok && strings.TrimSpace(pth) != "" {
				vcCopy["path"] = strings.TrimSpace(pth)
			}
			if altSni != "" {
				vcCopy["sni"] = altSni
			}
			epCopy := map[string]any{
				"host":     altHost,
				"port":     altPort,
				"sni":      altSni,
				"protocol": proto,
				"user":     user,
				"pass":     pass,
				"payload":  pl,
				"mode":     mode,
				"vless":    vcCopy,
			}
			eps = append(eps, epCopy)
		}
	}
	return eps, carrier, sName
}

func registerClientAPI(mux *http.ServeMux, db *pgxpool.Pool) {
	// POST /api/hello — matched 100% to real cloned Supabase devs_vpn schema
	mux.HandleFunc("POST /api/hello", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			HWID     string `json:"hwid"`
			Platform string `json:"platform"`
			Version  string `json:"version"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, 400, map[string]any{"ok": false, "error": "JSON invalide"})
			return
		}
		hwid := strings.ToUpper(strings.TrimSpace(body.HWID))
		if !hwidRe.MatchString(hwid) {
			writeJSON(w, 400, map[string]any{"ok": false, "error": "HWID invalide"})
			return
		}
		ctx := r.Context()

		var banned bool
		var devMsg string
		_ = db.QueryRow(ctx, `
			INSERT INTO devices (hwid, promo, total, "left", created, platform)
			VALUES ($1,$2,0,0,now()::text,$3)
			ON CONFLICT (hwid) DO UPDATE SET platform=COALESCE(NULLIF(EXCLUDED.platform,''), devices.platform)
			RETURNING COALESCE(banned,false), COALESCE(device_message,'')
		`, hwid, genPromo(hwid), strings.ToLower(body.Platform)).Scan(&banned, &devMsg)
		if banned {
			writeJSON(w, 403, map[string]any{"ok": false, "error": "Appareil bloqué"})
			return
		}

		// Resolve linked owner HWIDs (android_hwid <-> linked_pc_hwid)
		owners := []string{hwid}
		var aHwid, pcHwid string
		if db.QueryRow(ctx, `
			SELECT COALESCE(android_hwid,''), COALESCE(linked_pc_hwid,'')
			FROM user_accounts WHERE upper(android_hwid)=$1 OR upper(linked_pc_hwid)=$1 LIMIT 1
		`, hwid).Scan(&aHwid, &pcHwid) == nil {
			if aHwid != "" && !strings.EqualFold(aHwid, hwid) {
				owners = append(owners, strings.ToUpper(aHwid))
			}
			if pcHwid != "" && !strings.EqualFold(pcHwid, hwid) {
				owners = append(owners, strings.ToUpper(pcHwid))
			}
		}

		rows, err := db.Query(ctx, `
			SELECT c.id, COALESCE(c.server_id,0), COALESCE(c.plan_name, c.client, c.server_name, 'Devs-Vpn'),
			       COALESCE(c.carrier,''), COALESCE(c.gb,0), COALESCE(c.used,0), COALESCE(c.state,'actif'),
			       COALESCE(c.expires,''), COALESCE(c.client_uuid,''), COALESCE(c.relay_host,''), COALESCE(c.rev,1),
			       COALESCE(c.reseller_id,0), COALESCE(c.admin_id,0)
			FROM configs c
			WHERE COALESCE(c.revoked,false) = false
			  AND (
			    upper(COALESCE(c.hwid,'')) = ANY($1)
			    OR EXISTS (SELECT 1 FROM config_devices cd WHERE cd.config_id = c.id AND upper(cd.hwid) = ANY($1))
			  )
			ORDER BY c.id DESC LIMIT 30
		`, owners)

		var superSNI, superHost string
		_ = db.QueryRow(ctx, `SELECT COALESCE(value,'') FROM app_settings WHERE key='super_custom_sni' LIMIT 1`).Scan(&superSNI)
		_ = db.QueryRow(ctx, `SELECT COALESCE(value,'') FROM app_settings WHERE key='super_custom_host' LIMIT 1`).Scan(&superHost)

		var assigned []map[string]any
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var id, srvID, used, resID, admID int64
				var rev int
				var gb float64
				var name, carrier, state, expStr, cUUID, rHost string
				if rows.Scan(&id, &srvID, &name, &carrier, &gb, &used, &state, &expStr, &cUUID, &rHost, &rev, &resID, &admID) != nil {
					continue
				}
				expTS := parseExpTS(expStr)
				// Ne plus envoyer aux appareils les configs expirées, épuisées ou inactives
				if state != "actif" || (expTS > 0 && time.Now().Unix() >= expTS) || (gb > 0 && used >= int64(gb*1073741824)) {
					continue
				}
				eps, srvCar, _ := buildServerEndpoints(ctx, db, srvID, cUUID, rHost)
				// Owner custom SNI/Host priority: reseller -> admin -> super admin
				var ownerSNI, ownerHost string
				if resID > 0 {
					_ = db.QueryRow(ctx, `SELECT COALESCE(custom_sni,''), COALESCE(custom_host,'') FROM resellers WHERE id=$1 LIMIT 1`, resID).Scan(&ownerSNI, &ownerHost)
				}
				if ownerSNI == "" && ownerHost == "" && admID > 0 {
					_ = db.QueryRow(ctx, `SELECT COALESCE(custom_sni,''), COALESCE(custom_host,'') FROM admins WHERE id=$1 LIMIT 1`, admID).Scan(&ownerSNI, &ownerHost)
				}
				if ownerSNI == "" {
					ownerSNI = strings.TrimSpace(superSNI)
				}
				if ownerHost == "" {
					ownerHost = strings.TrimSpace(superHost)
				}
				if (ownerSNI != "" || ownerHost != "") && len(eps) > 0 {
					base := eps[0]
					customEP := map[string]any{}
					for k, v := range base {
						customEP[k] = v
					}
					if ownerSNI != "" {
						customEP["sni"] = ownerSNI
					}
					if ownerHost != "" {
						customEP["host"] = ownerHost
					}
					if vc, ok := base["vless"].(map[string]any); ok {
						vcCopy := map[string]any{}
						for k, v := range vc {
							vcCopy[k] = v
						}
						if ownerSNI != "" {
							vcCopy["sni"] = ownerSNI
						}
						customEP["vless"] = vcCopy
					}
					eps = append([]map[string]any{customEP}, eps...)
				}
				if carrier == "" {
					carrier = srvCar
				}
				payload := map[string]any{
					"cid":     id,
					"name":    name,
					"carrier": carrier,
					"gb":      gb,
					"exp":     expTS,
					"rev":     rev,
				}
				if len(eps) > 0 {
					payload["servers"] = eps
					for k, v := range eps[0] {
						payload[k] = v
					}
				}
				blob, err := encryptBlob(payload, hwid, codePepper)
				if err != nil {
					continue
				}
				assigned = append(assigned, map[string]any{
					"cid":     id,
					"name":    name,
					"plan":    name,
					"carrier": carrier,
					"gb":      gb,
					"used":    used,
					"state":   state,
					"exp":     expTS,
					"rev":     rev,
					"blob":    blob,
				})
			}
		}
		if assigned == nil {
			assigned = []map[string]any{}
		}
		settings := getSettingsMap(ctx, db)
		writeJSON(w, 200, map[string]any{
			"ok":               true,
			"hwid":             hwid,
			"engine":           "go-1.26",
			"device_message":   devMsg,
			"assigned_configs": assigned,
			"socials": map[string]string{
				"telegram": settings["social_telegram"],
				"whatsapp": settings["social_whatsapp"],
			},
		})
	})

	// GET /api/referral/status?hwid=...
	mux.HandleFunc("GET /api/referral/status", func(w http.ResponseWriter, r *http.Request) {
		hwid := strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("hwid")))
		if !hwidRe.MatchString(hwid) {
			writeJSON(w, 400, map[string]any{"ok": false, "error": "HWID invalide"})
			return
		}
		ctx := r.Context()
		var promo, referredBy string
		_ = db.QueryRow(ctx, `SELECT COALESCE(promo,''), COALESCE(referred_by,'') FROM devices WHERE upper(hwid)=$1 LIMIT 1`, hwid).Scan(&promo, &referredBy)
		if promo == "" {
			promo = genPromo(hwid)
		}
		var cnt int64
		_ = db.QueryRow(ctx, `SELECT COUNT(*) FROM devices WHERE upper(referred_by)=upper($1)`, promo).Scan(&cnt)
		writeJSON(w, 200, map[string]any{
			"ok":                   true,
			"promo":                promo,
			"invite_url":           "https://panel.devs-dylan.site/?ref=" + promo,
			"referrals_count":      cnt,
			"paid_referrals_count": 0,
			"total_referral_mb":    cnt * 100,
			"total_bonus_gb":       float64(cnt) * 0.1,
			"referred_by_promo":    referredBy,
		})
	})

	// GET /api/orders/my?hwid=...
	mux.HandleFunc("GET /api/orders/my", func(w http.ResponseWriter, r *http.Request) {
		hwid := strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("hwid")))
		if !hwidRe.MatchString(hwid) {
			writeJSON(w, 400, map[string]any{"ok": false, "error": "HWID invalide"})
			return
		}
		rows, err := db.Query(r.Context(), `
			SELECT id, COALESCE(plan_name,''), COALESCE(sender_phone,''), COALESCE(status,'pending'), COALESCE(created,'')
			FROM orders WHERE upper(hwid)=$1 ORDER BY id DESC LIMIT 30
		`, hwid)
		var out []map[string]any
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var id int64
				var pn, ph, st, cr string
				if rows.Scan(&id, &pn, &ph, &st, &cr) == nil {
					out = append(out, map[string]any{"id": id, "plan": pn, "phone": ph, "status": st, "created_at": cr})
				}
			}
		}
		if out == nil {
			out = []map[string]any{}
		}
		writeJSON(w, 200, map[string]any{"ok": true, "orders": out})
	})
}
