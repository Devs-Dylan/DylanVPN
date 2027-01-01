package main

import (
	"context"
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

func verifyPBKDF2WA(pw, stored string) bool {
	if !strings.HasPrefix(stored, "pbkdf2:") {
		return false
	}
	p := strings.Split(stored, ":")
	if len(p) != 3 {
		return false
	}
	dk, err := pbkdf2.Key(sha256.New, pw, []byte(p[1]), 120000, 32)
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(hex.EncodeToString(dk)), []byte(p[2])) == 1
}

func (b *WABot) getWAResellerSession(ctx context.Context, sender string) int64 {
	m := map[string]int64{}
	_ = json.Unmarshal([]byte(b.getSetting(ctx, "wa_reseller_sessions")), &m)
	return m[strings.TrimSpace(sender)]
}

func (b *WABot) setWAResellerSession(ctx context.Context, sender string, resID int64) {
	m := map[string]int64{}
	_ = json.Unmarshal([]byte(b.getSetting(ctx, "wa_reseller_sessions")), &m)
	k := strings.TrimSpace(sender)
	if resID <= 0 {
		delete(m, k)
	} else {
		m[k] = resID
	}
	raw, _ := json.Marshal(m)
	b.setSetting(ctx, "wa_reseller_sessions", string(raw))
}

func (b *WABot) waResellerMenu(ctx context.Context, resID int64) string {
	var u, disp, sni string
	var cgb, ugb float64
	var vid int64
	var en bool
	if b.db.QueryRow(ctx, `SELECT username, COALESCE(NULLIF(display_name,''),username), COALESCE(credit_gb,0), COALESCE(used_gb,0), COALESCE(vps_id,2), COALESCE(enabled,true), COALESCE(custom_sni,'') FROM devs_vpn.resellers WHERE id=$1`, resID).Scan(&u, &disp, &cgb, &ugb, &vid, &en, &sni) != nil || !en {
		return "⛔ Compte revendeur désactivé ou introuvable."
	}
	rem := cgb - ugb
	if rem < 0 {
		rem = 0
	}
	pct := 0.0
	if cgb > 0 {
		pct = (rem / cgb) * 100.0
	}
	return cardHeader("🤝 PORTAIL REVENDEUR · "+disp) + "\n" +
		fmt.Sprintf("• Login : `%s` · VPS #%d\n• Solde : *%.2f Go* / %.0f Go\n```%s```\n• SNI : `%s`\n\n", u, vid, rem, cgb, bar(pct, 10), sni) +
		"```/npv 5 15 ClientX\n/code orange 10 30 ClientY\n/code mtn500 0.5 14 ClientZ\n/mesconfigs\n/logout```"
}

func (b *WABot) handleWAResellerCmd(ctx context.Context, sender string, resID int64, text string) string {
	parts := strings.Fields(text)
	if len(parts) == 0 {
		return ""
	}
	cmd := strings.ToLower(parts[0])
	switch cmd {
	case "menu", "/start", "/help", "0":
		return b.waResellerMenu(ctx, resID)
	case "/logout":
		b.setWAResellerSession(ctx, sender, 0)
		return "🚪 Déconnecté du portail revendeur."
	case "/mesconfigs":
		rows, _ := b.db.Query(ctx, `SELECT id, COALESCE(NULLIF(client,''),'—'), COALESCE(state,''), COALESCE(used,0), COALESCE(gb,0), COALESCE(code9,'') FROM devs_vpn.configs WHERE reseller_id=$1 ORDER BY id DESC LIMIT 12`, resID)
		var sb strings.Builder
		sb.WriteString(cardHeader("📦 MES CONFIGS") + "\n")
		if rows != nil {
			defer rows.Close()
			for rows.Next() {
				var id, used int64
				var gb float64
				var cli, st, code string
				if rows.Scan(&id, &cli, &st, &used, &gb, &code) == nil {
					sb.WriteString(fmt.Sprintf("• `#%d` *%s* [%s] %s/%gGo\n  `%s`\n", id, cli, st, fmtBytes(used), gb, code))
				}
			}
		}
		return sb.String()
	case "/npv":
		if len(parts) < 4 {
			return "⚠️ Usage : `/npv <go> <jours> <nom>`"
		}
		gb, _ := strconv.ParseFloat(strings.ReplaceAll(parts[1], ",", "."), 64)
		days, _ := strconv.Atoi(parts[2])
		return b.waResellerCreate(ctx, resID, true, "orange", gb, days, strings.Join(parts[3:], " "))
	case "/code":
		if len(parts) < 5 {
			return "⚠️ Usage : `/code <orange|mtn500|mtn1g> <go> <jours> <nom>`"
		}
		gb, _ := strconv.ParseFloat(strings.ReplaceAll(parts[2], ",", "."), 64)
		days, _ := strconv.Atoi(parts[3])
		return b.waResellerCreate(ctx, resID, false, strings.ToLower(parts[1]), gb, days, strings.Join(parts[4:], " "))
	default:
		if strings.HasPrefix(text, "/") {
			return b.waResellerMenu(ctx, resID)
		}
		return ""
	}
}

func (b *WABot) waResellerCreate(ctx context.Context, resID int64, isNPV bool, kind string, gb float64, days int, label string) string {
	var u, sniPerso, hostPerso string
	var cgb, ugb float64
	var vid int64
	var en bool
	if b.db.QueryRow(ctx, `SELECT username, COALESCE(credit_gb,0), COALESCE(used_gb,0), COALESCE(vps_id,2), COALESCE(enabled,true), COALESCE(custom_sni,''), COALESCE(custom_host,'') FROM devs_vpn.resellers WHERE id=$1`, resID).Scan(&u, &cgb, &ugb, &vid, &en, &sniPerso, &hostPerso) != nil || !en {
		return "⛔ Compte revendeur désactivé."
	}
	if cgb-ugb < gb {
		return fmt.Sprintf("⚠️ Crédit insuffisant (%.2f Go restants, %g Go requis).", cgb-ugb, gb)
	}
	var srvID int64
	var srvName, carrier, vlessStr string
	var err error
	if isNPV || kind == "orange" {
		carrier = "orange"
		err = b.db.QueryRow(ctx, `SELECT id, name, COALESCE(vless_cfg,'') FROM devs_vpn.servers WHERE vps_id=$1 AND enabled=true AND lower(protocol)='vless' AND lower(COALESCE(carrier,''))<>'mtn' ORDER BY id LIMIT 1`, vid).Scan(&srvID, &srvName, &vlessStr)
		if err != nil {
			err = b.db.QueryRow(ctx, `SELECT id, name, COALESCE(vless_cfg,'') FROM devs_vpn.servers WHERE enabled=true AND lower(protocol)='vless' AND lower(COALESCE(carrier,''))<>'mtn' ORDER BY id LIMIT 1`).Scan(&srvID, &srvName, &vlessStr)
		}
	} else if kind == "mtn500" {
		carrier = "mtn"
		err = b.db.QueryRow(ctx, `SELECT id, name, COALESCE(vless_cfg,'') FROM devs_vpn.servers WHERE vps_id=$1 AND enabled=true AND name ILIKE '%RAMAN%' LIMIT 1`, vid).Scan(&srvID, &srvName, &vlessStr)
	} else {
		carrier = "mtn"
		err = b.db.QueryRow(ctx, `SELECT id, name, COALESCE(vless_cfg,'') FROM devs_vpn.servers WHERE vps_id=$1 AND enabled=true AND name ILIKE '%MTN1%' LIMIT 1`, vid).Scan(&srvID, &srvName, &vlessStr)
	}
	if err != nil {
		return "❌ Aucun serveur actif."
	}
	uuid, wsHost := "", ""
	if isNPV {
		uuid = randUUID()
		vc := map[string]any{}
		_ = json.Unmarshal([]byte(vlessStr), &vc)
		wsHost = "devs-vpn-relay-turbo.ai.studio"
		if h, ok := vc["host_hdr"].(string); ok && strings.TrimSpace(h) != "" {
			wsHost = strings.TrimSpace(h)
		}
	}
	code := randCode()
	var newID int64
	err = b.db.QueryRow(ctx, `
		INSERT INTO devs_vpn.configs (
			hwid, server_id, server_name, created, expires, revoked, code, gb, down_mbps, up_mbps,
			plan_name, client, code9, state, used, max_users, online_ts, rev, carrier, admin_id, reseller_id, client_uuid, relay_host
		) VALUES (
			'',$1,$2,to_char(now(),'YYYY-MM-DD HH24:MI:SS'),to_char(now()+($3||' days')::interval,'YYYY-MM-DD HH24:MI:SS'),
			false,'',$4,0,0,$5,$6,$7,'actif',0,1,0,1,$8,0,$9,$10,$11
		) RETURNING id
	`, srvID, srvName, strconv.Itoa(days), gb, fmt.Sprintf("Rev %gGo %dj", gb, days), label, code, carrier, resID, uuid, wsHost).Scan(&newID)
	if err != nil {
		return "❌ " + err.Error()
	}
	_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.resellers SET used_gb=used_gb+$2 WHERE id=$1`, resID, gb)
	if isNPV {
		return fmt.Sprintf("✅ *NPV #%d créé* (-%g Go)\n```%s```", newID, gb, b.buildURI(ctx, srvID, uuid, label))
	}
	return fmt.Sprintf("✅ *Code App #%d créé* (-%g Go)\n```%s```", newID, gb, code)
}

func (b *WABot) handleWANPVUnified(ctx context.Context, parts []string) string {
	// Keep shorthand `/npv <gb> <days> <name>` working!
	if len(parts) >= 4 {
		if _, err := strconv.ParseFloat(strings.ReplaceAll(parts[1], ",", "."), 64); err == nil {
			gb, _ := strconv.ParseFloat(strings.ReplaceAll(parts[1], ",", "."), 64)
			days, _ := strconv.Atoi(parts[2])
			return b.createNPV(ctx, gb, days, strings.Join(parts[3:], " "))
		}
	}
	if len(parts) < 2 || strings.ToLower(parts[1]) == "help" || strings.ToLower(parts[1]) == "-h" {
		return cardHeader("🔗 AIDE COMPLÈTE /npv") + "\n" +
			"```/npv 10 30 Jean  (raccourci rapide)\n" +
			"/npv create <go> <dur> <max> <nom> [npv_id]\n" +
			"/npv list [page]\n" +
			"/npv info <id|nom|npv_id>\n" +
			"/npv id <cfg_id> <npv_id>\n" +
			"/npv uri <id> | /npv regen <id>\n" +
			"/npv max <id> <n> | /npv mode <id> <shared|individual>\n" +
			"/npv addgb <id> <go> | /npv ext <id> <dur> | /npv reset <id>\n" +
			"/npv pause|on|off|del <id>\n" +
			"/npv block | /npv unblock```\n> _Durées : 45m, 12h, 30j, 0_"
	}
	sub := strings.ToLower(parts[1])
	switch sub {
	case "create":
		if len(parts) < 6 {
			return "⚠️ Usage : `/npv create <go> <dur> <max> <nom> [npv_id]`"
		}
		gb, _ := strconv.ParseFloat(strings.ReplaceAll(parts[2], ",", "."), 64)
		durSec, durLbl := parseDur(parts[3])
		maxU, _ := strconv.Atoi(parts[4])
		if maxU < 1 {
			maxU = 1
		}
		nm := parts[5]
		npvID := ""
		if len(parts) >= 7 {
			npvID = parts[6]
		}
		var dupID int64
		if b.db.QueryRow(ctx, `SELECT id FROM devs_vpn.configs WHERE revoked=false AND state IN ('actif','pause') AND LOWER(TRIM(COALESCE(client,'')))=LOWER($1) AND COALESCE(client_uuid,'')<>'' LIMIT 1`, nm).Scan(&dupID) == nil {
			return fmt.Sprintf("⚠️ Doublon bloqué : *%s* existe déjà (`#%d`).", nm, dupID)
		}
		var sid int64
		var sname, vlessStr string
		if b.db.QueryRow(ctx, `SELECT s.id, s.name, COALESCE(s.vless_cfg,'') FROM devs_vpn.servers s LEFT JOIN (SELECT server_id, count(*) AS cnt FROM devs_vpn.configs WHERE state='actif' AND NOT COALESCE(revoked,false) AND COALESCE(client_uuid,'')<>'' GROUP BY server_id) c ON c.server_id=s.id WHERE s.enabled=true AND lower(s.protocol)='vless' AND lower(COALESCE(s.carrier,''))<>'mtn' ORDER BY COALESCE(c.cnt,0) ASC, s.last_ok DESC, s.id ASC LIMIT 1`).Scan(&sid, &sname, &vlessStr) != nil {
			return "❌ Aucun serveur VLESS actif."
		}
		vc := map[string]any{}
		_ = json.Unmarshal([]byte(vlessStr), &vc)
		wsHost := "devs-vpn-relay-turbo.ai.studio"
		if h, ok := vc["host_hdr"].(string); ok && strings.TrimSpace(h) != "" {
			wsHost = strings.TrimSpace(h)
		}
		qmode := "individual"
		if maxU > 1 {
			qmode = "shared"
		}
		exp := ""
		if durSec > 0 {
			exp = time.Now().UTC().Add(time.Duration(durSec) * time.Second).Format("2006-01-02 15:04:05")
		}
		uuid := randUUID()
		var nid int64
		err := b.db.QueryRow(ctx, `INSERT INTO devs_vpn.configs (hwid,server_id,server_name,created,expires,revoked,code,gb,down_mbps,up_mbps,plan_name,client,code9,state,used,max_users,online_ts,rev,carrier,admin_id,client_uuid,relay_host,npv_id,quota_mode) VALUES ('',$1,$2,to_char(now(),'YYYY-MM-DD HH24:MI:SS'),$3,false,'',$4,0,0,$5,$6,$7,'actif',0,$8,0,1,'orange',0,$9,$10,$11,$12) RETURNING id`, sid, sname, exp, gb, fmt.Sprintf("NPV %gGo %s", gb, durLbl), nm, randCode(), maxU, uuid, wsHost, npvID, qmode).Scan(&nid)
		if err != nil {
			return "❌ " + err.Error()
		}
		return cardHeader(fmt.Sprintf("✅ NPV #%d CRÉÉ", nid)) + fmt.Sprintf("\n• Client : *%s*\n• Serveur : *%s*\n• Quota : *%g Go* (%s) · %s · Max: *%d*\n\n```%s```", nm, sname, gb, qmode, durLbl, maxU, b.buildURI(ctx, sid, uuid, nm))
	case "list":
		page := 1
		if len(parts) >= 3 {
			if p, err := strconv.Atoi(parts[2]); err == nil && p > 0 {
				page = p
			}
		}
		rows, _ := b.db.Query(ctx, `SELECT id, COALESCE(NULLIF(client,''),'—'), COALESCE(state,''), COALESCE(used,0), COALESCE(gb,0), COALESCE(max_users,1) FROM devs_vpn.configs WHERE COALESCE(client_uuid,'')<>'' ORDER BY id DESC LIMIT 12 OFFSET $1`, (page-1)*12)
		var sb strings.Builder
		sb.WriteString(cardHeader(fmt.Sprintf("🔗 NPV LISTE (P%d)", page)) + "\n")
		if rows != nil {
			defer rows.Close()
			for rows.Next() {
				var id, used, mx int64
				var gb float64
				var cli, st string
				if rows.Scan(&id, &cli, &st, &used, &gb, &mx) == nil {
					sb.WriteString(fmt.Sprintf("• `#%d` *%s* [%s] %s/%gGo max:%d\n", id, cli, st, fmtBytes(used), gb, mx))
				}
			}
		}
		return sb.String()
	case "info":
		if len(parts) < 3 {
			return "⚠️ Usage : `/npv info <id|nom|npv_id>`"
		}
		return b.findText(ctx, strings.Join(parts[2:], " "))
	case "id":
		cid, _ := strconv.ParseInt(parts[2], 10, 64)
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.configs SET npv_id=$2, rev=rev+1 WHERE id=$1`, cid, parts[3])
		return fmt.Sprintf("✅ ID NPV mis à jour sur *#%d*.", cid)
	case "uri":
		cid, _ := strconv.ParseInt(parts[2], 10, 64)
		var sid int64
		var uuid, cli string
		if b.db.QueryRow(ctx, `SELECT server_id, COALESCE(client_uuid,''), COALESCE(NULLIF(client,''),'DevsVpn') FROM devs_vpn.configs WHERE id=$1`, cid).Scan(&sid, &uuid, &cli) != nil || uuid == "" {
			return "❌ Pas une config NPV."
		}
		return "```" + b.buildURI(ctx, sid, uuid, cli) + "```"
	case "regen":
		cid, _ := strconv.ParseInt(parts[2], 10, 64)
		nu := randUUID()
		var sid int64
		var cli string
		if b.db.QueryRow(ctx, `UPDATE devs_vpn.configs SET client_uuid=$2, share_alert='', state='actif', revoked=false, rev=rev+1 WHERE id=$1 RETURNING server_id, COALESCE(NULLIF(client,''),'DevsVpn')`, cid, nu).Scan(&sid, &cli) != nil {
			return "❌ Introuvable."
		}
		return fmt.Sprintf("🔄 *Nouvel UUID #%d*\n```%s```", cid, b.buildURI(ctx, sid, nu, cli))
	case "max":
		cid, _ := strconv.ParseInt(parts[2], 10, 64)
		mx, _ := strconv.Atoi(parts[3])
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.configs SET max_users=$2, rev=rev+1 WHERE id=$1`, cid, mx)
		return fmt.Sprintf("✅ Max appareils *#%d* = *%d*.", cid, mx)
	case "mode":
		cid, _ := strconv.ParseInt(parts[2], 10, 64)
		md := "individual"
		if strings.ToLower(parts[3]) == "shared" {
			md = "shared"
		}
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.configs SET quota_mode=$2, rev=rev+1 WHERE id=$1`, cid, md)
		return fmt.Sprintf("✅ Mode *#%d* = *%s*.", cid, md)
	case "addgb":
		cid, _ := strconv.ParseInt(parts[2], 10, 64)
		g, _ := strconv.ParseFloat(strings.ReplaceAll(parts[3], ",", "."), 64)
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.configs SET gb=gb+$2, state='actif', revoked=false, rev=rev+1 WHERE id=$1`, cid, g)
		return fmt.Sprintf("✅ +%g Go sur *#%d*.", g, cid)
	case "ext":
		cid, _ := strconv.ParseInt(parts[2], 10, 64)
		sec, lbl := parseDur(parts[3])
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.configs SET expires=to_char(GREATEST(now(), COALESCE(NULLIF(expires,'')::timestamp, now())) + ($2 || ' seconds')::interval,'YYYY-MM-DD HH24:MI:SS'), state='actif', revoked=false, rev=rev+1 WHERE id=$1`, cid, strconv.FormatInt(sec, 10))
		return fmt.Sprintf("⏳ +%s sur *#%d*.", lbl, cid)
	case "reset":
		cid, _ := strconv.ParseInt(parts[2], 10, 64)
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.configs SET used=0, share_alert='', state='actif', revoked=false, rev=rev+1 WHERE id=$1`, cid)
		return fmt.Sprintf("🔄 Trafic remis à 0 pour *#%d*.", cid)
	case "pause":
		cid, _ := strconv.ParseInt(parts[2], 10, 64)
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.configs SET state='pause', online_ts=0, rev=rev+1 WHERE id=$1`, cid)
		return fmt.Sprintf("⏸️ *#%d* en pause.", cid)
	case "on":
		cid, _ := strconv.ParseInt(parts[2], 10, 64)
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.configs SET state='actif', revoked=false, share_alert='', rev=rev+1 WHERE id=$1`, cid)
		return fmt.Sprintf("✅ *#%d* réactivée.", cid)
	case "off":
		cid, _ := strconv.ParseInt(parts[2], 10, 64)
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.configs SET state='revoque', revoked=true, online_ts=0, rev=rev+1 WHERE id=$1`, cid)
		return fmt.Sprintf("🚫 *#%d* révoquée.", cid)
	case "del":
		cid, _ := strconv.ParseInt(parts[2], 10, 64)
		_, _ = b.db.Exec(ctx, `DELETE FROM devs_vpn.configs WHERE id=$1`, cid)
		return fmt.Sprintf("🗑️ *#%d* supprimée.", cid)
	case "block":
		b.setNPVBlocked(ctx, true)
		return "🚨 Tous les NPV *BLOQUÉS* (<15s)."
	case "unblock":
		b.setNPVBlocked(ctx, false)
		return "✅ Tous les NPV *DÉBLOQUÉS* (<15s)."
	default:
		return "⚠️ Sous-commande inconnue. Envoie `/npv`."
	}
}

func (b *WABot) handleWADevUnified(ctx context.Context, parts []string) string {
	if len(parts) < 2 || strings.ToLower(parts[1]) == "help" || strings.ToLower(parts[1]) == "-h" {
		return cardHeader("🔑 AIDE COMPLÈTE /dev") + "\n" +
			"```/dev create <srv_id|auto> <go> <dur> <max> <nom|hwid> [daily]\n" +
			"/dev list [page]\n" +
			"/dev info <id|nom|code|hwid>\n" +
			"/dev max <id> <n> | /dev mode <id> <shared|individual>\n" +
			"/dev addgb <id> <go> | /dev ext <id> <dur> | /dev reset <id>\n" +
			"/dev pause|on|off|del <id>\n" +
			"/dev kick|ban|unban <hwid>\n" +
			"/dev msg <hwid> <texte>```\n> _Durées : 45m, 12h, 30j, 0_"
	}
	sub := strings.ToLower(parts[1])
	switch sub {
	case "create":
		if len(parts) < 7 {
			return "⚠️ Usage : `/dev create <srv_id|auto> <go> <dur> <max> <nom|hwid> [daily]`"
		}
		rewritten := append([]string{"/create", "app"}, parts[2:]...)
		out, _ := b.handleExtendedCmd(ctx, "/create", rewritten, strings.Join(rewritten, " "))
		return out
	case "list":
		page := 1
		if len(parts) >= 3 {
			if p, err := strconv.Atoi(parts[2]); err == nil && p > 0 {
				page = p
			}
		}
		rows, _ := b.db.Query(ctx, `SELECT id, COALESCE(NULLIF(client,''),'—'), COALESCE(state,''), COALESCE(used,0), COALESCE(gb,0), COALESCE(max_users,1) FROM devs_vpn.configs WHERE COALESCE(client_uuid,'')='' ORDER BY id DESC LIMIT 12 OFFSET $1`, (page-1)*12)
		var sb strings.Builder
		sb.WriteString(cardHeader(fmt.Sprintf("🔑 DEV LISTE (P%d)", page)) + "\n")
		if rows != nil {
			defer rows.Close()
			for rows.Next() {
				var id, used, mx int64
				var gb float64
				var cli, st string
				if rows.Scan(&id, &cli, &st, &used, &gb, &mx) == nil {
					sb.WriteString(fmt.Sprintf("• `#%d` *%s* [%s] %s/%gGo max:%d\n", id, cli, st, fmtBytes(used), gb, mx))
				}
			}
		}
		return sb.String()
	case "info":
		return b.findText(ctx, strings.Join(parts[2:], " "))
	case "max", "mode", "addgb", "ext", "reset", "pause", "on", "off", "del":
		return b.handleWANPVUnified(ctx, parts)
	case "kick":
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.devices SET force_kick=true WHERE hwid=$1`, parts[2])
		return "👢 Kick envoyé à `" + parts[2] + "`"
	case "ban":
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.devices SET banned=true, force_kick=true WHERE hwid=$1`, parts[2])
		return "⛔ Banni : `" + parts[2] + "`"
	case "unban":
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.devices SET banned=false WHERE hwid=$1`, parts[2])
		return "✅ Débanni : `" + parts[2] + "`"
	case "msg":
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.devices SET device_message=$2 WHERE hwid=$1`, parts[2], strings.Join(parts[3:], " "))
		return "📩 Message envoyé à `" + parts[2] + "`"
	default:
		return "⚠️ Sous-commande inconnue. Envoie `/dev`."
	}
}
