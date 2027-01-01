package main

import (
	"context"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func hashPW(pw string) string {
	saltBytes := make([]byte, 16)
	_, _ = rand.Read(saltBytes)
	salt := hex.EncodeToString(saltBytes)
	dk, err := pbkdf2.Key(sha256.New, pw, []byte(salt), 120000, 32)
	if err != nil {
		return ""
	}
	return "pbkdf2:" + salt + ":" + hex.EncodeToString(dk)
}

func randPromoCode() string {
	const alpha = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	b := make([]byte, 8)
	buf := make([]byte, 8)
	_, _ = rand.Read(buf)
	for i := range b {
		b[i] = alpha[int(buf[i])%len(alpha)]
	}
	return "DEVS-" + string(b)
}

func (b *WABot) logAudit(ctx context.Context, action, target, detail string) {
	_, _ = b.db.Exec(ctx, `
		INSERT INTO devs_vpn.audit_logs (action, target, detail, created, admin_id)
		VALUES ($1,$2,$3,to_char(now(),'YYYY-MM-DD HH24:MI:SS'),0)
	`, action, target, detail)
}

func (b *WABot) buildURI(ctx context.Context, srvID int64, uuid, label string) string {
	var srvPort int64
	var srvHost, srvSni, vlessStr string
	if b.db.QueryRow(ctx, `SELECT host, port, COALESCE(sni,''), COALESCE(vless_cfg,'') FROM devs_vpn.servers WHERE id=$1`, srvID).Scan(&srvHost, &srvPort, &srvSni, &vlessStr) != nil {
		return ""
	}
	if s := b.getSetting(ctx, "super_custom_sni"); s != "" {
		srvSni = s
	}
	if h := b.getSetting(ctx, "super_custom_host"); h != "" {
		srvHost = h
	}
	vc := map[string]any{}
	_ = json.Unmarshal([]byte(vlessStr), &vc)
	wsHost := "devs-vpn-relay-turbo.ai.studio"
	if h, ok := vc["host_hdr"].(string); ok && strings.TrimSpace(h) != "" {
		wsHost = strings.TrimSpace(h)
	}
	path := "/vless"
	if p, ok := vc["path"].(string); ok && strings.TrimSpace(p) != "" {
		path = strings.TrimSpace(p)
	}
	return fmt.Sprintf("vless://%s@%s:%d?encryption=none&security=tls&sni=%s&fp=chrome&alpn=http/1.1&allowInsecure=1&verifyPeerCertByName=%s&type=ws&host=%s&path=%s#%s",
		uuid, srvHost, srvPort, url.QueryEscape(srvSni), url.QueryEscape(srvHost), url.QueryEscape(wsHost), url.QueryEscape(path), url.QueryEscape(label))
}

func parseDur(raw string) (int64, string) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" || s == "0" || s == "inf" {
		return 0, "Illimitée"
	}
	mult := int64(86400)
	unit := "j"
	if strings.HasSuffix(s, "m") {
		mult = 60
		unit = "m"
		s = s[:len(s)-1]
	} else if strings.HasSuffix(s, "h") {
		mult = 3600
		unit = "h"
		s = s[:len(s)-1]
	} else if strings.HasSuffix(s, "j") || strings.HasSuffix(s, "d") {
		s = s[:len(s)-1]
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || v <= 0 {
		return 0, "Illimitée"
	}
	return v * mult, fmt.Sprintf("%d%s", v, unit)
}

func (b *WABot) handleExtendedCmd(ctx context.Context, cmd string, parts []string, raw string) (string, bool) {
	switch cmd {
	// Full menu with ALL Telegram parity commands
	case "/all", "/aide", "aide":
		return cardHeader("📖 TOUTES LES COMMANDES") + "\n" +
			"*📊 Supervision*\n" +
			"`1` `/status` · `2` `/active` · `3` `/online` · `4` `/top` · `8` `/stats` · `/audit`\n\n" +
			"*➕ Création*\n" +
			"`/npv <go> <j> <nom>` *(auto VPS #2/#3)*\n" +
			"`/create <app|npv> <srv_id|auto> <go> <dur> <max> <nom|hwid> [daily]`\n" +
			"`/code <orange|ossh|mtn500|mtn1g> <vps> <go> <j> [nom]`\n\n" +
			"*📦 Configs*\n" +
			"`/configs [page]` · `/find <q>` · `/cfg <id>` · `/cfgdevs <id>`\n" +
			"`/revoke` · `/unrevoke` · `/pause` · `/resetused` · `/clone` · `/uri` · `/del <id>`\n" +
			"`/addgb <id> <go>` · `/extend <id> <j>` · `/editcfg <id> <champ> <val>`\n\n" +
			"*👥 Groupes*\n" +
			"`/groups` · `/grp <id>` · `/grpnew <nom> <vps>` · `/grpadd <gid> <hwid>` · `/grprm <gid> <hwid>` · `/grpdel <gid>`\n\n" +
			"*📱 Appareils*\n" +
			"`/device <hwid>` · `/kick` · `/ban` · `/unban` · `/msg <hwid> <txt>` · `/note <hwid> <txt>`\n\n" +
			"*💎 Forfaits & Codes MB*\n" +
			"`/plans` · `/plannew Nom|Prix|Go|J|car|max` · `/plantog <id> <on|off>` · `/plandel <id>`\n" +
			"`/codes` · `/codenew <mb> [note]` · `/codedel <code>`\n\n" +
			"*🤝 Revendeurs & 👮 Admins B*\n" +
			"`/resellers` · `/res <id>` · `/resnew <u pw go vps [nom]>` · `/resadd` · `/resset` · `/ressni` · `/resvps` · `/restog` · `/resrst` · `/resdel`\n" +
			"`/admins` · `/adm <id>` · `/admnew <u pw go vps [nom]>` · `/admadd` · `/admsni` · `/admvps` · `/admtog` · `/admrst` · `/admdel`\n\n" +
			"*🌐 Serveurs, Demandes, Pubs, Apps, SNI*\n" +
			"`/servers` · `/srv <id>` · `/srvtog` · `/srvfail` · `/srvedit <id> <sni|host|port|payload> <val>`\n" +
			"`/pending` · `/ordok` · `/ordrej` · `/supdone` · `/rreqok` · `/rreqrej`\n" +
			"`/ads` · `/adok` · `/adrej` · `/versions` · `/verforce` · `/veredit`\n" +
			"`/sni` · `/setsni` · `/sethost` · `/clearsni`\n\n" +
			"*🚨 Urgence (VPS #1 + #2 + Site Download)*\n" +
			"`/urgence` *(avec `CONFIRM` obligatoire)*", true

	// Full config creation: /create <app|npv> <srv_id|auto> <gb> <dur> <max> <nom|hwid> [daily]
	case "/create":
		if len(parts) < 7 {
			return "⚠️ Usage :\n```/create app|npv srv_id|auto gb durée max nom|hwid [daily_gb]```\nEx :\n```/create npv auto 10 30j 1 Dylan\n/create app 66 5 12h 3 C531-FB53-20D5-8D05```", true
		}
		mode := strings.ToLower(parts[1])
		srvArg := strings.ToLower(parts[2])
		gb, _ := strconv.ParseFloat(strings.ReplaceAll(parts[3], ",", "."), 64)
		durSec, durLbl := parseDur(parts[4])
		maxU, _ := strconv.Atoi(parts[5])
		if maxU <= 0 {
			maxU = 1
		}
		target := parts[6]
		dailyGB := 0.0
		if len(parts) >= 8 {
			dailyGB, _ = strconv.ParseFloat(strings.ReplaceAll(parts[7], ",", "."), 64)
		}
		var srvID int64
		var srvName, carrier, vlessStr string
		if srvArg == "auto" {
			err := b.db.QueryRow(ctx, `
				SELECT s.id, s.name, COALESCE(s.carrier,'orange'), COALESCE(s.vless_cfg,'')
				FROM devs_vpn.servers s
				LEFT JOIN (SELECT server_id, count(*) AS cnt FROM devs_vpn.configs WHERE state='actif' AND NOT COALESCE(revoked,false) GROUP BY server_id) c ON c.server_id=s.id
				WHERE s.enabled=true AND lower(s.protocol)='vless' AND lower(COALESCE(s.carrier,''))<>'mtn'
				ORDER BY COALESCE(c.cnt,0) ASC, s.id ASC LIMIT 1
			`).Scan(&srvID, &srvName, &carrier, &vlessStr)
			if err != nil {
				return "❌ Aucun serveur actif.", true
			}
		} else {
			sid, _ := strconv.ParseInt(srvArg, 10, 64)
			if b.db.QueryRow(ctx, `SELECT id, name, COALESCE(carrier,'orange'), COALESCE(vless_cfg,'') FROM devs_vpn.servers WHERE id=$1`, sid).Scan(&srvID, &srvName, &carrier, &vlessStr) != nil {
				return "❌ Serveur introuvable.", true
			}
		}
		hwid, cli := "", target
		if strings.Count(target, "-") == 3 && len(target) >= 16 {
			hwid = strings.ToUpper(target)
		}
		exp := ""
		if durSec > 0 {
			exp = time.Now().UTC().Add(time.Duration(durSec) * time.Second).Format("2006-01-02 15:04:05")
		}
		uuid, relay := "", ""
		if mode == "npv" {
			uuid = randUUID()
			vc := map[string]any{}
			_ = json.Unmarshal([]byte(vlessStr), &vc)
			relay = "devs-vpn-relay-turbo.ai.studio"
			if h, ok := vc["host_hdr"].(string); ok && strings.TrimSpace(h) != "" {
				relay = strings.TrimSpace(h)
			}
		}
		qmode := "total"
		if dailyGB > 0 {
			qmode = "daily"
		}
		code := randCode()
		var newID int64
		err := b.db.QueryRow(ctx, `
			INSERT INTO devs_vpn.configs (
				hwid, server_id, server_name, created, expires, revoked, code, gb, daily_gb,
				down_mbps, up_mbps, plan_name, client, code9, state, used, max_users,
				online_ts, rev, carrier, admin_id, client_uuid, relay_host, quota_mode
			) VALUES (
				$1,$2,$3,to_char(now(),'YYYY-MM-DD HH24:MI:SS'),$4,false,'',$5,$6,
				0,0,$7,$8,$9,'actif',0,$10,0,1,$11,0,$12,$13,$14
			) RETURNING id
		`, hwid, srvID, srvName, exp, gb, dailyGB, fmt.Sprintf("WA %g Go · %s", gb, durLbl), cli, code, maxU, carrier, uuid, relay, qmode).Scan(&newID)
		if err != nil {
			return "❌ " + err.Error(), true
		}
		out := cardHeader(fmt.Sprintf("✅ CONFIG #%d CRÉÉE", newID)) + "\n" +
			fmt.Sprintf("• Serveur : *%s*\n• Client : *%s*\n• Quota : *%g Go* (%s) · Durée : *%s* · Max : *%d*\n", srvName, cli, gb, qmode, durLbl, maxU)
		if mode == "npv" {
			out += "\n```" + b.buildURI(ctx, srvID, uuid, cli) + "```"
		} else {
			out += "\n```" + code + "```"
		}
		return out, true

	// Configs list & advanced actions
	case "/configs":
		page := 1
		if len(parts) >= 2 {
			if p, err := strconv.Atoi(parts[1]); err == nil && p > 0 {
				page = p
			}
		}
		off := (page - 1) * 10
		rows, err := b.db.Query(ctx, `SELECT id, COALESCE(NULLIF(client,''),'—'), COALESCE(state,''), COALESCE(used,0), COALESCE(gb,0), COALESCE(client_uuid,'') FROM devs_vpn.configs ORDER BY id DESC LIMIT 10 OFFSET $1`, off)
		if err != nil {
			return "❌ " + err.Error(), true
		}
		defer rows.Close()
		var sb strings.Builder
		sb.WriteString(cardHeader(fmt.Sprintf("📦 CONFIGS (PAGE %d)", page)) + "\n")
		for rows.Next() {
			var id, used int64
			var gb float64
			var cli, st, uuid string
			if rows.Scan(&id, &cli, &st, &used, &gb, &uuid) == nil {
				t := "APP"
				if uuid != "" {
					t = "NPV"
				}
				sb.WriteString(fmt.Sprintf("• `#%d` *%s* [%s·%s] %s/%gGo\n", id, cli, t, st, fmtBytes(used), gb))
			}
		}
		sb.WriteString(fmt.Sprintf("\n> _Page suivante : `/configs %d` · Fiche : `/cfg <id>`_", page+1))
		return sb.String(), true
	case "/cfg":
		if len(parts) < 2 {
			return "⚠️ Usage : `/cfg <id>`", true
		}
		return b.findText(ctx, parts[1]), true
	case "/pause":
		if len(parts) < 2 {
			return "⚠️ Usage : `/pause <id>`", true
		}
		id, _ := strconv.ParseInt(parts[1], 10, 64)
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.configs SET state='pause', rev=rev+1 WHERE id=$1`, id)
		return fmt.Sprintf("⏸️ Config *#%d* en pause.", id), true
	case "/editcfg":
		if len(parts) < 4 {
			return "⚠️ Usage : `/editcfg <id> <client|hwid|gb|daily_gb|max_users|speed> <valeur>`", true
		}
		id, _ := strconv.ParseInt(parts[1], 10, 64)
		field := strings.ToLower(parts[2])
		val := strings.Join(parts[3:], " ")
		switch field {
		case "client":
			_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.configs SET client=$2, rev=rev+1 WHERE id=$1`, id, val)
		case "hwid":
			_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.configs SET hwid=$2, rev=rev+1 WHERE id=$1`, id, val)
		case "gb":
			g, _ := strconv.ParseFloat(val, 64)
			_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.configs SET gb=$2, rev=rev+1 WHERE id=$1`, id, g)
		case "daily_gb":
			g, _ := strconv.ParseFloat(val, 64)
			_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.configs SET daily_gb=$2, rev=rev+1 WHERE id=$1`, id, g)
		case "max_users":
			m, _ := strconv.Atoi(val)
			_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.configs SET max_users=$2, rev=rev+1 WHERE id=$1`, id, m)
		case "speed":
			f := strings.Fields(val)
			dn, up := 0, 0
			if len(f) >= 1 {
				dn, _ = strconv.Atoi(f[0])
			}
			if len(f) >= 2 {
				up, _ = strconv.Atoi(f[1])
			}
			_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.configs SET down_mbps=$2, up_mbps=$3, rev=rev+1 WHERE id=$1`, id, dn, up)
		default:
			return "⚠️ Champ invalide.", true
		}
		return fmt.Sprintf("✅ Config *#%d* (`%s`) mise à jour.", id, field), true
	case "/clone":
		if len(parts) < 2 {
			return "⚠️ Usage : `/clone <id>`", true
		}
		id, _ := strconv.ParseInt(parts[1], 10, 64)
		var nid int64
		err := b.db.QueryRow(ctx, `
			INSERT INTO devs_vpn.configs (hwid,server_id,server_name,created,expires,revoked,code,gb,daily_gb,down_mbps,up_mbps,plan_name,client,code9,state,used,max_users,online_ts,rev,carrier,admin_id,client_uuid,relay_host,quota_mode)
			SELECT '',server_id,server_name,to_char(now(),'YYYY-MM-DD HH24:MI:SS'),expires,false,'',gb,daily_gb,down_mbps,up_mbps,plan_name,client||' (clone)',$2,'actif',0,max_users,0,1,carrier,admin_id,CASE WHEN COALESCE(client_uuid,'')<>'' THEN $3 ELSE '' END,relay_host,quota_mode
			FROM devs_vpn.configs WHERE id=$1 RETURNING id
		`, id, randCode(), randUUID()).Scan(&nid)
		if err != nil {
			return "❌ " + err.Error(), true
		}
		return fmt.Sprintf("✅ Config `#%d` clonée → *#%d*.", id, nid), true
	case "/uri":
		if len(parts) < 2 {
			return "⚠️ Usage : `/uri <id>`", true
		}
		id, _ := strconv.ParseInt(parts[1], 10, 64)
		var sid int64
		var uuid, cli string
		if b.db.QueryRow(ctx, `SELECT server_id, COALESCE(client_uuid,''), COALESCE(NULLIF(client,''),'DevsVpn') FROM devs_vpn.configs WHERE id=$1`, id).Scan(&sid, &uuid, &cli) != nil || uuid == "" {
			return "⚠️ Pas un lien NPV.", true
		}
		return "🔗 *VLESS #" + parts[1] + "*\n```" + b.buildURI(ctx, sid, uuid, cli) + "```", true
	case "/cfgdevs":
		if len(parts) < 2 {
			return "⚠️ Usage : `/cfgdevs <id>`", true
		}
		id, _ := strconv.ParseInt(parts[1], 10, 64)
		rows, _ := b.db.Query(ctx, `SELECT hwid, COALESCE(used,0) FROM devs_vpn.config_devices WHERE config_id=$1 LIMIT 20`, id)
		var sb strings.Builder
		sb.WriteString(fmt.Sprintf("📱 *APPAREILS · CONFIG #%d*\n", id))
		if rows != nil {
			defer rows.Close()
			for rows.Next() {
				var hw string
				var u int64
				if rows.Scan(&hw, &u) == nil {
					sb.WriteString(fmt.Sprintf("• `%s` (%s)\n", hw, fmtBytes(u)))
				}
			}
		}
		return sb.String(), true

	// Groups CRUD
	case "/groups":
		rows, _ := b.db.Query(ctx, `SELECT g.id, g.name, COALESCE(g.vps_id,1), (SELECT count(*) FROM devs_vpn.group_members gm WHERE gm.group_id=g.id) FROM devs_vpn.groups g ORDER BY g.id DESC LIMIT 20`)
		var sb strings.Builder
		sb.WriteString(cardHeader("👥 GROUPES DE CLIENTS") + "\n")
		if rows != nil {
			defer rows.Close()
			for rows.Next() {
				var id, vid, mc int64
				var nm string
				if rows.Scan(&id, &nm, &vid, &mc) == nil {
					sb.WriteString(fmt.Sprintf("• `#%d` *%s* · VPS#%d · %d membre(s)\n", id, nm, vid, mc))
				}
			}
		}
		sb.WriteString("\n> _`/grpnew Nom VPS` · `/grp <id>` · `/grpadd <gid> <hwid>`_")
		return sb.String(), true
	case "/grp":
		if len(parts) < 2 {
			return "⚠️ Usage : `/grp <id>`", true
		}
		gid, _ := strconv.ParseInt(parts[1], 10, 64)
		var nm string
		if b.db.QueryRow(ctx, `SELECT name FROM devs_vpn.groups WHERE id=$1`, gid).Scan(&nm) != nil {
			return "❌ Groupe introuvable.", true
		}
		rows, _ := b.db.Query(ctx, `SELECT hwid FROM devs_vpn.group_members WHERE group_id=$1 LIMIT 30`, gid)
		var sb strings.Builder
		sb.WriteString(cardHeader(fmt.Sprintf("👥 GROUPE #%d · %s", gid, nm)) + "\n")
		if rows != nil {
			defer rows.Close()
			for rows.Next() {
				var hw string
				if rows.Scan(&hw) == nil {
					sb.WriteString("• `" + hw + "`\n")
				}
			}
		}
		return sb.String(), true
	case "/grpnew":
		if len(parts) < 3 {
			return "⚠️ Usage : `/grpnew <nom> <vps>`", true
		}
		vid, _ := strconv.Atoi(parts[len(parts)-1])
		nm := strings.Join(parts[1:len(parts)-1], " ")
		var gid int64
		_ = b.db.QueryRow(ctx, `INSERT INTO devs_vpn.groups (name, note, created, admin_id, vps_id) VALUES ($1,'WA-Bot',to_char(now(),'YYYY-MM-DD HH24:MI:SS'),0,$2) RETURNING id`, nm, vid).Scan(&gid)
		return fmt.Sprintf("✅ Groupe *#%d %s* créé (VPS#%d).", gid, nm, vid), true
	case "/grpadd":
		if len(parts) < 3 {
			return "⚠️ Usage : `/grpadd <gid> <hwid>`", true
		}
		gid, _ := strconv.ParseInt(parts[1], 10, 64)
		_, _ = b.db.Exec(ctx, `INSERT INTO devs_vpn.group_members (group_id, hwid, added_at) VALUES ($1,$2,to_char(now(),'YYYY-MM-DD HH24:MI:SS')) ON CONFLICT DO NOTHING`, gid, parts[2])
		return fmt.Sprintf("✅ `%s` ajouté au groupe #%d.", parts[2], gid), true
	case "/grprm":
		if len(parts) < 3 {
			return "⚠️ Usage : `/grprm <gid> <hwid>`", true
		}
		gid, _ := strconv.ParseInt(parts[1], 10, 64)
		_, _ = b.db.Exec(ctx, `DELETE FROM devs_vpn.group_members WHERE group_id=$1 AND hwid=$2`, gid, parts[2])
		return fmt.Sprintf("✅ `%s` retiré du groupe #%d.", parts[2], gid), true
	case "/grpdel":
		if len(parts) < 2 {
			return "⚠️ Usage : `/grpdel <gid>`", true
		}
		gid, _ := strconv.ParseInt(parts[1], 10, 64)
		_, _ = b.db.Exec(ctx, `DELETE FROM devs_vpn.group_members WHERE group_id=$1`, gid)
		_, _ = b.db.Exec(ctx, `DELETE FROM devs_vpn.groups WHERE id=$1`, gid)
		return fmt.Sprintf("🗑️ Groupe #%d supprimé.", gid), true

	// Devices
	case "/device":
		if len(parts) < 2 {
			return "⚠️ Usage : `/device <hwid>`", true
		}
		hw := parts[1]
		var used int64
		var banned bool
		var ip, city, country, plat, note, dmsg string
		if b.db.QueryRow(ctx, `SELECT COALESCE(used_bytes,0),COALESCE(banned,false),COALESCE(last_ip,''),COALESCE(last_city,''),COALESCE(last_country,''),COALESCE(platform,''),COALESCE(note,''),COALESCE(device_message,'') FROM devs_vpn.devices WHERE hwid=$1`, hw).Scan(&used, &banned, &ip, &city, &country, &plat, &note, &dmsg) != nil {
			return "❌ Appareil introuvable.", true
		}
		return cardHeader("📱 APPAREIL") + "\n" +
			fmt.Sprintf("• HWID : `%s`\n• Banni : *%t* · Plateforme : *%s*\n• Trafic : *%s*\n• Loc : %s %s (`%s`)\n• Msg : _%s_\n• Note : _%s_", hw, banned, plat, fmtBytes(used), city, country, ip, dmsg, note), true
	case "/msg":
		if len(parts) < 3 {
			return "⚠️ Usage : `/msg <hwid> <texte>`", true
		}
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.devices SET device_message=$2 WHERE hwid=$1`, parts[1], strings.Join(parts[2:], " "))
		return "📩 Message envoyé à `" + parts[1] + "`", true
	case "/note":
		if len(parts) < 3 {
			return "⚠️ Usage : `/note <hwid> <texte>`", true
		}
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.devices SET note=$2 WHERE hwid=$1`, parts[1], strings.Join(parts[2:], " "))
		return "📝 Note enregistrée pour `" + parts[1] + "`", true

	// Plans & Codes MB
	case "/plans":
		rows, _ := b.db.Query(ctx, `SELECT id, name, COALESCE(price,0), COALESCE(gb,0), COALESCE(duration_days,0), COALESCE(enabled,true) FROM devs_vpn.plans ORDER BY id DESC LIMIT 15`)
		var sb strings.Builder
		sb.WriteString(cardHeader("💎 FORFAITS") + "\n")
		if rows != nil {
			defer rows.Close()
			for rows.Next() {
				var id, days int64
				var price, gb float64
				var nm string
				var en bool
				if rows.Scan(&id, &nm, &price, &gb, &days, &en) == nil {
					ic := "🟢"
					if !en {
						ic = "🔴"
					}
					sb.WriteString(fmt.Sprintf("%s `#%d` *%s* — %.0f F · %gGo · %dj\n", ic, id, nm, price, gb, days))
				}
			}
		}
		return sb.String(), true
	case "/plannew":
		p := strings.Split(strings.TrimSpace(strings.TrimPrefix(raw, parts[0])), "|")
		if len(p) < 4 {
			return "⚠️ Usage : `/plannew Nom|Prix|Go|Jours|orange/mtn|max`", true
		}
		nm := strings.TrimSpace(p[0])
		price, _ := strconv.ParseFloat(strings.TrimSpace(p[1]), 64)
		gb, _ := strconv.ParseFloat(strings.TrimSpace(p[2]), 64)
		days, _ := strconv.Atoi(strings.TrimSpace(p[3]))
		car := "orange"
		if len(p) >= 5 {
			car = strings.ToLower(strings.TrimSpace(p[4]))
		}
		maxU := 1
		if len(p) >= 6 {
			if m, err := strconv.Atoi(strings.TrimSpace(p[5])); err == nil && m > 0 {
				maxU = m
			}
		}
		_, _ = b.db.Exec(ctx, `INSERT INTO devs_vpn.plans (name,price,gb,duration_days,carrier,max_users,enabled,created) VALUES ($1,$2,$3,$4,$5,$6,true,to_char(now(),'YYYY-MM-DD HH24:MI:SS'))`, nm, price, gb, days, car, maxU)
		return "✅ Forfait *" + nm + "* créé.", true
	case "/plantog":
		if len(parts) < 3 {
			return "⚠️ Usage : `/plantog <id> <on|off>`", true
		}
		id, _ := strconv.ParseInt(parts[1], 10, 64)
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.plans SET enabled=$2 WHERE id=$1`, id, parts[2] == "on")
		return "✅ Forfait mis à jour.", true
	case "/plandel":
		if len(parts) < 2 {
			return "⚠️ Usage : `/plandel <id>`", true
		}
		id, _ := strconv.ParseInt(parts[1], 10, 64)
		_, _ = b.db.Exec(ctx, `DELETE FROM devs_vpn.plans WHERE id=$1`, id)
		return "🗑️ Forfait supprimé.", true
	case "/codes":
		rows, _ := b.db.Query(ctx, `SELECT code, COALESCE(mb,0), COALESCE(hwid,''), COALESCE(note,'') FROM devs_vpn.codes ORDER BY created DESC LIMIT 12`)
		var sb strings.Builder
		sb.WriteString(cardHeader("🎟️ CODES RECHARGE MB") + "\n")
		if rows != nil {
			defer rows.Close()
			for rows.Next() {
				var c, hw, nt string
				var mb int64
				if rows.Scan(&c, &mb, &hw, &nt) == nil {
					ic := "🟢"
					if hw != "" {
						ic = "✅"
					}
					sb.WriteString(fmt.Sprintf("%s `%s` — %d Mo _%s_\n", ic, c, mb, nt))
				}
			}
		}
		return sb.String(), true
	case "/codenew":
		if len(parts) < 2 {
			return "⚠️ Usage : `/codenew <mb> [note]`", true
		}
		mb, _ := strconv.ParseInt(parts[1], 10, 64)
		nt := "WA-Bot"
		if len(parts) >= 3 {
			nt = strings.Join(parts[2:], " ")
		}
		c := randPromoCode()
		_, _ = b.db.Exec(ctx, `INSERT INTO devs_vpn.codes (code,hwid,mb,note,created,admin_id) VALUES ($1,'',$2,$3,to_char(now(),'YYYY-MM-DD HH24:MI:SS'),0)`, c, mb, nt)
		return fmt.Sprintf("🎟️ Code généré (%d Mo) :\n```%s```", mb, c), true
	case "/codedel":
		if len(parts) < 2 {
			return "⚠️ Usage : `/codedel <code>`", true
		}
		_, _ = b.db.Exec(ctx, `DELETE FROM devs_vpn.codes WHERE code=$1`, parts[1])
		return "🗑️ Code supprimé.", true

	// Resellers & Admins B full CRUD
	case "/res":
		if len(parts) < 2 {
			return "⚠️ Usage : `/res <id>`", true
		}
		id, _ := strconv.ParseInt(parts[1], 10, 64)
		var u, d, sni, host string
		var cgb, ugb float64
		var vid int64
		var en bool
		if b.db.QueryRow(ctx, `SELECT username,COALESCE(display_name,''),COALESCE(credit_gb,0),COALESCE(used_gb,0),COALESCE(vps_id,2),COALESCE(enabled,true),COALESCE(custom_sni,''),COALESCE(custom_host,'') FROM devs_vpn.resellers WHERE id=$1`, id).Scan(&u, &d, &cgb, &ugb, &vid, &en, &sni, &host) != nil {
			return "❌ Introuvable.", true
		}
		return cardHeader(fmt.Sprintf("🤝 REVENDEUR #%d", id)) + "\n" +
			fmt.Sprintf("• *%s* (`%s`) · Actif: *%t* · VPS#%d\n• Solde : *%.2f Go* (%.2f/%.2f)\n• SNI : `%s` · Host : `%s`", d, u, en, vid, cgb-ugb, ugb, cgb, sni, host), true
	case "/resnew":
		if len(parts) < 5 {
			return "⚠️ Usage : `/resnew <login> <mdp> <credit_go> <vps> [nom]`", true
		}
		cgb, _ := strconv.ParseFloat(parts[3], 64)
		vid, _ := strconv.Atoi(parts[4])
		nm := parts[1]
		if len(parts) >= 6 {
			nm = strings.Join(parts[5:], " ")
		}
		var nid int64
		err := b.db.QueryRow(ctx, `INSERT INTO devs_vpn.resellers (username,password_hash,display_name,credit_gb,used_gb,max_codes,enabled,note,created,admin_id,vps_id) VALUES ($1,$2,$3,$4,0,500,true,'WA-Bot',to_char(now(),'YYYY-MM-DD HH24:MI:SS'),0,$5) RETURNING id`, parts[1], hashPW(parts[2]), nm, cgb, vid).Scan(&nid)
		if err != nil {
			return "❌ " + err.Error(), true
		}
		return fmt.Sprintf("✅ Revendeur *#%d %s* créé (`%s`, %.0f Go, VPS#%d).", nid, nm, parts[1], cgb, vid), true
	case "/resset":
		id, _ := strconv.ParseInt(parts[1], 10, 64)
		gb, _ := strconv.ParseFloat(parts[2], 64)
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.resellers SET credit_gb=$2, used_gb=0 WHERE id=$1`, id, gb)
		return fmt.Sprintf("✅ Solde revendeur #%d fixé à %g Go.", id, gb), true
	case "/ressni":
		id, _ := strconv.ParseInt(parts[1], 10, 64)
		sni, host := parts[2], ""
		if len(parts) >= 4 {
			host = parts[3]
		}
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.resellers SET custom_sni=$2, custom_host=$3 WHERE id=$1`, id, sni, host)
		return "✅ SNI/Host revendeur mis à jour.", true
	case "/resvps":
		id, _ := strconv.ParseInt(parts[1], 10, 64)
		vid, _ := strconv.Atoi(parts[2])
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.resellers SET vps_id=$2 WHERE id=$1`, id, vid)
		return "✅ VPS revendeur mis à jour.", true
	case "/restog":
		id, _ := strconv.ParseInt(parts[1], 10, 64)
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.resellers SET enabled=$2 WHERE id=$1`, id, parts[2] == "on")
		return "✅ Statut revendeur mis à jour.", true
	case "/resrst":
		id, _ := strconv.ParseInt(parts[1], 10, 64)
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.resellers SET credit_gb=GREATEST(0,credit_gb-used_gb), used_gb=0 WHERE id=$1`, id)
		return "✅ Used revendeur remis à 0.", true
	case "/resdel":
		id, _ := strconv.ParseInt(parts[1], 10, 64)
		_, _ = b.db.Exec(ctx, `DELETE FROM devs_vpn.resellers WHERE id=$1`, id)
		return "🗑️ Revendeur supprimé.", true
	case "/admins":
		rows, _ := b.db.Query(ctx, `SELECT id, username, COALESCE(display_name,''), COALESCE(admin_cat,'B'), COALESCE(vps_id,2), COALESCE(quota_gb,0), COALESCE(used_gb,0), COALESCE(enabled,true) FROM devs_vpn.admins ORDER BY admin_cat, id`)
		var sb strings.Builder
		sb.WriteString(cardHeader("👮 ADMINISTRATEURS") + "\n")
		if rows != nil {
			defer rows.Close()
			for rows.Next() {
				var id, vid int64
				var u, d, cat string
				var qgb, ugb float64
				var en bool
				if rows.Scan(&id, &u, &d, &cat, &vid, &qgb, &ugb, &en) == nil {
					ic := "🟢"
					if !en {
						ic = "🔴"
					}
					sb.WriteString(fmt.Sprintf("%s `#%d` *%s* (`%s`) Cat %s · VPS#%d · %.1f/%.0fGo\n", ic, id, d, u, cat, vid, qgb-ugb, qgb))
				}
			}
		}
		return sb.String(), true
	case "/admnew":
		if len(parts) < 5 {
			return "⚠️ Usage : `/admnew <login> <mdp> <quota_go> <vps> [nom]`", true
		}
		qgb, _ := strconv.ParseFloat(parts[3], 64)
		vid, _ := strconv.Atoi(parts[4])
		nm := parts[1]
		if len(parts) >= 6 {
			nm = strings.Join(parts[5:], " ")
		}
		var nid int64
		err := b.db.QueryRow(ctx, `INSERT INTO devs_vpn.admins (username,password_hash,display_name,enabled,note,created,vps_id,admin_cat,quota_gb,used_gb) VALUES ($1,$2,$3,true,'WA-Bot',to_char(now(),'YYYY-MM-DD HH24:MI:SS'),$4,'B',$5,0) RETURNING id`, parts[1], hashPW(parts[2]), nm, vid, qgb).Scan(&nid)
		if err != nil {
			return "❌ " + err.Error(), true
		}
		return fmt.Sprintf("✅ Admin B *#%d %s* créé (`%s`, %.0f Go, VPS#%d).", nid, nm, parts[1], qgb, vid), true
	case "/admadd":
		id, _ := strconv.ParseInt(parts[1], 10, 64)
		gb, _ := strconv.ParseFloat(parts[2], 64)
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.admins SET quota_gb=quota_gb+$2 WHERE id=$1`, id, gb)
		return fmt.Sprintf("✅ +%g Go sur admin #%d.", gb, id), true
	case "/admtog":
		id, _ := strconv.ParseInt(parts[1], 10, 64)
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.admins SET enabled=$2 WHERE id=$1`, id, parts[2] == "on")
		return "✅ Statut admin mis à jour.", true
	case "/admvps":
		id, _ := strconv.ParseInt(parts[1], 10, 64)
		vid, _ := strconv.Atoi(parts[2])
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.admins SET vps_id=$2 WHERE id=$1`, id, vid)
		return "✅ VPS admin mis à jour.", true
	case "/admrst":
		id, _ := strconv.ParseInt(parts[1], 10, 64)
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.admins SET used_gb=0 WHERE id=$1`, id)
		return "✅ Used admin remis à 0.", true
	case "/admdel":
		id, _ := strconv.ParseInt(parts[1], 10, 64)
		_, _ = b.db.Exec(ctx, `DELETE FROM devs_vpn.admins WHERE id=$1`, id)
		return "🗑️ Admin supprimé.", true

	// Servers CRUD
	case "/srv":
		if len(parts) < 2 {
			return "⚠️ Usage : `/srv <id>`", true
		}
		id, _ := strconv.ParseInt(parts[1], 10, 64)
		var nm, host, sni, proto, car, mode string
		var port, vid int64
		var en, fail bool
		if b.db.QueryRow(ctx, `SELECT name,host,port,COALESCE(sni,''),COALESCE(protocol,''),COALESCE(carrier,''),COALESCE(mode,''),COALESCE(vps_id,1),COALESCE(enabled,false),COALESCE(allow_failover,false) FROM devs_vpn.servers WHERE id=$1`, id).Scan(&nm, &host, &port, &sni, &proto, &car, &mode, &vid, &en, &fail) != nil {
			return "❌ Serveur introuvable.", true
		}
		return cardHeader(fmt.Sprintf("🌐 SERVEUR #%d", id)) + "\n" +
			fmt.Sprintf("• *%s* (VPS#%d) · Actif: *%t*\n• %s/%s (%s) · Failover: *%t*\n• Host: `%s:%d`\n• SNI: `%s`", nm, vid, en, proto, car, mode, fail, host, port, sni), true
	case "/srvtog":
		id, _ := strconv.ParseInt(parts[1], 10, 64)
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.servers SET enabled=$2, rev=rev+1 WHERE id=$1`, id, parts[2] == "on")
		return "✅ Serveur mis à jour.", true
	case "/srvfail":
		id, _ := strconv.ParseInt(parts[1], 10, 64)
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.servers SET allow_failover=$2, rev=rev+1 WHERE id=$1`, id, parts[2] == "on")
		return "✅ Failover mis à jour.", true
	case "/srvedit":
		if len(parts) < 4 {
			return "⚠️ Usage : `/srvedit <id> <sni|host|port|payload> <valeur>`", true
		}
		id, _ := strconv.ParseInt(parts[1], 10, 64)
		val := strings.Join(parts[3:], " ")
		switch strings.ToLower(parts[2]) {
		case "sni":
			_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.servers SET sni=$2, rev=rev+1 WHERE id=$1`, id, val)
		case "host":
			_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.servers SET host=$2, rev=rev+1 WHERE id=$1`, id, val)
		case "port":
			pt, _ := strconv.Atoi(val)
			_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.servers SET port=$2, rev=rev+1 WHERE id=$1`, id, pt)
		case "payload":
			_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.servers SET payload=$2, rev=rev+1 WHERE id=$1`, id, val)
		}
		return "✅ Serveur modifié.", true

	// Pending, Ads, Versions, SNI, Audit
	case "/pending":
		var sb strings.Builder
		sb.WriteString(cardHeader("🧾 EN ATTENTE") + "\n")
		tot := 0
		if rows, err := b.db.Query(ctx, `SELECT id, COALESCE(plan_name,'—'), COALESCE(amount,0) FROM devs_vpn.orders WHERE lower(COALESCE(status,'pending')) IN ('pending','en_attente') LIMIT 5`); err == nil {
			defer rows.Close()
			for rows.Next() {
				var id int64
				var pn string
				var amt float64
				if rows.Scan(&id, &pn, &amt) == nil {
					tot++
					sb.WriteString(fmt.Sprintf("💳 Cmd `#%d` %s (%.0f)\n", id, pn, amt))
				}
			}
		}
		if rows, err := b.db.Query(ctx, `SELECT id, COALESCE(sender_name,'—'), COALESCE(message,'') FROM devs_vpn.support_requests WHERE lower(COALESCE(status,'pending')) IN ('pending','open','en_attente') LIMIT 5`); err == nil {
			defer rows.Close()
			for rows.Next() {
				var id int64
				var sn, msg string
				if rows.Scan(&id, &sn, &msg) == nil {
					tot++
					sb.WriteString(fmt.Sprintf("🎫 Ticket `#%d` *%s* : %s\n", id, sn, msg))
				}
			}
		}
		if tot == 0 {
			sb.WriteString("_Aucune demande en attente._")
		}
		return sb.String(), true
	case "/ordok":
		id, _ := strconv.ParseInt(parts[1], 10, 64)
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.orders SET status='approved', reviewed_at=to_char(now(),'YYYY-MM-DD HH24:MI:SS') WHERE id=$1`, id)
		return "✅ Commande validée.", true
	case "/ordrej":
		id, _ := strconv.ParseInt(parts[1], 10, 64)
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.orders SET status='rejected', reviewed_at=to_char(now(),'YYYY-MM-DD HH24:MI:SS') WHERE id=$1`, id)
		return "❌ Commande rejetée.", true
	case "/supdone":
		id, _ := strconv.ParseInt(parts[1], 10, 64)
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.support_requests SET status='closed' WHERE id=$1`, id)
		return "✅ Ticket fermé.", true
	case "/rreqok":
		id, _ := strconv.ParseInt(parts[1], 10, 64)
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.reseller_requests SET status='approved' WHERE id=$1`, id)
		return "✅ Demande revendeur approuvée.", true
	case "/rreqrej":
		id, _ := strconv.ParseInt(parts[1], 10, 64)
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.reseller_requests SET status='rejected' WHERE id=$1`, id)
		return "❌ Demande revendeur rejetée.", true
	case "/ads":
		rows, _ := b.db.Query(ctx, `SELECT id, COALESCE(title,'—'), COALESCE(status,'pending'), COALESCE(views,0) FROM devs_vpn.ads ORDER BY id DESC LIMIT 10`)
		var sb strings.Builder
		sb.WriteString(cardHeader("📢 PUBLICITÉS") + "\n")
		if rows != nil {
			defer rows.Close()
			for rows.Next() {
				var id, v int64
				var t, st string
				if rows.Scan(&id, &t, &st, &v) == nil {
					sb.WriteString(fmt.Sprintf("• `#%d` *%s* [%s] · 👁 %d\n", id, t, st, v))
				}
			}
		}
		return sb.String(), true
	case "/adok":
		id, _ := strconv.ParseInt(parts[1], 10, 64)
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.ads SET status='active' WHERE id=$1`, id)
		return "✅ Pub activée.", true
	case "/adrej":
		id, _ := strconv.ParseInt(parts[1], 10, 64)
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.ads SET status='rejected' WHERE id=$1`, id)
		return "❌ Pub rejetée.", true
	case "/versions":
		rows, _ := b.db.Query(ctx, `SELECT platform, COALESCE(latest_version,''), COALESCE(min_version,''), COALESCE(force_update,false) FROM devs_vpn.app_updates ORDER BY platform`)
		var sb strings.Builder
		sb.WriteString(cardHeader("📱 VERSIONS APPS") + "\n")
		if rows != nil {
			defer rows.Close()
			for rows.Next() {
				var p, l, m string
				var f bool
				if rows.Scan(&p, &l, &m, &f) == nil {
					sb.WriteString(fmt.Sprintf("• *%s* : `v%s` (min `%s`, force=%t)\n", strings.ToUpper(p), l, m, f))
				}
			}
		}
		return sb.String(), true
	case "/verforce":
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.app_updates SET force_update=$2 WHERE platform=$1`, parts[1], parts[2] == "on")
		return "✅ force_update mis à jour.", true
	case "/sni":
		return cardHeader("🎯 SNI SUPER ADMIN") + "\n" +
			fmt.Sprintf("• SNI : `%s`\n• Host : `%s`", b.getSetting(ctx, "super_custom_sni"), b.getSetting(ctx, "super_custom_host")), true
	case "/setsni":
		b.setSetting(ctx, "super_custom_sni", parts[1])
		return "✅ SNI mis à jour : `" + parts[1] + "`", true
	case "/sethost":
		b.setSetting(ctx, "super_custom_host", parts[1])
		return "✅ Host mis à jour : `" + parts[1] + "`", true
	case "/clearsni":
		b.setSetting(ctx, "super_custom_sni", "")
		b.setSetting(ctx, "super_custom_host", "")
		return "🔄 SNI & Host réinitialisés.", true
	case "/audit":
		rows, _ := b.db.Query(ctx, `SELECT COALESCE(created,''), COALESCE(action,''), COALESCE(target,''), COALESCE(detail,'') FROM devs_vpn.audit_logs ORDER BY id DESC LIMIT 10`)
		var sb strings.Builder
		sb.WriteString(cardHeader("📜 JOURNAL D'AUDIT") + "\n")
		if rows != nil {
			defer rows.Close()
			for rows.Next() {
				var cr, ac, tg, dt string
				if rows.Scan(&cr, &ac, &tg, &dt) == nil {
					sb.WriteString(fmt.Sprintf("• `%s` *%s* → `%s` _%s_\n", cr, ac, tg, dt))
				}
			}
		}
		return sb.String(), true
	case "/npvid":
		if len(parts) < 3 {
			return "⚠️ Usage : `/npvid <cfg_id> <npv_id>`", true
		}
		cid, _ := strconv.ParseInt(parts[1], 10, 64)
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.configs SET npv_id=$2, rev=rev+1 WHERE id=$1`, cid, parts[2])
		return fmt.Sprintf("✅ ID NPV mis à jour sur *#%d* : `%s`", cid, parts[2]), true
	case "/npvregen":
		if len(parts) < 2 {
			return "⚠️ Usage : `/npvregen <cfg_id>`", true
		}
		cid, _ := strconv.ParseInt(parts[1], 10, 64)
		nu := randUUID()
		var sid int64
		var cli string
		if b.db.QueryRow(ctx, `UPDATE devs_vpn.configs SET client_uuid=$2, share_alert='', state='actif', revoked=false, rev=rev+1 WHERE id=$1 RETURNING server_id, COALESCE(NULLIF(client,''),'DevsVpn')`, cid, nu).Scan(&sid, &cli) != nil {
			return "❌ Config introuvable.", true
		}
		return fmt.Sprintf("🔄 *Nouvel UUID #%d* (ancien lien coupé <12s)\n```%s```", cid, b.buildURI(ctx, sid, nu, cli)), true
	case "/npvmax":
		if len(parts) < 3 {
			return "⚠️ Usage : `/npvmax <cfg_id> <n>`", true
		}
		cid, _ := strconv.ParseInt(parts[1], 10, 64)
		mx, _ := strconv.Atoi(parts[2])
		if mx < 1 {
			mx = 1
		}
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.configs SET max_users=$2, rev=rev+1 WHERE id=$1`, cid, mx)
		return fmt.Sprintf("✅ Max appareils de *#%d* = *%d*.", cid, mx), true
	case "/npvmode":
		if len(parts) < 3 {
			return "⚠️ Usage : `/npvmode <cfg_id> <shared|individual>`", true
		}
		cid, _ := strconv.ParseInt(parts[1], 10, 64)
		md := "individual"
		if strings.ToLower(parts[2]) == "shared" {
			md = "shared"
		}
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.configs SET quota_mode=$2, rev=rev+1 WHERE id=$1`, cid, md)
		return fmt.Sprintf("✅ Mode de quota de *#%d* = *%s*.", cid, md), true
	case "/wagroups":
		list, err := b.syncJoinedGroups(ctx)
		if err != nil {
			return "❌ " + err.Error(), true
		}
		var sb strings.Builder
		sb.WriteString(cardHeader(fmt.Sprintf("👥 GROUPES WHATSAPP (%d)", len(list))) + "\n")
		for i, g := range list {
			sb.WriteString(fmt.Sprintf("%d. *%s* (%d membres)\n   `%s`\n", i+1, g.Name, g.Size, g.JID))
		}
		sb.WriteString("\n> _Liste synchronisée avec @paneldevs_bot Telegram (`/waauto`)._")
		return sb.String(), true
	case "/wacode":
		if len(b.targetGroupJIDs(ctx)) == 0 {
			return "⚠️ Aucun groupe sélectionné. Configure-les depuis `/waauto` sur @paneldevs_bot.", true
		}
		code, msg, err := b.createDailySharedCode(ctx)
		if err != nil {
			return "❌ " + err.Error(), true
		}
		n := b.broadcastToTargetGroups(ctx, msg)
		return fmt.Sprintf("🎁 Code `%s` envoyé dans *%d* groupe(s).", code, n), true
	case "/wapromo":
		if len(b.targetGroupJIDs(ctx)) == 0 {
			return "⚠️ Aucun groupe sélectionné. Configure-les depuis `/waauto` sur @paneldevs_bot.", true
		}
		n := b.broadcastToTargetGroups(ctx, b.nextPromoMessage(ctx))
		return fmt.Sprintf("📢 Pub envoyée dans *%d* groupe(s).", n), true
	}
	return "", false
}
