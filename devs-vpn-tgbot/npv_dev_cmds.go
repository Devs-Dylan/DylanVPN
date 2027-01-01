package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

func copyBtn(label, text string) (tgButton, bool) {
	t := strings.TrimSpace(text)
	if t == "" || len([]rune(t)) > 256 {
		return tgButton{}, false
	}
	return tgButton{Text: label, CopyText: &tgCopyText{Text: t}}, true
}

func (b *Bot) npvCopyKB(uri, npvID, uuid string) *tgMarkup {
	var rows [][]tgButton
	if btn, ok := copyBtn("📋 Copier vless://", uri); ok {
		rows = append(rows, []tgButton{btn})
	}
	var r2 []tgButton
	if btn, ok := copyBtn("📋 Copier ID NPV", npvID); ok {
		r2 = append(r2, btn)
	}
	if btn, ok := copyBtn("📋 Copier UUID", uuid); ok {
		r2 = append(r2, btn)
	}
	if len(r2) > 0 {
		rows = append(rows, r2)
	}
	rows = append(rows, []tgButton{{Text: "🏠 Menu", CallbackData: "menu:home"}})
	return &tgMarkup{InlineKeyboard: rows}
}

func (b *Bot) handleNPVCmd(ctx context.Context, m *tgMessage, parts []string) {
	chatID := m.Chat.ID
	if len(parts) < 2 || strings.ToLower(parts[1]) == "help" || strings.ToLower(parts[1]) == "-h" {
		b.send(chatID,
			"<b>🔗 AIDE COMPLÈTE /npv</b>\n<code>"+divider+"</code>\n\n"+
				"• <code>/npv create &lt;go&gt; &lt;dur&gt; &lt;max&gt; &lt;nom&gt; [npv_id]</code>\n"+
				"  <i>Ex: <code>/npv create 10 30j 1 Jean</code></i>\n"+
				"  <i>Auto VPS #2/#3 + anti-doublon + <code>shared</code> si max&gt;1</i>\n"+
				"• <code>/npv list [page]</code> — Lister les NPV\n"+
				"• <code>/npv info &lt;id|nom|npv_id&gt;</code> — Fiche + boutons copier\n"+
				"• <code>/npv id &lt;cfg_id&gt; &lt;npv_id&gt;</code> — Lier/changer clé NPV\n"+
				"• <code>/npv uri &lt;cfg_id&gt;</code> — Afficher lien vless://\n"+
				"• <code>/npv regen &lt;cfg_id&gt;</code> — Nouvel UUID (&lt;12s)\n"+
				"• <code>/npv max &lt;cfg_id&gt; &lt;n&gt;</code> — Max appareils simultanés\n"+
				"• <code>/npv mode &lt;cfg_id&gt; &lt;shared|individual&gt;</code>\n"+
				"• <code>/npv addgb &lt;id&gt; &lt;go&gt;</code> · <code>/npv ext &lt;id&gt; &lt;dur&gt;</code>\n"+
				"• <code>/npv reset &lt;id&gt;</code> · <code>/npv pause|on|off|del &lt;id&gt;</code>\n"+
				"• <code>/npv block</code> · <code>/npv unblock</code>\n\n"+
				"<i>Durées : <code>45m</code>, <code>12h</code>, <code>30j</code>, <code>0</code> (illimité).</i>",
			backHomeKB(""),
		)
		return
	}
	sub := strings.ToLower(parts[1])
	switch sub {
	case "create":
		if len(parts) < 6 {
			b.send(chatID, "Usage : <code>/npv create &lt;go&gt; &lt;dur&gt; &lt;max&gt; &lt;nom&gt; [npv_id]</code>\nEx : <code>/npv create 10 30j 1 Jean A94MR...</code>", nil)
			return
		}
		gb, _ := strconv.ParseFloat(strings.ReplaceAll(parts[2], ",", "."), 64)
		durSec, durLbl, ok := parseDurationInput(parts[3])
		if !ok {
			b.send(chatID, "⚠️ Durée invalide (ex: <code>12h</code>, <code>30j</code>, <code>0</code>).", nil)
			return
		}
		maxU, _ := strconv.Atoi(parts[4])
		if maxU < 1 {
			maxU = 1
		}
		name := parts[5]
		npvID := ""
		if len(parts) >= 7 {
			npvID = parts[6]
		}
		// Duplicate check
		var dupID int64
		if b.db.QueryRow(ctx, `SELECT id FROM devs_vpn.configs WHERE revoked=false AND state IN ('actif','pause') AND LOWER(TRIM(COALESCE(client,'')))=LOWER($1) AND COALESCE(client_uuid,'')<>'' LIMIT 1`, name).Scan(&dupID) == nil {
			b.send(chatID, fmt.Sprintf("⚠️ Doublon bloqué : <b>%s</b> existe déjà (#%d).", htmlEsc(name), dupID), nil)
			return
		}
		// Auto load-balance across active Orange VLESS servers (VPS #2/#3)
		var srvID int64
		var srvName, vlessStr string
		err := b.db.QueryRow(ctx, `
			SELECT s.id, s.name, COALESCE(s.vless_cfg,'')
			FROM devs_vpn.servers s
			LEFT JOIN (SELECT server_id, count(*) AS cnt FROM devs_vpn.configs WHERE state='actif' AND NOT COALESCE(revoked,false) AND COALESCE(client_uuid,'')<>'' GROUP BY server_id) c ON c.server_id=s.id
			WHERE s.enabled=true AND lower(s.protocol)='vless' AND lower(COALESCE(s.carrier,''))<>'mtn'
			ORDER BY COALESCE(c.cnt,0) ASC, s.last_ok DESC, s.last_ms ASC, s.id ASC LIMIT 1
		`).Scan(&srvID, &srvName, &vlessStr)
		if err != nil {
			b.send(chatID, "❌ Aucun serveur VLESS actif.", nil)
			return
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
		var newID int64
		err = b.db.QueryRow(ctx, `
			INSERT INTO devs_vpn.configs (
				hwid, server_id, server_name, created, expires, revoked, code, gb, down_mbps, up_mbps,
				plan_name, client, code9, state, used, max_users, online_ts, rev, carrier, admin_id,
				client_uuid, relay_host, npv_id, quota_mode
			) VALUES (
				'', $1, $2, to_char(now(),'YYYY-MM-DD HH24:MI:SS'), $3, false, '', $4, 0, 0,
				$5, $6, $7, 'actif', 0, $8, 0, 1, 'orange', 0, $9, $10, $11, $12
			) RETURNING id
		`, srvID, srvName, exp, gb, fmt.Sprintf("NPV %g Go · %s", gb, durLbl), name, randCode(), maxU, uuid, wsHost, npvID, qmode).Scan(&newID)
		if err != nil {
			b.send(chatID, "❌ "+htmlEsc(err.Error()), nil)
			return
		}
		uri, _ := b.buildVLESSURI(ctx, srvID, uuid, name)
		b.logAudit(ctx, "tg_npv_create", fmt.Sprintf("#%d", newID), fmt.Sprintf("%s %gGo %s max=%d npv_id=%s", name, gb, durLbl, maxU, shortStr(npvID, 12)))
		extra := ""
		if npvID != "" {
			extra = fmt.Sprintf("\n• ID NPV : <code>%s</code>", htmlEsc(npvID))
		}
		b.send(chatID, fmt.Sprintf(
			"✅ <b>NPV #%d CRÉÉ</b>\n<code>%s</code>\n\n• Client : <b>%s</b>\n• Serveur : <b>%s</b>\n• Quota : <b>%g Go</b> (%s) · Durée : <b>%s</b> · Max : <b>%d</b>%s\n\n<code>%s</code>",
			newID, divider, htmlEsc(name), htmlEsc(srvName), gb, qmode, durLbl, maxU, extra, htmlEsc(uri),
		), b.npvCopyKB(uri, npvID, uuid))

	case "list":
		page := 1
		if len(parts) >= 3 {
			if p, err := strconv.Atoi(parts[2]); err == nil && p > 0 {
				page = p
			}
		}
		rows, _ := b.db.Query(ctx, `SELECT id, COALESCE(NULLIF(client,''),'—'), COALESCE(server_name,'—'), COALESCE(state,''), COALESCE(used,0), COALESCE(gb,0), COALESCE(max_users,1) FROM devs_vpn.configs WHERE COALESCE(client_uuid,'')<>'' ORDER BY id DESC LIMIT 12 OFFSET $1`, (page-1)*12)
		var sb strings.Builder
		sb.WriteString(fmt.Sprintf("<b>🔗 CONFIGS NPV (page %d)</b>\n<code>%s</code>\n\n", page, divider))
		if rows != nil {
			defer rows.Close()
			for rows.Next() {
				var id, used, mx int64
				var gb float64
				var cli, srv, st string
				if rows.Scan(&id, &cli, &srv, &st, &used, &gb, &mx) == nil {
					sb.WriteString(fmt.Sprintf("• <code>#%d</code> <b>%s</b> [%s] %s/%gGo · max:%d\n  <i>%s</i>\n", id, htmlEsc(cli), st, fmtBytes(used), gb, mx, htmlEsc(srv)))
				}
			}
		}
		b.send(chatID, sb.String(), backHomeKB(""))

	case "info":
		if len(parts) < 3 {
			b.send(chatID, "Usage : <code>/npv info &lt;id|nom|npv_id&gt;</code>", nil)
			return
		}
		q := strings.Join(parts[2:], " ")
		like := "%" + q + "%"
		var id int64
		if b.db.QueryRow(ctx, `SELECT id FROM devs_vpn.configs WHERE COALESCE(client_uuid,'')<>'' AND (id::text=$1 OR COALESCE(client,'') ILIKE $2 OR COALESCE(npv_id,'') ILIKE $2) ORDER BY id DESC LIMIT 1`, q, like).Scan(&id) != nil {
			b.send(chatID, "🔍 Aucune config NPV trouvée pour <b>"+htmlEsc(q)+"</b>.", nil)
			return
		}
		if card, kb, ok := b.configCard(ctx, id); ok {
			b.send(chatID, card, kb)
		}

	case "id":
		if len(parts) < 4 {
			b.send(chatID, "Usage : <code>/npv id &lt;cfg_id&gt; &lt;npv_id&gt;</code>", nil)
			return
		}
		cid, _ := strconv.ParseInt(parts[2], 10, 64)
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.configs SET npv_id=$2, rev=rev+1 WHERE id=$1`, cid, parts[3])
		b.logAudit(ctx, "tg_npv_id", fmt.Sprintf("#%d", cid), shortStr(parts[3], 24))
		b.send(chatID, fmt.Sprintf("✅ ID NPV mis à jour sur <b>#%d</b> : <code>%s</code>", cid, htmlEsc(parts[3])), nil)

	case "uri":
		if len(parts) < 3 {
			return
		}
		cid, _ := strconv.ParseInt(parts[2], 10, 64)
		var sid int64
		var uuid, cli, npvID string
		if b.db.QueryRow(ctx, `SELECT server_id, COALESCE(client_uuid,''), COALESCE(NULLIF(client,''),'DevsVpn'), COALESCE(npv_id,'') FROM devs_vpn.configs WHERE id=$1`, cid).Scan(&sid, &uuid, &cli, &npvID) != nil || uuid == "" {
			b.send(chatID, "❌ Pas une config NPV.", nil)
			return
		}
		uri, _ := b.buildVLESSURI(ctx, sid, uuid, cli)
		b.send(chatID, fmt.Sprintf("🔗 <b>VLESS #%d</b>\n<code>%s</code>", cid, htmlEsc(uri)), b.npvCopyKB(uri, npvID, uuid))

	case "regen":
		if len(parts) < 3 {
			return
		}
		cid, _ := strconv.ParseInt(parts[2], 10, 64)
		nu := randUUID()
		var sid int64
		var cli, npvID string
		err := b.db.QueryRow(ctx, `UPDATE devs_vpn.configs SET client_uuid=$2, share_alert='', state='actif', revoked=false, rev=rev+1 WHERE id=$1 RETURNING server_id, COALESCE(NULLIF(client,''),'DevsVpn'), COALESCE(npv_id,'')`, cid, nu).Scan(&sid, &cli, &npvID)
		if err != nil {
			b.send(chatID, "❌ Config introuvable.", nil)
			return
		}
		uri, _ := b.buildVLESSURI(ctx, sid, nu, cli)
		b.logAudit(ctx, "tg_npv_regen", fmt.Sprintf("#%d", cid), "new_uuid")
		b.send(chatID, fmt.Sprintf("🔄 <b>Nouvel UUID généré pour #%d</b> (ancien lien coupé &lt;12s)\n\n<code>%s</code>", cid, htmlEsc(uri)), b.npvCopyKB(uri, npvID, nu))

	case "max":
		if len(parts) < 4 {
			return
		}
		cid, _ := strconv.ParseInt(parts[2], 10, 64)
		mx, _ := strconv.Atoi(parts[3])
		if mx < 1 {
			mx = 1
		}
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.configs SET max_users=$2, rev=rev+1 WHERE id=$1`, cid, mx)
		b.send(chatID, fmt.Sprintf("✅ Limite max appareils de <b>#%d</b> = <b>%d</b>.", cid, mx), nil)

	case "mode":
		if len(parts) < 4 {
			return
		}
		cid, _ := strconv.ParseInt(parts[2], 10, 64)
		md := "individual"
		if strings.ToLower(parts[3]) == "shared" {
			md = "shared"
		}
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.configs SET quota_mode=$2, rev=rev+1 WHERE id=$1`, cid, md)
		b.send(chatID, fmt.Sprintf("✅ Mode de quota de <b>#%d</b> = <b>%s</b>.", cid, md), nil)

	case "addgb":
		if len(parts) < 4 {
			return
		}
		cid, _ := strconv.ParseInt(parts[2], 10, 64)
		gb, _ := strconv.ParseFloat(strings.ReplaceAll(parts[3], ",", "."), 64)
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.configs SET gb=gb+$2, state='actif', revoked=false, rev=rev+1 WHERE id=$1`, cid, gb)
		b.send(chatID, fmt.Sprintf("➕ +%g Go ajoutés à <b>#%d</b>.", gb, cid), nil)

	case "ext":
		if len(parts) < 4 {
			return
		}
		cid, _ := strconv.ParseInt(parts[2], 10, 64)
		sec, lbl, ok := parseDurationInput(parts[3])
		if !ok || sec <= 0 {
			b.send(chatID, "⚠️ Durée invalide.", nil)
			return
		}
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.configs SET expires=to_char(GREATEST(now(), COALESCE(NULLIF(expires,'')::timestamp, now())) + ($2 || ' seconds')::interval,'YYYY-MM-DD HH24:MI:SS'), state='actif', revoked=false, rev=rev+1 WHERE id=$1`, cid, strconv.FormatInt(sec, 10))
		b.send(chatID, fmt.Sprintf("⏳ +%s ajoutés à <b>#%d</b>.", lbl, cid), nil)

	case "reset":
		cid, _ := strconv.ParseInt(parts[2], 10, 64)
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.configs SET used=0, share_alert='', state='actif', revoked=false, rev=rev+1 WHERE id=$1`, cid)
		b.send(chatID, fmt.Sprintf("🔄 Trafic remis à 0 pour <b>#%d</b>.", cid), nil)

	case "pause":
		cid, _ := strconv.ParseInt(parts[2], 10, 64)
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.configs SET state='pause', online_ts=0, rev=rev+1 WHERE id=$1`, cid)
		b.send(chatID, fmt.Sprintf("⏸️ Config <b>#%d</b> en pause.", cid), nil)

	case "on":
		cid, _ := strconv.ParseInt(parts[2], 10, 64)
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.configs SET state='actif', revoked=false, share_alert='', rev=rev+1 WHERE id=$1`, cid)
		b.send(chatID, fmt.Sprintf("✅ Config <b>#%d</b> réactivée.", cid), nil)

	case "off":
		cid, _ := strconv.ParseInt(parts[2], 10, 64)
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.configs SET state='revoque', revoked=true, online_ts=0, rev=rev+1 WHERE id=$1`, cid)
		b.send(chatID, fmt.Sprintf("🚫 Config <b>#%d</b> révoquée.", cid), nil)

	case "del":
		cid, _ := strconv.ParseInt(parts[2], 10, 64)
		_, _ = b.db.Exec(ctx, `DELETE FROM devs_vpn.configs WHERE id=$1`, cid)
		b.send(chatID, fmt.Sprintf("🗑️ Config <b>#%d</b> supprimée.", cid), nil)

	case "block":
		b.setNPVGlobalBlocked(ctx, true)
		b.send(chatID, "🔴 Tous les utilisateurs NPV sont bloqués (&lt;15s).", nil)

	case "unblock":
		b.setNPVGlobalBlocked(ctx, false)
		b.send(chatID, "🟢 Tous les utilisateurs NPV sont débloqués (&lt;15s).", nil)
	}
}

func (b *Bot) handleDevCmd(ctx context.Context, m *tgMessage, parts []string) {
	chatID := m.Chat.ID
	if len(parts) < 2 || strings.ToLower(parts[1]) == "help" || strings.ToLower(parts[1]) == "-h" {
		b.send(chatID,
			"<b>🔑 AIDE COMPLÈTE /dev</b>\n<code>"+divider+"</code>\n\n"+
				"• <code>/dev create &lt;srv_id|auto&gt; &lt;go&gt; &lt;dur&gt; &lt;max&gt; &lt;nom|hwid&gt; [daily_go]</code>\n"+
				"  <i>Ex: <code>/dev create auto 10 30j 1 Kevin</code></i>\n"+
				"  <i>Ex MTN 500Mo/j: <code>/dev create 73 0.5 14j 1 Ali 0.5</code></i>\n"+
				"• <code>/dev list [page]</code> — Lister configs App\n"+
				"• <code>/dev info &lt;id|nom|code|hwid&gt;</code> — Fiche + copier\n"+
				"• <code>/dev max &lt;id&gt; &lt;n&gt;</code> · <code>/dev mode &lt;id&gt; &lt;shared|individual&gt;</code>\n"+
				"• <code>/dev addgb &lt;id&gt; &lt;go&gt;</code> · <code>/dev ext &lt;id&gt; &lt;dur&gt;</code> · <code>/dev reset &lt;id&gt;</code>\n"+
				"• <code>/dev pause|on|off|del &lt;id&gt;</code>\n"+
				"• <code>/dev kick|ban|unban &lt;hwid&gt;</code>\n"+
				"• <code>/dev msg &lt;hwid&gt; &lt;texte&gt;</code>\n\n"+
				"<i>Durées : <code>45m</code>, <code>12h</code>, <code>30j</code>, <code>0</code> (illimité).</i>",
			backHomeKB(""),
		)
		return
	}
	sub := strings.ToLower(parts[1])
	switch sub {
	case "create":
		if len(parts) < 7 {
			b.send(chatID, "Usage : <code>/dev create &lt;srv_id|auto&gt; &lt;go&gt; &lt;dur&gt; &lt;max&gt; &lt;nom|hwid&gt; [daily_go]</code>", nil)
			return
		}
		srvArg := strings.ToLower(parts[2])
		gb, _ := strconv.ParseFloat(strings.ReplaceAll(parts[3], ",", "."), 64)
		durSec, durLbl, ok := parseDurationInput(parts[4])
		if !ok {
			b.send(chatID, "⚠️ Durée invalide.", nil)
			return
		}
		maxU, _ := strconv.Atoi(parts[5])
		if maxU < 1 {
			maxU = 1
		}
		target := parts[6]
		daily := 0.0
		if len(parts) >= 8 {
			daily, _ = strconv.ParseFloat(strings.ReplaceAll(parts[7], ",", "."), 64)
		}
		var srvID int64
		var srvName, carrier string
		if srvArg == "auto" {
			_ = b.db.QueryRow(ctx, `SELECT s.id, s.name, COALESCE(s.carrier,'orange') FROM devs_vpn.servers s LEFT JOIN (SELECT server_id, count(*) AS cnt FROM devs_vpn.configs WHERE state='actif' AND NOT COALESCE(revoked,false) GROUP BY server_id) c ON c.server_id=s.id WHERE s.enabled=true AND lower(s.protocol)='vless' AND lower(COALESCE(s.carrier,''))<>'mtn' ORDER BY COALESCE(c.cnt,0) ASC, s.id ASC LIMIT 1`).Scan(&srvID, &srvName, &carrier)
		} else {
			sid, _ := strconv.ParseInt(srvArg, 10, 64)
			_ = b.db.QueryRow(ctx, `SELECT id, name, COALESCE(carrier,'orange') FROM devs_vpn.servers WHERE id=$1`, sid).Scan(&srvID, &srvName, &carrier)
		}
		if srvID == 0 {
			b.send(chatID, "❌ Serveur introuvable.", nil)
			return
		}
		hw, cli := "", target
		if strings.Count(target, "-") == 3 && len(target) >= 16 {
			hw = strings.ToUpper(target)
		}
		qmode := "individual"
		if daily > 0 {
			qmode = "daily"
		} else if maxU > 1 {
			qmode = "shared"
		}
		exp := ""
		if durSec > 0 {
			exp = time.Now().UTC().Add(time.Duration(durSec) * time.Second).Format("2006-01-02 15:04:05")
		}
		code := randCode()
		var newID int64
		err := b.db.QueryRow(ctx, `
			INSERT INTO devs_vpn.configs (
				hwid, server_id, server_name, created, expires, revoked, code, gb, daily_gb,
				down_mbps, up_mbps, plan_name, client, code9, state, used, max_users,
				online_ts, rev, carrier, admin_id, client_uuid, quota_mode
			) VALUES (
				$1,$2,$3,to_char(now(),'YYYY-MM-DD HH24:MI:SS'),$4,false,'',$5,$6,
				0,0,$7,$8,$9,'actif',0,$10,0,1,$11,0,'',$12
			) RETURNING id
		`, hw, srvID, srvName, exp, gb, daily, fmt.Sprintf("Dev %g Go · %s", gb, durLbl), cli, code, maxU, carrier, qmode).Scan(&newID)
		if err != nil {
			b.send(chatID, "❌ "+htmlEsc(err.Error()), nil)
			return
		}
		devKB := &tgMarkup{InlineKeyboard: [][]tgButton{
			{{Text: "📋 Copier code Dev", CopyText: &tgCopyText{Text: code}}},
			{{Text: "🏠 Menu", CallbackData: "menu:home"}},
		}}
		b.send(chatID, fmt.Sprintf("✅ <b>DEV #%d CRÉÉ</b>\n• Serveur : <b>%s</b>\n• Quota : <b>%g Go</b> (%s) · %s · Max: <b>%d</b>\n\n<code>%s</code>", newID, htmlEsc(srvName), gb, qmode, durLbl, maxU, code), devKB)
	case "list":
		page := 1
		if len(parts) >= 3 {
			if p, err := strconv.Atoi(parts[2]); err == nil && p > 0 {
				page = p
			}
		}
		rows, _ := b.db.Query(ctx, `SELECT id, COALESCE(NULLIF(client,''),'—'), COALESCE(server_name,'—'), COALESCE(state,''), COALESCE(used,0), COALESCE(gb,0), COALESCE(max_users,1) FROM devs_vpn.configs WHERE COALESCE(client_uuid,'')='' ORDER BY id DESC LIMIT 12 OFFSET $1`, (page-1)*12)
		var sb strings.Builder
		sb.WriteString(fmt.Sprintf("<b>🔑 CONFIGS APP (page %d)</b>\n<code>%s</code>\n\n", page, divider))
		if rows != nil {
			defer rows.Close()
			for rows.Next() {
				var id, used, mx int64
				var gb float64
				var cli, srv, st string
				if rows.Scan(&id, &cli, &srv, &st, &used, &gb, &mx) == nil {
					sb.WriteString(fmt.Sprintf("• <code>#%d</code> <b>%s</b> [%s] %s/%gGo · max:%d\n  <i>%s</i>\n", id, htmlEsc(cli), st, fmtBytes(used), gb, mx, htmlEsc(srv)))
				}
			}
		}
		b.send(chatID, sb.String(), backHomeKB(""))
	case "info":
		b.findConfigs(ctx, chatID, strings.Join(parts[2:], " "))
	case "max", "mode", "addgb", "ext", "reset", "pause", "on", "off", "del":
		b.handleNPVCmd(ctx, m, parts)
	case "kick":
		if len(parts) >= 3 {
			_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.devices SET force_kick=true WHERE hwid=$1`, parts[2])
			b.send(chatID, "👢 Kick envoyé à <code>"+htmlEsc(parts[2])+"</code>.", nil)
		}
	case "ban":
		if len(parts) >= 3 {
			_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.devices SET banned=true, force_kick=true WHERE hwid=$1`, parts[2])
			b.send(chatID, "⛔ Banni : <code>"+htmlEsc(parts[2])+"</code>.", nil)
		}
	case "unban":
		if len(parts) >= 3 {
			_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.devices SET banned=false WHERE hwid=$1`, parts[2])
			b.send(chatID, "✅ Débanni : <code>"+htmlEsc(parts[2])+"</code>.", nil)
		}
	case "msg":
		if len(parts) >= 4 {
			_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.devices SET device_message=$2 WHERE hwid=$1`, parts[2], strings.Join(parts[3:], " "))
			b.send(chatID, "📩 Message envoyé à <code>"+htmlEsc(parts[2])+"</code>.", nil)
		}
	}
}
