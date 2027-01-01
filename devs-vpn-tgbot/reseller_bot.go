package main

import (
	"context"
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func verifyPBKDF2(pw, stored string) bool {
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
	got := hex.EncodeToString(dk)
	return subtle.ConstantTimeCompare([]byte(got), []byte(p[2])) == 1
}

func (b *Bot) getResellerSession(ctx context.Context, tgUID int64) int64 {
	m := map[string]int64{}
	_ = json.Unmarshal([]byte(b.getSetting(ctx, "tg_reseller_sessions")), &m)
	return m[strconv.FormatInt(tgUID, 10)]
}

func (b *Bot) setResellerSession(ctx context.Context, tgUID, resID int64) {
	m := map[string]int64{}
	_ = json.Unmarshal([]byte(b.getSetting(ctx, "tg_reseller_sessions")), &m)
	k := strconv.FormatInt(tgUID, 10)
	if resID <= 0 {
		delete(m, k)
	} else {
		m[k] = resID
	}
	raw, _ := json.Marshal(m)
	_ = b.setSetting(ctx, "tg_reseller_sessions", string(raw))
}

func (b *Bot) resellerHomeView(ctx context.Context, resID int64) (string, *tgMarkup) {
	var u, disp, sni string
	var cgb, ugb float64
	var vid int64
	var en bool
	err := b.db.QueryRow(ctx, `
		SELECT username, COALESCE(NULLIF(display_name,''),username), COALESCE(credit_gb,0), COALESCE(used_gb,0),
		       COALESCE(vps_id,2), COALESCE(enabled,true), COALESCE(custom_sni,'')
		FROM devs_vpn.resellers WHERE id=$1
	`, resID).Scan(&u, &disp, &cgb, &ugb, &vid, &en, &sni)
	if err != nil || !en {
		return "⛔ Compte revendeur désactivé ou introuvable.", nil
	}
	rem := cgb - ugb
	if rem < 0 {
		rem = 0
	}
	pct := 0.0
	if cgb > 0 {
		pct = (rem / cgb) * 100.0
	}
	var cnt int64
	_ = b.db.QueryRow(ctx, `SELECT count(*) FROM devs_vpn.configs WHERE reseller_id=$1 AND state='actif' AND NOT COALESCE(revoked,false)`, resID).Scan(&cnt)

	txt := fmt.Sprintf(
		"<b>🤝 PORTAIL REVENDEUR · %s</b>\n<code>%s</code>\n\n"+
			"• Identifiant : <code>%s</code> · Serveur : <b>VPS #%d</b>\n"+
			"• Configs actives : <b>%d</b>\n"+
			"• Crédit restant : <b>%.2f Go</b> / %.0f Go\n"+
			"  <code>%s</code>\n"+
			"• SNI perso : <code>%s</code>",
		htmlEsc(disp), divider, htmlEsc(u), vid, cnt, rem, cgb, progressBar(pct, 10), htmlEsc(orDash(sni)),
	)
	kb := &tgMarkup{InlineKeyboard: [][]tgButton{
		{
			{Text: "🔗 Créer NPV 2 Go (7j)", CallbackData: "rm:npv:2:7"},
			{Text: "🔗 Créer NPV 5 Go (15j)", CallbackData: "rm:npv:5:15"},
		},
		{
			{Text: "🔗 Créer NPV 10 Go (30j)", CallbackData: "rm:npv:10:30"},
			{Text: "🔑 Code Orange 10 Go", CallbackData: "rm:app:orange:10:30"},
		},
		{
			{Text: "🟡 MTN 500 Mo", CallbackData: "rm:app:mtn500:0.5:14"},
			{Text: "🟡 MTN 1 Go", CallbackData: "rm:app:mtn1g:1:14"},
		},
		{
			{Text: "📦 Mes configs", CallbackData: "rm:list"},
			{Text: "🔄 Actualiser", CallbackData: "rm:home"},
		},
		{
			{Text: "🚪 Déconnexion", CallbackData: "rm:logout"},
		},
	}}
	return txt, kb
}

func (b *Bot) resellerListView(ctx context.Context, resID int64) (string, *tgMarkup) {
	rows, err := b.db.Query(ctx, `
		SELECT id, COALESCE(NULLIF(client,''),'—'), COALESCE(state,''), COALESCE(used,0), COALESCE(gb,0), COALESCE(code9,'')
		FROM devs_vpn.configs WHERE reseller_id=$1 ORDER BY id DESC LIMIT 12
	`, resID)
	if err != nil {
		return "❌ Erreur DB.", nil
	}
	defer rows.Close()
	var sb strings.Builder
	sb.WriteString("<b>📦 MES 12 DERNIÈRES CONFIGS</b>\n<code>" + divider + "</code>\n\n")
	n := 0
	for rows.Next() {
		var id, used int64
		var gb float64
		var cli, st, code string
		if rows.Scan(&id, &cli, &st, &used, &gb, &code) == nil {
			n++
			sb.WriteString(fmt.Sprintf("• <code>#%d</code> <b>%s</b> [%s] — %s/%g Go\n  <code>%s</code>\n", id, htmlEsc(cli), htmlEsc(st), fmtBytes(used), gb, htmlEsc(code)))
		}
	}
	if n == 0 {
		sb.WriteString("<i>Aucune config créée.</i>")
	}
	return sb.String(), &tgMarkup{InlineKeyboard: [][]tgButton{{{Text: "⬅️ Retour", CallbackData: "rm:home"}}}}
}

func (b *Bot) resellerCreate(ctx context.Context, resID int64, isNPV bool, kind string, gb float64, days int) (string, *tgMarkup) {
	var cgb, ugb float64
	var vid int64
	var sniPerso, hostPerso, u string
	var en bool
	err := b.db.QueryRow(ctx, `
		SELECT username, COALESCE(credit_gb,0), COALESCE(used_gb,0), COALESCE(vps_id,2),
		       COALESCE(enabled,true), COALESCE(custom_sni,''), COALESCE(custom_host,'')
		FROM devs_vpn.resellers WHERE id=$1
	`, resID).Scan(&u, &cgb, &ugb, &vid, &en, &sniPerso, &hostPerso)
	if err != nil || !en {
		return "⛔ Compte revendeur désactivé.", nil
	}
	if cgb-ugb < gb {
		return fmt.Sprintf("⚠️ Crédit insuffisant (%.2f Go restants, %g Go requis).", cgb-ugb, gb), &tgMarkup{InlineKeyboard: [][]tgButton{{{Text: "⬅️ Retour", CallbackData: "rm:home"}}}}
	}

	var srvID, srvPort int64
	var srvName, srvHost, srvSni, vlessStr, carrier string
	if isNPV || kind == "orange" {
		carrier = "orange"
		err = b.db.QueryRow(ctx, `
			SELECT id, name, host, port, COALESCE(sni,''), COALESCE(vless_cfg,'')
			FROM devs_vpn.servers
			WHERE vps_id=$1 AND enabled=true AND lower(protocol)='vless' AND lower(COALESCE(carrier,''))<>'mtn'
			ORDER BY id LIMIT 1
		`, vid).Scan(&srvID, &srvName, &srvHost, &srvPort, &srvSni, &vlessStr)
		if err != nil {
			// Fallback to any enabled VLESS server
			err = b.db.QueryRow(ctx, `
				SELECT id, name, host, port, COALESCE(sni,''), COALESCE(vless_cfg,'')
				FROM devs_vpn.servers WHERE enabled=true AND lower(protocol)='vless' AND lower(COALESCE(carrier,''))<>'mtn'
				ORDER BY id LIMIT 1
			`).Scan(&srvID, &srvName, &srvHost, &srvPort, &srvSni, &vlessStr)
		}
	} else if kind == "mtn500" {
		carrier = "mtn"
		err = b.db.QueryRow(ctx, `SELECT id, name, host, port, COALESCE(sni,''), COALESCE(vless_cfg,'') FROM devs_vpn.servers WHERE vps_id=$1 AND enabled=true AND name ILIKE '%RAMAN%' LIMIT 1`, vid).Scan(&srvID, &srvName, &srvHost, &srvPort, &srvSni, &vlessStr)
	} else {
		carrier = "mtn"
		err = b.db.QueryRow(ctx, `SELECT id, name, host, port, COALESCE(sni,''), COALESCE(vless_cfg,'') FROM devs_vpn.servers WHERE vps_id=$1 AND enabled=true AND name ILIKE '%MTN1%' LIMIT 1`, vid).Scan(&srvID, &srvName, &srvHost, &srvPort, &srvSni, &vlessStr)
	}
	if err != nil {
		return "❌ Aucun serveur actif disponible.", &tgMarkup{InlineKeyboard: [][]tgButton{{{Text: "⬅️ Retour", CallbackData: "rm:home"}}}}
	}
	if strings.TrimSpace(sniPerso) != "" {
		srvSni = strings.TrimSpace(sniPerso)
	}
	if strings.TrimSpace(hostPerso) != "" {
		srvHost = strings.TrimSpace(hostPerso)
	}
	uuid := ""
	wsHost := ""
	path := "/vless"
	if isNPV {
		uuid = randUUID()
		vc := map[string]any{}
		_ = json.Unmarshal([]byte(vlessStr), &vc)
		wsHost = "devs-vpn-relay-turbo.ai.studio"
		if h, ok := vc["host_hdr"].(string); ok && strings.TrimSpace(h) != "" {
			wsHost = strings.TrimSpace(h)
		}
		if p, ok := vc["path"].(string); ok && strings.TrimSpace(p) != "" {
			path = strings.TrimSpace(p)
		}
	}
	code := randCode()
	lbl := fmt.Sprintf("%s-%s", u, time.Now().Format("0102-1504"))
	var newID int64
	err = b.db.QueryRow(ctx, `
		INSERT INTO devs_vpn.configs (
			hwid, server_id, server_name, created, expires, revoked, code, gb, down_mbps, up_mbps,
			plan_name, client, code9, state, used, max_users, online_ts, rev, carrier, admin_id, reseller_id, client_uuid, relay_host
		) VALUES (
			'', $1, $2, to_char(now(),'YYYY-MM-DD HH24:MI:SS'),
			to_char(now() + ($3 || ' days')::interval, 'YYYY-MM-DD HH24:MI:SS'),
			false, '', $4, 0, 0, $5, $6, $7, 'actif', 0, 1, 0, 1, $8, 0, $9, $10, $11
		) RETURNING id
	`, srvID, srvName, strconv.Itoa(days), gb, fmt.Sprintf("Revendeur %g Go · %dj", gb, days), lbl, code, carrier, resID, uuid, wsHost).Scan(&newID)
	if err != nil {
		return "❌ Erreur : " + htmlEsc(err.Error()), nil
	}
	_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.resellers SET used_gb = used_gb + $2 WHERE id=$1`, resID, gb)
	b.logAudit(ctx, "tg_res_create", fmt.Sprintf("#%d", newID), fmt.Sprintf("by=%s %gGo %dj", u, gb, days))

	backKB := &tgMarkup{InlineKeyboard: [][]tgButton{{{Text: "⬅️ Mon portail", CallbackData: "rm:home"}}}}
	if isNPV {
		uri := fmt.Sprintf("vless://%s@%s:%d?encryption=none&security=tls&sni=%s&fp=chrome&alpn=http/1.1&allowInsecure=1&verifyPeerCertByName=%s&type=ws&host=%s&path=%s#%s",
			uuid, srvHost, srvPort, url.QueryEscape(srvSni), url.QueryEscape(srvHost), url.QueryEscape(wsHost), url.QueryEscape(path), url.QueryEscape(lbl))
		return fmt.Sprintf("✅ <b>NPV #%d créé</b> (-%g Go)\n• Serveur : <b>%s</b>\n\n<code>%s</code>", newID, gb, htmlEsc(srvName), htmlEsc(uri)), backKB
	}
	return fmt.Sprintf("✅ <b>Code App #%d créé</b> (-%g Go)\n• Serveur : <b>%s</b>\n\n<code>%s</code>", newID, gb, htmlEsc(srvName), code), backKB
}

func (b *Bot) handleResellerLogin(ctx context.Context, m *tgMessage, parts []string) {
	if len(parts) < 3 {
		b.send(m.Chat.ID, "Usage : <code>/login identifiant motdepasse</code>", nil)
		return
	}
	u, pw := parts[1], parts[2]
	var id int64
	var hash string
	var en bool
	err := b.db.QueryRow(ctx, `SELECT id, COALESCE(password_hash,''), COALESCE(enabled,true) FROM devs_vpn.resellers WHERE username=$1`, u).Scan(&id, &hash, &en)
	if err != nil || !en || !verifyPBKDF2(pw, hash) {
		b.send(m.Chat.ID, "❌ Identifiants invalides ou compte désactivé.", nil)
		return
	}
	b.setResellerSession(ctx, m.From.ID, id)
	v, kb := b.resellerHomeView(ctx, id)
	b.send(m.Chat.ID, v, kb)
}

func (b *Bot) handleResellerCallback(ctx context.Context, cq *tgCallbackQuery, resID int64) {
	chatID := cq.Message.Chat.ID
	msgID := cq.Message.MessageID
	data := cq.Data
	switch {
	case data == "rm:home":
		b.answerCB(cq.ID, "", false)
		v, kb := b.resellerHomeView(ctx, resID)
		b.edit(chatID, msgID, v, kb)
	case data == "rm:list":
		b.answerCB(cq.ID, "", false)
		v, kb := b.resellerListView(ctx, resID)
		b.edit(chatID, msgID, v, kb)
	case data == "rm:logout":
		b.setResellerSession(ctx, cq.From.ID, 0)
		b.answerCB(cq.ID, "Déconnecté", false)
		b.edit(chatID, msgID, "🚪 Déconnecté du portail revendeur. Utilise <code>/login user pass</code> pour te reconnecter.", nil)
	case strings.HasPrefix(data, "rm:npv:"):
		p := strings.Split(data, ":")
		gb, _ := strconv.ParseFloat(p[2], 64)
		days, _ := strconv.Atoi(p[3])
		b.answerCB(cq.ID, "Création...", false)
		v, kb := b.resellerCreate(ctx, resID, true, "orange", gb, days)
		b.edit(chatID, msgID, v, kb)
	case strings.HasPrefix(data, "rm:app:"):
		p := strings.Split(data, ":")
		kind := p[2]
		gb, _ := strconv.ParseFloat(p[3], 64)
		days, _ := strconv.Atoi(p[4])
		b.answerCB(cq.ID, "Création...", false)
		v, kb := b.resellerCreate(ctx, resID, false, kind, gb, days)
		b.edit(chatID, msgID, v, kb)
	}
}
