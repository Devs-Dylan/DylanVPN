package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ---------- Full Config Creation Wizard ----------

func (b *Bot) startConfigWizard(chatID, msgID, userID int64) {
	b.setWizard(userID, &WizardState{
		Flow:  "cfg",
		Step:  "mode",
		MsgID: msgID,
		Data: map[string]string{
			"mode":       "app",
			"target":     "code", // code | hwid | group | broadcast
			"gb":         "10",
			"daily_gb":   "0",
			"quota_mode": "total",
			"dur_sec":    strconv.FormatInt(30*86400, 10),
			"dur_lbl":    "30j",
			"max_users":  "1",
			"down_mbps":  "0",
			"up_mbps":    "0",
			"client":     "",
			"hwid":       "",
			"group_id":   "0",
			"group_name": "",
			"backup_id":  "0",
			"backup_nm":  "",
		},
	})
	kb := &tgMarkup{InlineKeyboard: [][]tgButton{
		{{Text: "🔑 Config App (Code / HWID / Groupe)", CallbackData: "wiz:mode:app"}},
		{{Text: "🔗 Config NPV (VLESS URI)", CallbackData: "wiz:mode:npv"}},
		{{Text: "❌ Annuler", CallbackData: "wiz:cancel"}},
	}}
	b.edit(chatID, msgID, "<b>➕ ASSISTANT DE CRÉATION · ÉTAPE 1/7</b>\n<code>"+divider+"</code>\n\nQuel type de config veux-tu créer ?", kb)
}

func (b *Bot) wizPickServerView(ctx context.Context, chatID, msgID int64, mode string) {
	query := `SELECT id, name, COALESCE(carrier,''), COALESCE(protocol,''), COALESCE(vps_id,1) FROM devs_vpn.servers WHERE enabled=true`
	if mode == "npv" {
		query += ` AND lower(protocol)='vless'`
	}
	query += ` ORDER BY vps_id, id`
	rows, err := b.db.Query(ctx, query)
	if err != nil {
		b.edit(chatID, msgID, "❌ Erreur DB : "+htmlEsc(err.Error()), mainMenu())
		return
	}
	defer rows.Close()
	var btns [][]tgButton
	if mode == "npv" {
		btns = append(btns, []tgButton{
			{Text: "⚖️ Auto (VPS #2 / #3 moins chargé)", CallbackData: "wiz:srv:auto"},
		})
	}
	for rows.Next() {
		var id, vid int64
		var name, car, proto string
		if rows.Scan(&id, &name, &car, &proto, &vid) != nil {
			continue
		}
		ic := "🟠"
		if strings.ToLower(car) == "mtn" {
			ic = "🟡"
		}
		btns = append(btns, []tgButton{
			{Text: fmt.Sprintf("%s VPS#%d · %s (%s)", ic, vid, name, strings.ToUpper(proto)), CallbackData: fmt.Sprintf("wiz:srv:%d", id)},
		})
	}
	btns = append(btns, []tgButton{{Text: "❌ Annuler", CallbackData: "wiz:cancel"}})
	b.edit(chatID, msgID, "<b>🛰️ ÉTAPE 2/7 · CHOISIS LE SERVEUR</b>\n<code>"+divider+"</code>\n\nSélectionne le serveur principal :", &tgMarkup{InlineKeyboard: btns})
}

func (b *Bot) wizPickTargetView(chatID, msgID int64, mode string) {
	rows := [][]tgButton{
		{{Text: "👤 Client précis (saisir HWID)", CallbackData: "wiz:tgt:hwid"}},
		{{Text: "🔑 Code libre (à activer dans l'app)", CallbackData: "wiz:tgt:code"}},
		{{Text: "👥 Groupe de clients", CallbackData: "wiz:tgt:group"}},
		{{Text: "📢 Broadcast (tous les appareils)", CallbackData: "wiz:tgt:broadcast"}},
		{{Text: "❌ Annuler", CallbackData: "wiz:cancel"}},
	}
	if mode == "npv" {
		rows = [][]tgButton{
			{{Text: "🔗 Lien VLESS libre (NPV / v2rayNG)", CallbackData: "wiz:tgt:code"}},
			{{Text: "👤 Client nommé / HWID", CallbackData: "wiz:tgt:hwid"}},
			{{Text: "❌ Annuler", CallbackData: "wiz:cancel"}},
		}
	}
	b.edit(chatID, msgID, "<b>🎯 ÉTAPE 3/7 · DESTINATAIRE</b>\n<code>"+divider+"</code>\n\nÀ qui veux-tu attribuer cette config ?", &tgMarkup{InlineKeyboard: rows})
}

func (b *Bot) wizPickGroupView(ctx context.Context, chatID, msgID int64) {
	rows, err := b.db.Query(ctx, `
		SELECT g.id, g.name, COALESCE(g.vps_id,1),
		       (SELECT count(*) FROM devs_vpn.group_members gm WHERE gm.group_id = g.id)
		FROM devs_vpn.groups g ORDER BY g.id DESC LIMIT 20
	`)
	if err != nil {
		b.edit(chatID, msgID, "❌ Erreur DB : "+htmlEsc(err.Error()), cancelKB())
		return
	}
	defer rows.Close()
	var btns [][]tgButton
	n := 0
	for rows.Next() {
		var id, vid, mc int64
		var name string
		if rows.Scan(&id, &name, &vid, &mc) != nil {
			continue
		}
		n++
		btns = append(btns, []tgButton{
			{Text: fmt.Sprintf("👥 %s (VPS#%d · %d membres)", name, vid, mc), CallbackData: fmt.Sprintf("wiz:grp:%d:%d", id, mc)},
		})
	}
	if n == 0 {
		btns = append(btns, []tgButton{{Text: "➕ Créer un groupe d'abord", CallbackData: "grp:new"}})
	}
	btns = append(btns, []tgButton{{Text: "⬅️ Retour", CallbackData: "wiz:back:tgt"}, {Text: "❌ Annuler", CallbackData: "wiz:cancel"}})
	b.edit(chatID, msgID, "<b>👥 CHOISIS LE GROUPE DESTINATAIRE</b>\n<code>"+divider+"</code>", &tgMarkup{InlineKeyboard: btns})
}

func (b *Bot) wizPickQuotaView(chatID, msgID int64) {
	kb := &tgMarkup{InlineKeyboard: [][]tgButton{
		{{Text: "0.5 Go", CallbackData: "wiz:gb:0.5"}, {Text: "1 Go", CallbackData: "wiz:gb:1"}, {Text: "2 Go", CallbackData: "wiz:gb:2"}, {Text: "5 Go", CallbackData: "wiz:gb:5"}},
		{{Text: "10 Go", CallbackData: "wiz:gb:10"}, {Text: "20 Go", CallbackData: "wiz:gb:20"}, {Text: "30 Go", CallbackData: "wiz:gb:30"}, {Text: "50 Go", CallbackData: "wiz:gb:50"}},
		{{Text: "100 Go", CallbackData: "wiz:gb:100"}, {Text: "500 Go", CallbackData: "wiz:gb:500"}, {Text: "♾️ Illimité", CallbackData: "wiz:gb:0"}},
		{{Text: "✏️ Saisir un quota personnalisé (Go)", CallbackData: "wiz:gb:custom"}},
		{{Text: "🔄 Mode : Total vs Journalier", CallbackData: "wiz:qmode:ask"}},
		{{Text: "❌ Annuler", CallbackData: "wiz:cancel"}},
	}}
	b.edit(chatID, msgID, "<b>💾 ÉTAPE 4/7 · QUOTA DE DONNÉES</b>\n<code>"+divider+"</code>\n\nChoisis un quota ou saisis une valeur exacte (ex: <code>1.5</code>, <code>15</code>, <code>250</code>) :", kb)
}

func (b *Bot) wizPickDurationView(chatID, msgID int64) {
	kb := &tgMarkup{InlineKeyboard: [][]tgButton{
		{{Text: "1j", CallbackData: "wiz:dur:86400:1j"}, {Text: "3j", CallbackData: "wiz:dur:259200:3j"}, {Text: "7j", CallbackData: "wiz:dur:604800:7j"}, {Text: "14j", CallbackData: "wiz:dur:1209600:14j"}},
		{{Text: "30j", CallbackData: "wiz:dur:2592000:30j"}, {Text: "60j", CallbackData: "wiz:dur:5184000:60j"}, {Text: "90j", CallbackData: "wiz:dur:7776000:90j"}, {Text: "365j", CallbackData: "wiz:dur:31536000:365j"}},
		{{Text: "6h", CallbackData: "wiz:dur:21600:6h"}, {Text: "12h", CallbackData: "wiz:dur:43200:12h"}, {Text: "♾️ Illimitée", CallbackData: "wiz:dur:0:Illimitée"}},
		{{Text: "✏️ Saisir une durée custom (ex: 45m, 18h, 21j)", CallbackData: "wiz:dur:custom"}},
		{{Text: "❌ Annuler", CallbackData: "wiz:cancel"}},
	}}
	b.edit(chatID, msgID, "<b>⏳ ÉTAPE 5/7 · DURÉE DE VALIDITÉ</b>\n<code>"+divider+"</code>\n\nChoisis ou saisis la durée :", kb)
}

func (b *Bot) wizPickMaxUsersView(chatID, msgID int64) {
	kb := &tgMarkup{InlineKeyboard: [][]tgButton{
		{{Text: "1", CallbackData: "wiz:max:1"}, {Text: "2", CallbackData: "wiz:max:2"}, {Text: "3", CallbackData: "wiz:max:3"}, {Text: "5", CallbackData: "wiz:max:5"}},
		{{Text: "10", CallbackData: "wiz:max:10"}, {Text: "20", CallbackData: "wiz:max:20"}, {Text: "50", CallbackData: "wiz:max:50"}, {Text: "♾️ 999", CallbackData: "wiz:max:999"}},
		{{Text: "✏️ Saisir un nombre exact", CallbackData: "wiz:max:custom"}},
		{{Text: "❌ Annuler", CallbackData: "wiz:cancel"}},
	}}
	b.edit(chatID, msgID, "<b>📱 ÉTAPE 6/7 · NOMBRE MAX D'IMPORTATIONS</b>\n<code>"+divider+"</code>\n\nCombien d'appareils maximum peuvent importer cette config ?", kb)
}

func (b *Bot) wizSummaryView(ctx context.Context, chatID, msgID int64, w *WizardState) {
	d := w.Data
	modeLbl := "Code App"
	if d["mode"] == "npv" {
		modeLbl = "NPV (VLESS)"
	}
	tgtLbl := "🔑 Code libre"
	switch d["target"] {
	case "hwid":
		tgtLbl = "👤 HWID: <code>" + htmlEsc(d["hwid"]) + "</code>"
	case "group":
		tgtLbl = "👥 Groupe: <b>" + htmlEsc(d["group_name"]) + "</b>"
	case "broadcast":
		tgtLbl = "📢 Broadcast (tous)"
	}
	quotaLbl := d["gb"] + " Go"
	if d["gb"] == "0" {
		quotaLbl = "♾️ Illimité"
	}
	if d["quota_mode"] == "daily" && d["daily_gb"] != "0" {
		quotaLbl += " (" + d["daily_gb"] + " Go/jour)"
	}
	spdLbl := "Illimité"
	if d["down_mbps"] != "0" || d["up_mbps"] != "0" {
		spdLbl = fmt.Sprintf("↓ %s / ↑ %s Mbps", d["down_mbps"], d["up_mbps"])
	}
	bkLbl := "Aucun"
	if d["backup_nm"] != "" {
		bkLbl = d["backup_nm"]
	}
	cliLbl := orDash(d["client"])

	txt := fmt.Sprintf(
		"<b>✅ ÉTAPE 7/7 · RÉCAPITULATIF CONFIG</b>\n"+
			"<code>%s</code>\n\n"+
			"• Type : <b>%s</b>\n"+
			"• Serveur : <b>%s</b>\n"+
			"• Secours : <b>%s</b>\n"+
			"• Destinataire : %s\n"+
			"• Nom client : <b>%s</b>\n"+
			"• Quota : <b>%s</b>\n"+
			"• Durée : <b>%s</b>\n"+
			"• Max importations : <b>%s</b>\n"+
			"• Débit : <b>%s</b>\n\n"+
			"<i>Tu peux modifier n'importe quel champ avant de créer :</i>",
		divider, modeLbl, htmlEsc(d["srv_name"]), htmlEsc(bkLbl),
		tgtLbl, htmlEsc(cliLbl), quotaLbl, d["dur_lbl"], d["max_users"], spdLbl,
	)
	kb := &tgMarkup{InlineKeyboard: [][]tgButton{
		{{Text: "🚀 CRÉER LA CONFIG MAINTENANT", CallbackData: "wiz:commit"}},
		{
			{Text: "✏️ Nom client", CallbackData: "wiz:edit:client"},
			{Text: "💾 Quota", CallbackData: "wiz:edit:gb"},
			{Text: "⏳ Durée", CallbackData: "wiz:edit:dur"},
		},
		{
			{Text: "📱 Max imp.", CallbackData: "wiz:edit:max"},
			{Text: "⚡ Débit", CallbackData: "wiz:edit:speed"},
			{Text: "🛡️ Secours", CallbackData: "wiz:edit:backup"},
		},
		{
			{Text: "🛰️ Serveur", CallbackData: "wiz:edit:srv"},
			{Text: "🎯 Dest.", CallbackData: "wiz:edit:tgt"},
			{Text: "❌ Annuler", CallbackData: "wiz:cancel"},
		},
	}}
	b.edit(chatID, msgID, txt, kb)
}

func (b *Bot) commitConfigWizard(ctx context.Context, w *WizardState) (string, *tgMarkup, error) {
	d := w.Data
	srvID, _ := strconv.ParseInt(d["srv_id"], 10, 64)
	var srvName, carrier, vlessStr, proto string
	err := b.db.QueryRow(ctx, `SELECT name, COALESCE(carrier,'orange'), COALESCE(vless_cfg,''), COALESCE(protocol,'') FROM devs_vpn.servers WHERE id=$1`, srvID).
		Scan(&srvName, &carrier, &vlessStr, &proto)
	if err != nil {
		return "", nil, fmt.Errorf("serveur #%d introuvable", srvID)
	}

	gb, _ := strconv.ParseFloat(d["gb"], 64)
	dailyGB, _ := strconv.ParseFloat(d["daily_gb"], 64)
	durSec, _ := strconv.ParseInt(d["dur_sec"], 10, 64)
	maxUsers, _ := strconv.Atoi(d["max_users"])
	if maxUsers <= 0 {
		maxUsers = 1
	}
	downMbps, _ := strconv.Atoi(d["down_mbps"])
	upMbps, _ := strconv.Atoi(d["up_mbps"])
	grpID, _ := strconv.ParseInt(d["group_id"], 10, 64)
	bkID, _ := strconv.ParseInt(d["backup_id"], 10, 64)
	bkName := d["backup_nm"]
	isBroadcast := d["target"] == "broadcast"
	hwid := ""
	if d["target"] == "hwid" {
		hwid = strings.TrimSpace(d["hwid"])
	}
	clientName := strings.TrimSpace(d["client"])
	if clientName == "" {
		if d["target"] == "group" && d["group_name"] != "" {
			clientName = "Groupe " + d["group_name"]
		} else if isBroadcast {
			clientName = "Broadcast"
		} else if hwid != "" {
			clientName = shortStr(hwid, 16)
		} else {
			clientName = "TG-" + time.Now().Format("0102-1504")
		}
	}
	expiresStr := ""
	if durSec > 0 {
		expiresStr = time.Now().UTC().Add(time.Duration(durSec) * time.Second).Format("2006-01-02 15:04:05")
	}
	code := randCode()
	uuid := ""
	relayHost := ""
	if d["mode"] == "npv" {
		uuid = randUUID()
		vc := map[string]any{}
		_ = json.Unmarshal([]byte(vlessStr), &vc)
		relayHost = "devs-vpn-relay-turbo.ai.studio"
		if h, ok := vc["host_hdr"].(string); ok && strings.TrimSpace(h) != "" {
			relayHost = strings.TrimSpace(h)
		}
	}
	planName := fmt.Sprintf("TG %.1f Go · %s", gb, d["dur_lbl"])
	if gb <= 0 {
		planName = fmt.Sprintf("TG Illimité · %s", d["dur_lbl"])
	}
	qmode := d["quota_mode"]
	if qmode == "" {
		qmode = "total"
	}

	var grpIDArg, bkIDArg any
	if grpID > 0 {
		grpIDArg = grpID
	}
	if bkID > 0 {
		bkIDArg = bkID
	}

	var newID int64
	err = b.db.QueryRow(ctx, `
		INSERT INTO devs_vpn.configs (
			hwid, server_id, server_name, created, expires, revoked, code, gb, daily_gb,
			down_mbps, up_mbps, plan_name, client, code9, state, used, max_users,
			online_ts, rev, carrier, admin_id, client_uuid, relay_host,
			is_broadcast, quota_mode, group_id, group_name, backup_server_id, backup_server_name
		) VALUES (
			$1, $2, $3, to_char(now(),'YYYY-MM-DD HH24:MI:SS'), $4, false, '', $5, $6,
			$7, $8, $9, $10, $11, 'actif', 0, $12,
			0, 1, $13, 0, $14, $15,
			$16, $17, $18, $19, $20, $21
		) RETURNING id
	`, hwid, srvID, srvName, expiresStr, gb, dailyGB,
		downMbps, upMbps, planName, clientName, code, maxUsers,
		carrier, uuid, relayHost,
		isBroadcast, qmode, grpIDArg, d["group_name"], bkIDArg, bkName,
	).Scan(&newID)
	if err != nil {
		return "", nil, err
	}

	b.logAudit(ctx, "tg_wiz_create", fmt.Sprintf("#%d", newID), fmt.Sprintf("%s srv=%d tgt=%s gb=%g dur=%s max=%d", d["mode"], srvID, d["target"], gb, d["dur_lbl"], maxUsers))

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("🎉 <b>CONFIG #%d CRÉÉE !</b>\n<code>%s</code>\n\n", newID, divider))
	sb.WriteString(fmt.Sprintf("• Client : <b>%s</b>\n• Serveur : <b>%s</b> (%s)\n", htmlEsc(clientName), htmlEsc(srvName), carrierBadge(carrier)))
	if bkName != "" {
		sb.WriteString(fmt.Sprintf("• Secours : <b>%s</b>\n", htmlEsc(bkName)))
	}
	sb.WriteString(fmt.Sprintf("• Quota : <b>%g Go</b> (mode: %s) · Max imp. : <b>%d</b>\n", gb, qmode, maxUsers))
	sb.WriteString(fmt.Sprintf("• Expiration : <code>%s</code>\n", orDash(expiresStr)))
	if hwid != "" {
		sb.WriteString(fmt.Sprintf("• HWID : <code>%s</code>\n", htmlEsc(hwid)))
	}
	if grpID > 0 {
		sb.WriteString(fmt.Sprintf("• Groupe : <b>%s</b> (#%d)\n", htmlEsc(d["group_name"]), grpID))
	}
	if d["mode"] == "npv" && uuid != "" {
		uri, _ := b.buildVLESSURI(ctx, srvID, uuid, clientName)
		sb.WriteString(fmt.Sprintf("\n<b>Lien VLESS (NPV / v2rayNG) :</b>\n<code>%s</code>", htmlEsc(uri)))
	} else {
		sb.WriteString(fmt.Sprintf("\n<b>Code d'importation :</b>\n<code>%s</code>", code))
	}

	kb := &tgMarkup{InlineKeyboard: [][]tgButton{
		{{Text: fmt.Sprintf("⚙️ Ouvrir la fiche #%d", newID), CallbackData: fmt.Sprintf("cfg:view:%d", newID)}},
		{{Text: "➕ Créer une autre", CallbackData: "wiz:start"}, {Text: "🏠 Menu", CallbackData: "menu:home"}},
	}}
	return sb.String(), kb, nil
}

func (b *Bot) buildVLESSURI(ctx context.Context, srvID int64, uuid, label string) (string, error) {
	var srvPort int64
	var srvHost, srvSni, vlessStr string
	err := b.db.QueryRow(ctx, `SELECT host, port, COALESCE(sni,''), COALESCE(vless_cfg,'') FROM devs_vpn.servers WHERE id=$1`, srvID).
		Scan(&srvHost, &srvPort, &srvSni, &vlessStr)
	if err != nil {
		return "", err
	}
	if s := b.getSetting(ctx, "super_custom_sni"); s != "" {
		srvSni = s
	}
	if h := b.getSetting(ctx, "super_custom_host"); h != "" {
		srvHost = h
	}
	vc := map[string]any{}
	_ = json.Unmarshal([]byte(vlessStr), &vc)
	path := "/vless"
	if p, ok := vc["path"].(string); ok && strings.TrimSpace(p) != "" {
		path = strings.TrimSpace(p)
	}
	wsHost := "devs-vpn-relay-turbo.ai.studio"
	if h, ok := vc["host_hdr"].(string); ok && strings.TrimSpace(h) != "" {
		wsHost = strings.TrimSpace(h)
	}
	fp := "chrome"
	if f, ok := vc["fp"].(string); ok && strings.TrimSpace(f) != "" {
		fp = strings.TrimSpace(f)
	}
	return fmt.Sprintf(
		"vless://%s@%s:%d?encryption=none&security=tls&sni=%s&fp=%s&alpn=http/1.1&allowInsecure=1&verifyPeerCertByName=%s&type=ws&host=%s&path=%s#%s",
		uuid, srvHost, srvPort, url.QueryEscape(srvSni), url.QueryEscape(fp), url.QueryEscape(srvHost),
		url.QueryEscape(wsHost), url.QueryEscape(path), url.QueryEscape(label),
	), nil
}
