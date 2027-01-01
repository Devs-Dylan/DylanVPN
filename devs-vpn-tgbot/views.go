package main

import (
	"context"
	"fmt"
	"strings"
)

// ---------- Configs list & full card ----------

func (b *Bot) configsListView(ctx context.Context, offset int) (string, *tgMarkup) {
	if offset < 0 {
		offset = 0
	}
	var total int64
	_ = b.db.QueryRow(ctx, `SELECT count(*) FROM devs_vpn.configs`).Scan(&total)
	rows, err := b.db.Query(ctx, `
		SELECT id, COALESCE(NULLIF(client,''),'—'), COALESCE(server_name,'—'), COALESCE(state,''),
		       COALESCE(revoked,false), COALESCE(used,0), COALESCE(gb,0), COALESCE(client_uuid,'')
		FROM devs_vpn.configs ORDER BY id DESC LIMIT 8 OFFSET $1
	`, offset)
	if err != nil {
		return "❌ Erreur DB : " + htmlEsc(err.Error()), backHomeKB("menu:configs:0")
	}
	defer rows.Close()
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("<b>📦 CONFIGS (%d total · page %d)</b>\n<code>%s</code>\n\n", total, offset/8+1, divider))
	var btns [][]tgButton
	var row []tgButton
	n := 0
	for rows.Next() {
		var id, used int64
		var gb float64
		var cli, srv, st, uuid string
		var rev bool
		if rows.Scan(&id, &cli, &srv, &st, &rev, &used, &gb, &uuid) != nil {
			continue
		}
		n++
		ic := "🟢"
		if rev || st == "revoque" {
			ic = "🚫"
		} else if st == "pause" {
			ic = "⏸️"
		} else if st == "expire" {
			ic = "⌛"
		}
		tag := "APP"
		if uuid != "" {
			tag = "NPV"
		}
		sb.WriteString(fmt.Sprintf("%s <code>#%d</code> <b>%s</b> [%s] — %s / %g Go\n  <i>%s</i>\n",
			ic, id, htmlEsc(shortStr(cli, 20)), tag, fmtBytes(used), gb, htmlEsc(shortStr(srv, 26))))
		row = append(row, tgButton{Text: fmt.Sprintf("%s #%d", ic, id), CallbackData: fmt.Sprintf("cfg:view:%d", id)})
		if len(row) == 4 {
			btns = append(btns, row)
			row = nil
		}
	}
	if len(row) > 0 {
		btns = append(btns, row)
	}
	if n == 0 {
		sb.WriteString("<i>Aucune config.</i>")
	}
	var nav []tgButton
	if offset > 0 {
		nav = append(nav, tgButton{Text: "⬅️ Préc.", CallbackData: fmt.Sprintf("menu:configs:%d", offset-8)})
	}
	if int64(offset+8) < total {
		nav = append(nav, tgButton{Text: "Suiv. ➡️", CallbackData: fmt.Sprintf("menu:configs:%d", offset+8)})
	}
	if len(nav) > 0 {
		btns = append(btns, nav)
	}
	btns = append(btns, []tgButton{{Text: "➕ Nouvelle config", CallbackData: "wiz:start"}, {Text: "🏠 Menu", CallbackData: "menu:home"}})
	return sb.String(), &tgMarkup{InlineKeyboard: btns}
}

func (b *Bot) configCard(ctx context.Context, id int64) (string, *tgMarkup, bool) {
	var used, srvID, ots, maxUsers, downMbps, upMbps int64
	var gb, dailyGB float64
	var cli, code, hw, srv, bkSrv, st, car, exp, uuid, grpName, qmode string
	var rev, isBC bool
	err := b.db.QueryRow(ctx, `
		SELECT COALESCE(NULLIF(client,''),'—'), COALESCE(code9,''), COALESCE(hwid,''),
		       COALESCE(server_id,0), COALESCE(server_name,'—'), COALESCE(backup_server_name,''),
		       COALESCE(state,''), COALESCE(carrier,''), COALESCE(expires,'—'),
		       COALESCE(client_uuid,''), COALESCE(group_name,''), COALESCE(quota_mode,'total'),
		       COALESCE(used,0), COALESCE(gb,0), COALESCE(daily_gb,0), COALESCE(online_ts,0),
		       COALESCE(max_users,1), COALESCE(down_mbps,0), COALESCE(up_mbps,0),
		       COALESCE(revoked,false), COALESCE(is_broadcast,false)
		FROM devs_vpn.configs WHERE id=$1
	`, id).Scan(&cli, &code, &hw, &srvID, &srv, &bkSrv, &st, &car, &exp, &uuid, &grpName, &qmode, &used, &gb, &dailyGB, &ots, &maxUsers, &downMbps, &upMbps, &rev, &isBC)
	if err != nil {
		return "", nil, false
	}
	var devCount int64
	_ = b.db.QueryRow(ctx, `SELECT count(*) FROM devs_vpn.config_devices WHERE config_id=$1`, id).Scan(&devCount)
	pct := 0.0
	if gb > 0 {
		pct = (float64(used) / (gb * 1073741824.0)) * 100.0
	}
	stIc := "🟢"
	if rev || st == "revoque" {
		stIc = "🚫"
	} else if st == "expire" {
		stIc = "⌛"
	} else if st == "pause" {
		stIc = "⏸️"
	}
	typ := "App"
	if uuid != "" {
		typ = "NPV (VLESS)"
	}
	extra := ""
	if grpName != "" {
		extra += fmt.Sprintf("\n• Groupe : <b>%s</b>", htmlEsc(grpName))
	}
	if isBC {
		extra += "\n• Mode : <b>📢 Broadcast</b>"
	}
	if bkSrv != "" {
		extra += fmt.Sprintf("\n• Secours : <b>%s</b>", htmlEsc(bkSrv))
	}
	if dailyGB > 0 {
		extra += fmt.Sprintf("\n• Quota/jour : <b>%g Go</b>", dailyGB)
	}
	if downMbps > 0 || upMbps > 0 {
		extra += fmt.Sprintf("\n• Débit : ↓%d / ↑%d Mbps", downMbps, upMbps)
	}
	txt := fmt.Sprintf(
		"<b>%s CONFIG #%d · %s</b>\n<code>%s</code>\n\n"+
			"• Type : <b>%s</b> · %s\n"+
			"• État : <b>%s</b> · Dernier ping : <i>%s</i>\n"+
			"• Serveur : <b>%s</b>\n"+
			"• Expiration : <code>%s</code>\n"+
			"• Trafic : <b>%s</b> / %g Go (%s)\n  <code>%s</code> <b>%.1f%%</b>\n"+
			"• Imports : <b>%d / %d</b> max\n"+
			"• HWID : <code>%s</code>\n"+
			"• Code : <code>%s</code>%s",
		stIc, id, htmlEsc(cli), divider,
		typ, carrierBadge(car), htmlEsc(st), ageStr(ots),
		htmlEsc(srv), htmlEsc(exp), fmtBytes(used), gb, qmode, progressBar(pct, 12), pct,
		devCount, maxUsers, htmlEsc(orDash(hw)), htmlEsc(orDash(code)), extra,
	)
	actBtn := tgButton{Text: "🚫 Révoquer", CallbackData: fmt.Sprintf("cfg:rev:%d", id)}
	if rev || st == "revoque" {
		actBtn = tgButton{Text: "✅ Réactiver", CallbackData: fmt.Sprintf("cfg:unrev:%d", id)}
	}
	pauseBtn := tgButton{Text: "⏸️ Pause", CallbackData: fmt.Sprintf("cfg:pause:%d", id)}
	if st == "pause" {
		pauseBtn = tgButton{Text: "▶️ Reprendre", CallbackData: fmt.Sprintf("cfg:unrev:%d", id)}
	}
	rows := [][]tgButton{
		{actBtn, pauseBtn, {Text: "🔄 Reset", CallbackData: fmt.Sprintf("cfg:rst:%d", id)}},
		{
			{Text: "➕ +5 Go", CallbackData: fmt.Sprintf("cfg:add:%d:5", id)},
			{Text: "➕ +10 Go", CallbackData: fmt.Sprintf("cfg:add:%d:10", id)},
			{Text: "⏳ +7j", CallbackData: fmt.Sprintf("cfg:ext:%d:7", id)},
			{Text: "⏳ +30j", CallbackData: fmt.Sprintf("cfg:ext:%d:30", id)},
		},
		{
			{Text: "✏️ Éditer champs", CallbackData: fmt.Sprintf("cfg:editm:%d", id)},
			{Text: "📱 Appareils", CallbackData: fmt.Sprintf("cfg:devs:%d", id)},
		},
		{
			{Text: "📋 Cloner", CallbackData: fmt.Sprintf("cfg:clone:%d", id)},
			{Text: "🗑️ Supprimer", CallbackData: fmt.Sprintf("cfg:delq:%d", id)},
		},
	}
	var copyRow []tgButton
	if btn, ok := copyBtn("📋 Copier code Dev", code); ok {
		copyRow = append(copyRow, btn)
	}
	if uuid != "" {
		if uri, err := b.buildVLESSURI(ctx, srvID, uuid, cli); err == nil {
			if btn, ok := copyBtn("📋 Copier vless://", uri); ok {
				rows = append(rows, []tgButton{btn})
			} else {
				rows = append(rows, []tgButton{{Text: "🔗 Voir vless://", CallbackData: fmt.Sprintf("cfg:uri:%d", id)}})
			}
		}
		var npvID string
		_ = b.db.QueryRow(ctx, `SELECT COALESCE(npv_id,'') FROM devs_vpn.configs WHERE id=$1`, id).Scan(&npvID)
		if btn, ok := copyBtn("📋 Copier ID NPV", npvID); ok {
			copyRow = append(copyRow, btn)
		}
	}
	if len(copyRow) > 0 {
		rows = append(rows, copyRow)
	}
	rows = append(rows, []tgButton{{Text: "⬅️ Configs", CallbackData: "menu:configs:0"}, {Text: "🏠 Menu", CallbackData: "menu:home"}})
	return txt, &tgMarkup{InlineKeyboard: rows}, true
}

func (b *Bot) findConfigs(ctx context.Context, chatID int64, q string) {
	q = strings.TrimSpace(q)
	if q == "" {
		b.send(chatID, "Usage : <code>/find ID|nom|code|HWID|UUID|serveur</code>", nil)
		return
	}
	like := "%" + q + "%"
	rows, err := b.db.Query(ctx, `
		SELECT id FROM devs_vpn.configs
		WHERE id::text = $1 OR COALESCE(client,'') ILIKE $2 OR COALESCE(code9,'') ILIKE $2
		   OR COALESCE(hwid,'') ILIKE $2 OR COALESCE(client_uuid,'') ILIKE $2 OR COALESCE(server_name,'') ILIKE $2
		ORDER BY id DESC LIMIT 5
	`, q, like)
	if err != nil {
		b.send(chatID, "❌ Erreur DB : "+htmlEsc(err.Error()), nil)
		return
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	if len(ids) == 0 {
		b.send(chatID, "🔍 Aucun résultat pour <b>"+htmlEsc(q)+"</b>.", nil)
		return
	}
	for _, id := range ids {
		if txt, kb, ok := b.configCard(ctx, id); ok {
			b.send(chatID, txt, kb)
		}
	}
}

// ---------- Groups CRUD ----------

func (b *Bot) groupsView(ctx context.Context) (string, *tgMarkup) {
	rows, err := b.db.Query(ctx, `
		SELECT g.id, g.name, COALESCE(g.vps_id,1), COALESCE(g.note,''),
		       (SELECT count(*) FROM devs_vpn.group_members gm WHERE gm.group_id=g.id)
		FROM devs_vpn.groups g ORDER BY g.id DESC LIMIT 20
	`)
	if err != nil {
		return "❌ Erreur DB : " + htmlEsc(err.Error()), backHomeKB("menu:groups")
	}
	defer rows.Close()
	var sb strings.Builder
	sb.WriteString("<b>👥 GROUPES DE CLIENTS</b>\n<code>" + divider + "</code>\n\n")
	var btns [][]tgButton
	n := 0
	for rows.Next() {
		var id, vid, mc int64
		var nm, note string
		if rows.Scan(&id, &nm, &vid, &note, &mc) != nil {
			continue
		}
		n++
		sb.WriteString(fmt.Sprintf("• <code>#%d</code> <b>%s</b> · VPS #%d · <b>%d</b> membre(s)\n", id, htmlEsc(nm), vid, mc))
		btns = append(btns, []tgButton{{Text: fmt.Sprintf("👥 #%d %s (%d)", id, nm, mc), CallbackData: fmt.Sprintf("grp:view:%d", id)}})
	}
	if n == 0 {
		sb.WriteString("<i>Aucun groupe créé.</i>")
	}
	btns = append(btns, []tgButton{{Text: "➕ Créer un groupe", CallbackData: "grp:new"}, {Text: "🏠 Menu", CallbackData: "menu:home"}})
	return sb.String(), &tgMarkup{InlineKeyboard: btns}
}

func (b *Bot) groupDetailView(ctx context.Context, gid int64) (string, *tgMarkup) {
	var nm, note string
	var vid int64
	err := b.db.QueryRow(ctx, `SELECT name, COALESCE(vps_id,1), COALESCE(note,'') FROM devs_vpn.groups WHERE id=$1`, gid).Scan(&nm, &vid, &note)
	if err != nil {
		return "❌ Groupe introuvable.", backHomeKB("menu:groups")
	}
	rows, _ := b.db.Query(ctx, `SELECT hwid FROM devs_vpn.group_members WHERE group_id=$1 ORDER BY added_at DESC LIMIT 20`, gid)
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("<b>👥 GROUPE #%d · %s</b>\n<code>%s</code>\n\n• VPS : <b>#%d</b>\n• Note : %s\n\n<b>Membres :</b>\n", gid, htmlEsc(nm), divider, vid, htmlEsc(orDash(note))))
	var btns [][]tgButton
	mc := 0
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var hw string
			if rows.Scan(&hw) == nil {
				mc++
				sb.WriteString(fmt.Sprintf("  %d. <code>%s</code>\n", mc, htmlEsc(hw)))
				if mc <= 6 {
					btns = append(btns, []tgButton{{Text: "❌ Retirer " + shortStr(hw, 14), CallbackData: fmt.Sprintf("grp:rm:%d:%s", gid, shortStr(hw, 32))}})
				}
			}
		}
	}
	if mc == 0 {
		sb.WriteString("  <i>Aucun membre.</i>\n")
	}
	btns = append(btns, []tgButton{
		{Text: "➕ Ajouter HWID", CallbackData: fmt.Sprintf("grp:add:%d", gid)},
		{Text: "🗑️ Supprimer groupe", CallbackData: fmt.Sprintf("grp:del:%d", gid)},
	})
	btns = append(btns, []tgButton{{Text: "⬅️ Groupes", CallbackData: "menu:groups"}, {Text: "🏠 Menu", CallbackData: "menu:home"}})
	return sb.String(), &tgMarkup{InlineKeyboard: btns}
}

// ---------- Device card ----------

func (b *Bot) deviceView(ctx context.Context, hw string) (string, *tgMarkup) {
	hw = strings.TrimSpace(hw)
	var used int64
	var banned, kick bool
	var ip, country, city, plat, note, dmsg string
	err := b.db.QueryRow(ctx, `
		SELECT COALESCE(used_bytes,0), COALESCE(banned,false), COALESCE(force_kick,false),
		       COALESCE(last_ip,''), COALESCE(last_country,''), COALESCE(last_city,''),
		       COALESCE(platform,''), COALESCE(note,''), COALESCE(device_message,'')
		FROM devs_vpn.devices WHERE hwid=$1
	`, hw).Scan(&used, &banned, &kick, &ip, &country, &city, &plat, &note, &dmsg)
	if err != nil {
		return "❌ Appareil introuvable : <code>" + htmlEsc(hw) + "</code>", backHomeKB("")
	}
	var cfgCnt int64
	_ = b.db.QueryRow(ctx, `SELECT count(*) FROM devs_vpn.configs WHERE hwid=$1`, hw).Scan(&cfgCnt)
	st := "🟢 Normal"
	banBtn := tgButton{Text: "⛔ Bannir", CallbackData: "dev:ban:" + hw}
	if banned {
		st = "⛔ BANNI"
		banBtn = tgButton{Text: "✅ Débannir", CallbackData: "dev:unban:" + hw}
	}
	txt := fmt.Sprintf(
		"<b>📱 APPAREIL · <code>%s</code></b>\n<code>%s</code>\n\n"+
			"• État : <b>%s</b> · Configs liées : <b>%d</b>\n"+
			"• Plateforme : <b>%s</b>\n"+
			"• Trafic total : <b>%s</b>\n"+
			"• Localisation : %s · <code>%s</code>\n"+
			"• Kick en attente : <b>%t</b>\n"+
			"• Message : <i>%s</i>\n"+
			"• Note : <i>%s</i>",
		htmlEsc(hw), divider, st, cfgCnt, htmlEsc(orDash(plat)), fmtBytes(used),
		htmlEsc(orDash(strings.Trim(city+", "+country, ", "))), htmlEsc(orDash(ip)),
		kick, htmlEsc(orDash(dmsg)), htmlEsc(orDash(note)),
	)
	kb := &tgMarkup{InlineKeyboard: [][]tgButton{
		{banBtn, {Text: "👢 Kick", CallbackData: "dev:kick:" + hw}},
		{{Text: "📩 Envoyer message", CallbackData: "dev:msg:" + hw}, {Text: "📝 Modifier note", CallbackData: "dev:note:" + hw}},
		{{Text: "🏠 Menu", CallbackData: "menu:home"}},
	}}
	return txt, kb
}

// ---------- Plans CRUD ----------

func (b *Bot) plansView(ctx context.Context) (string, *tgMarkup) {
	rows, err := b.db.Query(ctx, `
		SELECT id, name, COALESCE(price,0), COALESCE(gb,0), COALESCE(daily_gb,0),
		       COALESCE(duration_days,0), COALESCE(carrier,''), COALESCE(max_users,1), COALESCE(enabled,true)
		FROM devs_vpn.plans ORDER BY id DESC LIMIT 15
	`)
	if err != nil {
		return "❌ Erreur DB : " + htmlEsc(err.Error()), backHomeKB("menu:plans")
	}
	defer rows.Close()
	var sb strings.Builder
	sb.WriteString("<b>💎 FORFAITS (PLANS)</b>\n<code>" + divider + "</code>\n\n")
	var btns [][]tgButton
	n := 0
	for rows.Next() {
		var id, days, maxU int64
		var price, gb, dgb float64
		var nm, car string
		var en bool
		if rows.Scan(&id, &nm, &price, &gb, &dgb, &days, &car, &maxU, &en) != nil {
			continue
		}
		n++
		ic := "🟢"
		if !en {
			ic = "🔴"
		}
		sb.WriteString(fmt.Sprintf("%s <code>#%d</code> <b>%s</b> — <b>%.0f F</b> · %g Go · %dj · %s\n",
			ic, id, htmlEsc(nm), price, gb, days, carrierBadge(car)))
		btns = append(btns, []tgButton{
			{Text: fmt.Sprintf("%s #%d", ic, id), CallbackData: fmt.Sprintf("plan:tog:%d:%t", id, !en)},
			{Text: fmt.Sprintf("🗑️ #%d", id), CallbackData: fmt.Sprintf("plan:del:%d", id)},
		})
	}
	if n == 0 {
		sb.WriteString("<i>Aucun forfait.</i>")
	}
	btns = append(btns, []tgButton{{Text: "➕ Créer forfait", CallbackData: "plan:new"}, {Text: "🏠 Menu", CallbackData: "menu:home"}})
	return sb.String(), &tgMarkup{InlineKeyboard: btns}
}

// ---------- Promo Codes CRUD ----------

func (b *Bot) codesView(ctx context.Context) (string, *tgMarkup) {
	rows, err := b.db.Query(ctx, `
		SELECT code, COALESCE(mb,0), COALESCE(hwid,''), COALESCE(note,'')
		FROM devs_vpn.codes ORDER BY created DESC LIMIT 12
	`)
	if err != nil {
		return "❌ Erreur DB : " + htmlEsc(err.Error()), backHomeKB("menu:codes")
	}
	defer rows.Close()
	var sb strings.Builder
	sb.WriteString("<b>🎟️ CODES PROMO / RECHARGE MB</b>\n<code>" + divider + "</code>\n\n")
	var btns [][]tgButton
	n := 0
	for rows.Next() {
		var code, hw, note string
		var mb int64
		if rows.Scan(&code, &mb, &hw, &note) != nil {
			continue
		}
		n++
		ic := "🟢"
		if hw != "" {
			ic = "✅"
		}
		sb.WriteString(fmt.Sprintf("%s <code>%s</code> — <b>%d Mo</b> <i>%s</i>\n", ic, htmlEsc(code), mb, htmlEsc(note)))
		if n <= 6 {
			btns = append(btns, []tgButton{{Text: "🗑️ " + code, CallbackData: "code:del:" + code}})
		}
	}
	if n == 0 {
		sb.WriteString("<i>Aucun code.</i>")
	}
	btns = append(btns, []tgButton{{Text: "➕ Générer code MB", CallbackData: "code:new"}, {Text: "🏠 Menu", CallbackData: "menu:home"}})
	return sb.String(), &tgMarkup{InlineKeyboard: btns}
}

// ---------- Resellers & Admins Full CRUD ----------

func (b *Bot) resellersView(ctx context.Context) (string, *tgMarkup) {
	rows, err := b.db.Query(ctx, `
		SELECT id, username, COALESCE(NULLIF(display_name,''), username), COALESCE(credit_gb,0), COALESCE(used_gb,0),
		       COALESCE(vps_id,1), COALESCE(enabled,true), COALESCE(custom_sni,'')
		FROM devs_vpn.resellers ORDER BY vps_id, id
	`)
	if err != nil {
		return "❌ Erreur DB : " + htmlEsc(err.Error()), backHomeKB("menu:resellers")
	}
	defer rows.Close()
	var sb strings.Builder
	sb.WriteString("<b>🤝 REVENDEURS</b>\n<code>" + divider + "</code>\n\n")
	var btns [][]tgButton
	for rows.Next() {
		var id, vid int64
		var u, d, sni string
		var cgb, ugb float64
		var en bool
		if rows.Scan(&id, &u, &d, &cgb, &ugb, &vid, &en, &sni) != nil {
			continue
		}
		rem := cgb - ugb
		if rem < 0 {
			rem = 0
		}
		pct := 0.0
		if cgb > 0 {
			pct = (rem / cgb) * 100.0
		}
		ic := "🟢"
		if !en {
			ic = "🔴"
		}
		sb.WriteString(fmt.Sprintf("%s <b>#%d %s</b> (<code>%s</code>) · VPS#%d\n  <code>%s</code> <b>%.1f</b> / %.0f Go\n",
			ic, id, htmlEsc(d), htmlEsc(u), vid, progressBar(pct, 8), rem, cgb))
		if len(btns) < 10 {
			btns = append(btns, []tgButton{{Text: fmt.Sprintf("⚙️ #%d %s", id, d), CallbackData: fmt.Sprintf("res:view:%d", id)}})
		}
	}
	btns = append(btns, []tgButton{{Text: "➕ Créer revendeur", CallbackData: "res:new"}, {Text: "🏠 Menu", CallbackData: "menu:home"}})
	return sb.String(), &tgMarkup{InlineKeyboard: btns}
}

func (b *Bot) resellerDetailView(ctx context.Context, resID int64) (string, *tgMarkup) {
	var u, d, sni, host string
	var cgb, ugb float64
	var vid, maxC int64
	var en bool
	err := b.db.QueryRow(ctx, `
		SELECT username, COALESCE(NULLIF(display_name,''), username), COALESCE(credit_gb,0), COALESCE(used_gb,0),
		       COALESCE(vps_id,1), COALESCE(max_codes,0), COALESCE(enabled,true), COALESCE(custom_sni,''), COALESCE(custom_host,'')
		FROM devs_vpn.resellers WHERE id=$1
	`, resID).Scan(&u, &d, &cgb, &ugb, &vid, &maxC, &en, &sni, &host)
	if err != nil {
		return "❌ Revendeur introuvable.", backHomeKB("menu:resellers")
	}
	var cfgCount int64
	_ = b.db.QueryRow(ctx, `SELECT count(*) FROM devs_vpn.configs WHERE reseller_id=$1`, resID).Scan(&cfgCount)
	rem := cgb - ugb
	if rem < 0 {
		rem = 0
	}
	st := "🟢 Actif"
	togBtn := tgButton{Text: "⏸️ Désactiver", CallbackData: fmt.Sprintf("res:tog:%d:0", resID)}
	if !en {
		st = "🔴 Désactivé"
		togBtn = tgButton{Text: "▶️ Activer", CallbackData: fmt.Sprintf("res:tog:%d:1", resID)}
	}
	txt := fmt.Sprintf(
		"<b>🤝 REVENDEUR #%d · %s</b>\n<code>%s</code>\n\n"+
			"• Login : <code>%s</code> · Statut : <b>%s</b>\n"+
			"• VPS assigné : <b>#%d</b> · Configs : <b>%d</b> (max: %d)\n"+
			"• Solde : <b>%.2f Go</b> restants <i>(%.2f / %.2f Go)</i>\n"+
			"• SNI : <code>%s</code>\n• Host : <code>%s</code>",
		resID, htmlEsc(d), divider, htmlEsc(u), st, vid, cfgCount, maxC, rem, ugb, cgb, htmlEsc(orDash(sni)), htmlEsc(orDash(host)),
	)
	kb := &tgMarkup{InlineKeyboard: [][]tgButton{
		{
			{Text: "+10 Go", CallbackData: fmt.Sprintf("res:add:%d:10", resID)},
			{Text: "+50 Go", CallbackData: fmt.Sprintf("res:add:%d:50", resID)},
			{Text: "+100 Go", CallbackData: fmt.Sprintf("res:add:%d:100", resID)},
			{Text: "✏️ Go", CallbackData: fmt.Sprintf("res:editgb:%d", resID)},
		},
		{
			{Text: "🎯 SNI/Host", CallbackData: fmt.Sprintf("res:editsni:%d", resID)},
			{Text: "🛰️ VPS", CallbackData: fmt.Sprintf("res:vps:%d", resID)},
		},
		{togBtn, {Text: "🔄 Reset", CallbackData: fmt.Sprintf("res:rst:%d", resID)}, {Text: "🗑️ Suppr.", CallbackData: fmt.Sprintf("res:del:%d", resID)}},
		{{Text: "⬅️ Revendeurs", CallbackData: "menu:resellers"}, {Text: "🏠 Menu", CallbackData: "menu:home"}},
	}}
	return txt, kb
}

func (b *Bot) adminsView(ctx context.Context) (string, *tgMarkup) {
	rows, err := b.db.Query(ctx, `
		SELECT id, username, COALESCE(NULLIF(display_name,''), username), COALESCE(vps_id,1),
		       COALESCE(admin_cat,'B'), COALESCE(quota_gb,0), COALESCE(used_gb,0), COALESCE(enabled,true)
		FROM devs_vpn.admins ORDER BY admin_cat, id
	`)
	if err != nil {
		return "❌ Erreur DB : " + htmlEsc(err.Error()), backHomeKB("menu:admins")
	}
	defer rows.Close()
	var sb strings.Builder
	sb.WriteString("<b>👮 ADMINISTRATEURS</b>\n<code>" + divider + "</code>\n\n")
	var btns [][]tgButton
	for rows.Next() {
		var id, vid int64
		var u, d, cat string
		var qgb, ugb float64
		var en bool
		if rows.Scan(&id, &u, &d, &vid, &cat, &qgb, &ugb, &en) != nil {
			continue
		}
		ic := "🟢"
		if !en {
			ic = "🔴"
		}
		rem := qgb - ugb
		if rem < 0 {
			rem = 0
		}
		sb.WriteString(fmt.Sprintf("%s <b>#%d %s</b> (<code>%s</code>) · Cat %s · VPS#%d · <b>%.1f/%.0f Go</b>\n",
			ic, id, htmlEsc(d), htmlEsc(u), htmlEsc(cat), vid, rem, qgb))
		btns = append(btns, []tgButton{{Text: fmt.Sprintf("⚙️ #%d %s (Cat %s)", id, d, cat), CallbackData: fmt.Sprintf("adm:view:%d", id)}})
	}
	btns = append(btns, []tgButton{{Text: "➕ Créer Admin B", CallbackData: "adm:new"}, {Text: "🏠 Menu", CallbackData: "menu:home"}})
	return sb.String(), &tgMarkup{InlineKeyboard: btns}
}

func (b *Bot) adminDetailView(ctx context.Context, admID int64) (string, *tgMarkup) {
	var u, d, cat, sni, host string
	var qgb, ugb float64
	var vid int64
	var en bool
	err := b.db.QueryRow(ctx, `
		SELECT username, COALESCE(NULLIF(display_name,''), username), COALESCE(vps_id,1),
		       COALESCE(admin_cat,'B'), COALESCE(quota_gb,0), COALESCE(used_gb,0),
		       COALESCE(enabled,true), COALESCE(custom_sni,''), COALESCE(custom_host,'')
		FROM devs_vpn.admins WHERE id=$1
	`, admID).Scan(&u, &d, &vid, &cat, &qgb, &ugb, &en, &sni, &host)
	if err != nil {
		return "❌ Admin introuvable.", backHomeKB("menu:admins")
	}
	st := "🟢 Actif"
	togBtn := tgButton{Text: "⏸️ Désactiver", CallbackData: fmt.Sprintf("adm:tog:%d:0", admID)}
	if !en {
		st = "🔴 Désactivé"
		togBtn = tgButton{Text: "▶️ Activer", CallbackData: fmt.Sprintf("adm:tog:%d:1", admID)}
	}
	txt := fmt.Sprintf(
		"<b>👮 ADMIN #%d · %s</b>\n<code>%s</code>\n\n"+
			"• Login : <code>%s</code> · Catégorie : <b>%s</b>\n"+
			"• Statut : <b>%s</b> · VPS : <b>#%d</b>\n"+
			"• Quota : <b>%.1f / %.0f Go</b> utilisés\n"+
			"• SNI : <code>%s</code>\n• Host : <code>%s</code>",
		admID, htmlEsc(d), divider, htmlEsc(u), htmlEsc(cat), st, vid, ugb, qgb, htmlEsc(orDash(sni)), htmlEsc(orDash(host)),
	)
	kb := &tgMarkup{InlineKeyboard: [][]tgButton{
		{
			{Text: "+100 Go", CallbackData: fmt.Sprintf("adm:add:%d:100", admID)},
			{Text: "+500 Go", CallbackData: fmt.Sprintf("adm:add:%d:500", admID)},
			{Text: "🔄 Reset", CallbackData: fmt.Sprintf("adm:rst:%d", admID)},
		},
		{
			{Text: "🎯 SNI/Host", CallbackData: fmt.Sprintf("adm:editsni:%d", admID)},
			{Text: "🛰️ VPS", CallbackData: fmt.Sprintf("adm:vps:%d", admID)},
		},
		{togBtn, {Text: "🗑️ Suppr.", CallbackData: fmt.Sprintf("adm:del:%d", admID)}},
		{{Text: "⬅️ Admins", CallbackData: "menu:admins"}, {Text: "🏠 Menu", CallbackData: "menu:home"}},
	}}
	return txt, kb
}

// ---------- Servers Full CRUD ----------

func (b *Bot) serversView(ctx context.Context) (string, *tgMarkup) {
	rows, err := b.db.Query(ctx, `
		SELECT s.id, s.name, COALESCE(s.carrier,''), COALESCE(s.protocol,''), COALESCE(s.vps_id,1),
		       COALESCE(s.enabled,false),
		       (SELECT count(*) FROM devs_vpn.configs c WHERE c.server_id=s.id AND c.state='actif' AND NOT COALESCE(c.revoked,false))
		FROM devs_vpn.servers s ORDER BY s.vps_id, s.id
	`)
	if err != nil {
		return "❌ Erreur DB : " + htmlEsc(err.Error()), backHomeKB("menu:servers")
	}
	defer rows.Close()
	var sb strings.Builder
	sb.WriteString("<b>🌐 SERVEURS VPN</b>\n<code>" + divider + "</code>\n")
	var lastVPS int64 = -1
	var btns [][]tgButton
	var row []tgButton
	for rows.Next() {
		var id, vid, ac int64
		var nm, car, proto string
		var en bool
		if rows.Scan(&id, &nm, &car, &proto, &vid, &en, &ac) != nil {
			continue
		}
		if vid != lastVPS {
			lastVPS = vid
			sb.WriteString(fmt.Sprintf("\n<b>🛰️ VPS #%d</b>\n", vid))
		}
		ic := "🟢"
		if !en {
			ic = "🔴"
		}
		sb.WriteString(fmt.Sprintf("  %s <code>#%d</code> %s · %s · %d actives\n", ic, id, htmlEsc(nm), strings.ToUpper(proto), ac))
		row = append(row, tgButton{Text: fmt.Sprintf("%s #%d", ic, id), CallbackData: fmt.Sprintf("srv:view:%d", id)})
		if len(row) == 3 {
			btns = append(btns, row)
			row = nil
		}
	}
	if len(row) > 0 {
		btns = append(btns, row)
	}
	btns = append(btns, []tgButton{{Text: "🎯 SNI Super Admin", CallbackData: "menu:sni"}, {Text: "🏠 Menu", CallbackData: "menu:home"}})
	return sb.String(), &tgMarkup{InlineKeyboard: btns}
}

func (b *Bot) serverDetailView(ctx context.Context, srvID int64) (string, *tgMarkup) {
	var nm, host, sni, proto, car, mode, payload string
	var port, vid, ms int64
	var en, fail bool
	err := b.db.QueryRow(ctx, `
		SELECT name, host, port, COALESCE(sni,''), COALESCE(protocol,''), COALESCE(carrier,''),
		       COALESCE(mode,''), COALESCE(payload,''), COALESCE(vps_id,1), COALESCE(enabled,false),
		       COALESCE(allow_failover,false), COALESCE(last_ms,0)
		FROM devs_vpn.servers WHERE id=$1
	`, srvID).Scan(&nm, &host, &port, &sni, &proto, &car, &mode, &payload, &vid, &en, &fail, &ms)
	if err != nil {
		return "❌ Serveur introuvable.", backHomeKB("menu:servers")
	}
	st := "🟢 Actif"
	tog := tgButton{Text: "🔴 Désactiver", CallbackData: fmt.Sprintf("srv:tog:%d:false", srvID)}
	if !en {
		st = "🔴 Désactivé"
		tog = tgButton{Text: "🟢 Activer", CallbackData: fmt.Sprintf("srv:tog:%d:true", srvID)}
	}
	txt := fmt.Sprintf(
		"<b>🌐 SERVEUR #%d · %s</b>\n<code>%s</code>\n\n"+
			"• État : <b>%s</b> · VPS : <b>#%d</b>\n"+
			"• Opérateur : %s · Protocole : <b>%s</b> (%s)\n"+
			"• Host : <code>%s:%d</code>\n"+
			"• SNI : <code>%s</code>\n"+
			"• Failover : <b>%t</b> · Latence : <b>%dms</b>\n"+
			"• Payload : <code>%s</code>",
		srvID, htmlEsc(nm), divider, st, vid, carrierBadge(car), strings.ToUpper(proto), htmlEsc(mode),
		htmlEsc(host), port, htmlEsc(orDash(sni)), fail, ms, htmlEsc(shortStr(orDash(payload), 140)),
	)
	kb := &tgMarkup{InlineKeyboard: [][]tgButton{
		{tog, {Text: fmt.Sprintf("🔄 Failover (%t)", !fail), CallbackData: fmt.Sprintf("srv:fail:%d:%t", srvID, !fail)}},
		{
			{Text: "✏️ SNI", CallbackData: fmt.Sprintf("srv:edit:sni:%d", srvID)},
			{Text: "✏️ Host", CallbackData: fmt.Sprintf("srv:edit:host:%d", srvID)},
			{Text: "✏️ Port", CallbackData: fmt.Sprintf("srv:edit:port:%d", srvID)},
		},
		{{Text: "✏️ Payload", CallbackData: fmt.Sprintf("srv:edit:payload:%d", srvID)}},
		{{Text: "⬅️ Serveurs", CallbackData: "menu:servers"}, {Text: "🏠 Menu", CallbackData: "menu:home"}},
	}}
	return txt, kb
}

// ---------- Pending, Ads, Versions, Tools ----------

func (b *Bot) pendingView(ctx context.Context) (string, *tgMarkup) {
	var sb strings.Builder
	sb.WriteString("<b>🧾 DEMANDES EN ATTENTE</b>\n<code>" + divider + "</code>\n\n")
	var btns [][]tgButton
	total := 0

	oRows, _ := b.db.Query(ctx, `SELECT id, COALESCE(plan_name,'—'), COALESCE(amount,0), COALESCE(payment_method,'') FROM devs_vpn.orders WHERE lower(COALESCE(status,'pending')) IN ('pending','en_attente') ORDER BY id DESC LIMIT 5`)
	if oRows != nil {
		defer oRows.Close()
		for oRows.Next() {
			var id int64
			var amt float64
			var pn, pm string
			if oRows.Scan(&id, &pn, &amt, &pm) == nil {
				total++
				sb.WriteString(fmt.Sprintf("💳 Cmd <code>#%d</code> %s (%.0f · %s)\n", id, htmlEsc(pn), amt, htmlEsc(pm)))
				btns = append(btns, []tgButton{
					{Text: fmt.Sprintf("✅ Valider #%d", id), CallbackData: fmt.Sprintf("ord:ok:%d", id)},
					{Text: fmt.Sprintf("❌ Rejeter #%d", id), CallbackData: fmt.Sprintf("ord:rej:%d", id)},
				})
			}
		}
	}
	sRows, _ := b.db.Query(ctx, `SELECT id, COALESCE(sender_name,'—'), COALESCE(message,'') FROM devs_vpn.support_requests WHERE lower(COALESCE(status,'pending')) IN ('pending','open','en_attente') ORDER BY id DESC LIMIT 5`)
	if sRows != nil {
		defer sRows.Close()
		for sRows.Next() {
			var id int64
			var sn, msg string
			if sRows.Scan(&id, &sn, &msg) == nil {
				total++
				sb.WriteString(fmt.Sprintf("🎫 Ticket <code>#%d</code> <b>%s</b> : %s\n", id, htmlEsc(sn), htmlEsc(shortStr(msg, 50))))
				btns = append(btns, []tgButton{{Text: fmt.Sprintf("✅ Clore #%d", id), CallbackData: fmt.Sprintf("sup:done:%d", id)}})
			}
		}
	}
	rRows, _ := b.db.Query(ctx, `SELECT id, COALESCE(name,'—'), COALESCE(whatsapp,''), COALESCE(city,'') FROM devs_vpn.reseller_requests WHERE lower(COALESCE(status,'pending')) IN ('pending','en_attente') ORDER BY id DESC LIMIT 5`)
	if rRows != nil {
		defer rRows.Close()
		for rRows.Next() {
			var id int64
			var nm, wa, ct string
			if rRows.Scan(&id, &nm, &wa, &ct) == nil {
				total++
				sb.WriteString(fmt.Sprintf("🤝 Rev <code>#%d</code> <b>%s</b> · %s · %s\n", id, htmlEsc(nm), htmlEsc(wa), htmlEsc(ct)))
				btns = append(btns, []tgButton{
					{Text: fmt.Sprintf("✅ OK #%d", id), CallbackData: fmt.Sprintf("rreq:ok:%d", id)},
					{Text: fmt.Sprintf("❌ Rej. #%d", id), CallbackData: fmt.Sprintf("rreq:rej:%d", id)},
				})
			}
		}
	}
	if total == 0 {
		sb.WriteString("✨ <i>Aucune demande en attente.</i>")
	}
	btns = append(btns, []tgButton{{Text: "🔄 Actualiser", CallbackData: "menu:pending"}, {Text: "🏠 Menu", CallbackData: "menu:home"}})
	return sb.String(), &tgMarkup{InlineKeyboard: btns}
}

func (b *Bot) adsView(ctx context.Context) (string, *tgMarkup) {
	rows, err := b.db.Query(ctx, `SELECT id, COALESCE(title,'—'), COALESCE(status,'pending'), COALESCE(views,0), COALESCE(clicks,0) FROM devs_vpn.ads ORDER BY id DESC LIMIT 10`)
	if err != nil {
		return "❌ Erreur DB : " + htmlEsc(err.Error()), backHomeKB("menu:ads")
	}
	defer rows.Close()
	var sb strings.Builder
	sb.WriteString("<b>📢 PUBLICITÉS</b>\n<code>" + divider + "</code>\n\n")
	var btns [][]tgButton
	n := 0
	for rows.Next() {
		var id, views, clicks int64
		var t, st string
		if rows.Scan(&id, &t, &st, &views, &clicks) != nil {
			continue
		}
		n++
		sb.WriteString(fmt.Sprintf("• <code>#%d</code> <b>%s</b> [%s] — 👁 %d · 🖱 %d\n", id, htmlEsc(shortStr(t, 28)), htmlEsc(st), views, clicks))
		if strings.ToLower(st) == "pending" {
			btns = append(btns, []tgButton{
				{Text: fmt.Sprintf("✅ Pub #%d", id), CallbackData: fmt.Sprintf("ad:ok:%d", id)},
				{Text: fmt.Sprintf("❌ Pub #%d", id), CallbackData: fmt.Sprintf("ad:rej:%d", id)},
			})
		}
	}
	if n == 0 {
		sb.WriteString("<i>Aucune publicité.</i>")
	}
	btns = append(btns, []tgButton{{Text: "🔄 Actualiser", CallbackData: "menu:ads"}, {Text: "🏠 Menu", CallbackData: "menu:home"}})
	return sb.String(), &tgMarkup{InlineKeyboard: btns}
}

func (b *Bot) versionsView(ctx context.Context) (string, *tgMarkup) {
	rows, err := b.db.Query(ctx, `SELECT platform, COALESCE(latest_version,''), COALESCE(min_version,''), COALESCE(force_update,false), COALESCE(download_url,'') FROM devs_vpn.app_updates ORDER BY platform`)
	if err != nil {
		return "❌ Erreur DB : " + htmlEsc(err.Error()), backHomeKB("menu:versions")
	}
	defer rows.Close()
	var sb strings.Builder
	sb.WriteString("<b>📱 VERSIONS APPS PUBLIÉES</b>\n<code>" + divider + "</code>\n\n")
	var btns [][]tgButton
	for rows.Next() {
		var plat, latest, minv, dl string
		var force bool
		if rows.Scan(&plat, &latest, &minv, &force, &dl) != nil {
			continue
		}
		sb.WriteString(fmt.Sprintf("• <b>%s</b> : <code>v%s</code> (min: %s · forcée: %t)\n  %s\n\n",
			strings.ToUpper(htmlEsc(plat)), htmlEsc(latest), htmlEsc(orDash(minv)), force, htmlEsc(dl)))
		btns = append(btns, []tgButton{
			{Text: fmt.Sprintf("✏️ %s", strings.ToUpper(plat)), CallbackData: "upd:edit:" + plat},
			{Text: fmt.Sprintf("Force:%t", !force), CallbackData: fmt.Sprintf("upd:force:%s:%t", plat, !force)},
		})
	}
	btns = append(btns, []tgButton{{Text: "🏠 Menu", CallbackData: "menu:home"}})
	return sb.String(), &tgMarkup{InlineKeyboard: btns}
}

func (b *Bot) sniView(ctx context.Context) (string, *tgMarkup) {
	sni := b.getSetting(ctx, "super_custom_sni")
	host := b.getSetting(ctx, "super_custom_host")
	txt := fmt.Sprintf(
		"<b>🎯 SNI & HOST SUPER ADMIN</b>\n<code>%s</code>\n\n"+
			"• SNI : <code>%s</code>\n• Host : <code>%s</code>",
		divider, htmlEsc(orDash(sni)), htmlEsc(orDash(host)),
	)
	kb := &tgMarkup{InlineKeyboard: [][]tgButton{
		{{Text: "✏️ Modifier SNI", CallbackData: "sni:set:sni"}, {Text: "✏️ Modifier Host", CallbackData: "sni:set:host"}},
		{{Text: "🔄 Réinitialiser", CallbackData: "sni:clear"}, {Text: "🏠 Menu", CallbackData: "menu:home"}},
	}}
	return txt, kb
}

func (b *Bot) toolsView(ctx context.Context) (string, *tgMarkup) {
	on := b.alertsEnabled(ctx)
	alBtn := tgButton{Text: "🔕 Couper alertes", CallbackData: "al:off"}
	alTxt := "🔔 Alertes auto : <b>ON</b>"
	if !on {
		alBtn = tgButton{Text: "🔔 Activer alertes", CallbackData: "al:on"}
		alTxt = "🔕 Alertes auto : <b>OFF</b>"
	}
	txt := fmt.Sprintf("<b>⚙️ OUTILS & PARAMÈTRES</b>\n<code>%s</code>\n\n%s\n\nUtilise les boutons ou <code>/device HWID</code>, <code>/find texte</code>, <code>/help</code>.", divider, alTxt)
	kb := &tgMarkup{InlineKeyboard: [][]tgButton{
		{alBtn},
		{{Text: "🎯 SNI Super Admin", CallbackData: "menu:sni"}, {Text: "📱 Versions Apps", CallbackData: "menu:versions"}},
		{{Text: "📜 Journal Audit", CallbackData: "menu:audit"}, {Text: "❓ Aide complète", CallbackData: "menu:help"}},
		{{Text: "🏠 Menu", CallbackData: "menu:home"}},
	}}
	return txt, kb
}
