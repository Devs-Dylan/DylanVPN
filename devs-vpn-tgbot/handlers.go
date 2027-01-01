package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// ---------- Message handler ----------

func (b *Bot) handleMessage(baseCtx context.Context, m *tgMessage) {
	ctx, cancel := context.WithTimeout(baseCtx, 15*time.Second)
	defer cancel()

	// Auto-discover any group/supergroup/channel where the bot sees a message
	if m.Chat.ID < 0 {
		b.registerTGGroup(ctx, m.Chat.ID, m.Chat.Title, m.Chat.Type)
	}
	if !b.admins[m.From.ID] {
		// Allow logged-in resellers (or /login) only!
		if m.Chat.Type != "private" {
			return
		}
		txt := strings.TrimSpace(m.Text)
		parts := strings.Fields(txt)
		if len(parts) == 0 {
			return
		}
		cmd := strings.ToLower(strings.Split(parts[0], "@")[0])
		if cmd == "/login" {
			b.handleResellerLogin(ctx, m, parts)
			return
		}
		resID := b.getResellerSession(ctx, m.From.ID)
		if resID <= 0 {
			return
		}
		if cmd == "/logout" {
			b.setResellerSession(ctx, m.From.ID, 0)
			b.send(m.Chat.ID, "🚪 Déconnecté.", nil)
			return
		}
		v, kb := b.resellerHomeView(ctx, resID)
		b.send(m.Chat.ID, v, kb)
		return
	}
	// If admin sends a sticker in private chat, save it into the auto-animation sticker pool!
	if m.Sticker != nil && m.Sticker.FileID != "" && m.Chat.ID > 0 {
		cnt := b.saveStickerID(ctx, m.Sticker.FileID)
		b.send(m.Chat.ID, fmt.Sprintf("🎭 <b>Sticker ajouté au pool d'animation !</b>\nTotal enregistré : <b>%d</b> sticker(s).\n<i>Il sera utilisé automatiquement avec tes pubs et codes du jour.</i>", cnt), backHomeKB("menu:tgauto"))
		return
	}

	txt := strings.TrimSpace(m.Text)
	if txt == "" {
		return
	}
	// Slash commands always take priority over active wizard input
	if strings.HasPrefix(txt, "/") {
		parts := strings.Fields(txt)
		cmd := strings.ToLower(strings.Split(parts[0], "@")[0])
		if cmd == "/cancel" {
			b.clearWizard(m.From.ID)
			b.send(m.Chat.ID, "❌ Assistant annulé.", mainMenu())
			return
		}
		b.clearWizard(m.From.ID)
		b.handleCommand(ctx, m, cmd, parts, txt)
		return
	}

	// If user is in a wizard step expecting text input, route it there
	if w := b.getWizard(m.From.ID); w != nil && w.Step != "" {
		b.handleWizardText(ctx, m, w, txt)
		return
	}

	// Quick search fallback if user just types an ID/HWID/code
	b.findConfigs(ctx, m.Chat.ID, txt)
}

func (b *Bot) handleCommand(ctx context.Context, m *tgMessage, cmd string, parts []string, raw string) {
	switch cmd {
	case "/start", "/menu":
		b.send(m.Chat.ID, b.homeText(ctx), mainMenu())
	case "/create":
		id := b.send(m.Chat.ID, "⏳ Ouverture de l'assistant...", nil)
		b.startConfigWizard(m.Chat.ID, id, m.From.ID)
	case "/status":
		b.send(m.Chat.ID, b.statusText(ctx), backHomeKB("menu:status"))
	case "/stats":
		b.send(m.Chat.ID, b.statsText(ctx), backHomeKB("menu:stats"))
	case "/active":
		b.send(m.Chat.ID, b.activeText(ctx), backHomeKB("menu:active"))
	case "/online":
		b.send(m.Chat.ID, b.onlineText(ctx), backHomeKB("menu:online"))
	case "/top":
		b.send(m.Chat.ID, b.topText(ctx), backHomeKB("menu:top"))
	case "/configs":
		v, kb := b.configsListView(ctx, 0)
		b.send(m.Chat.ID, v, kb)
	case "/groups":
		v, kb := b.groupsView(ctx)
		b.send(m.Chat.ID, v, kb)
	case "/plans":
		v, kb := b.plansView(ctx)
		b.send(m.Chat.ID, v, kb)
	case "/codes":
		v, kb := b.codesView(ctx)
		b.send(m.Chat.ID, v, kb)
	case "/resellers":
		v, kb := b.resellersView(ctx)
		b.send(m.Chat.ID, v, kb)
	case "/admins":
		v, kb := b.adminsView(ctx)
		b.send(m.Chat.ID, v, kb)
	case "/servers":
		v, kb := b.serversView(ctx)
		b.send(m.Chat.ID, v, kb)
	case "/pending":
		v, kb := b.pendingView(ctx)
		b.send(m.Chat.ID, v, kb)
	case "/ads":
		v, kb := b.adsView(ctx)
		b.send(m.Chat.ID, v, kb)
	case "/versions":
		v, kb := b.versionsView(ctx)
		b.send(m.Chat.ID, v, kb)
	case "/audit":
		b.send(m.Chat.ID, b.auditText(ctx), backHomeKB("menu:audit"))
	case "/sni":
		v, kb := b.sniView(ctx)
		b.send(m.Chat.ID, v, kb)
	case "/urgence", "/emergency":
		v, kb := b.emergencyView(ctx)
		b.send(m.Chat.ID, v, kb)
	case "/waauto":
		v, kb := b.waAutoView(ctx)
		b.send(m.Chat.ID, v, kb)
	case "/tgauto":
		v, kb := b.tgAutoView(ctx)
		b.send(m.Chat.ID, v, kb)
	case "/tggoal":
		if len(parts) < 2 {
			en, cur, _, target, rem, _, ok := b.tgGoalStatus(ctx)
			if !en {
				b.send(m.Chat.ID, "🎯 <b>OBJECTIF MEMBRES : OFF</b>\n\nUsage :\n• <code>/tggoal +10</code> → ajoute 10 membres à atteindre\n• <code>/tggoal 50</code> → fixe le palier à 50 membres\n• <code>/tggoal off</code> → désactive la règle", backHomeKB("menu:tgauto"))
			} else if ok {
				b.send(m.Chat.ID, fmt.Sprintf("🎯 <b>OBJECTIF MEMBRES : ON</b>\n\n• Actuels : <b>%d / %d</b>\n• Restants : <b>+%d membre(s)</b>\n\nChanger : <code>/tggoal +20</code> · <code>/tggoal 100</code> · <code>/tggoal off</code>", cur, target, rem), backHomeKB("menu:tgauto"))
			} else {
				b.send(m.Chat.ID, fmt.Sprintf("🎯 <b>OBJECTIF MEMBRES : ON</b> (cible : <b>%d</b>)\n<i>Impossible de lire le compteur actuellement.</i>", target), backHomeKB("menu:tgauto"))
			}
			return
		}
		res, err := b.applyTGGoalRule(ctx, parts[1])
		if err != nil {
			b.send(m.Chat.ID, "⚠️ "+err.Error(), backHomeKB("menu:tgauto"))
			return
		}
		b.send(m.Chat.ID, res, backHomeKB("menu:tgauto"))
	case "/npv":
		b.handleNPVCmd(ctx, m, parts)
	case "/dev":
		b.handleDevCmd(ctx, m, parts)
	case "/addtg":
		if len(parts) < 2 {
			b.send(m.Chat.ID, "Usage : <code>/addtg -1001234567890 Nom du groupe</code>", nil)
			return
		}
		gid, err := strconv.ParseInt(parts[1], 10, 64)
		if err != nil || gid >= 0 {
			b.send(m.Chat.ID, "⚠️ ID de groupe/canal invalide (doit commencer par <code>-</code>).", nil)
			return
		}
		title := fmt.Sprintf("Groupe %d", gid)
		if len(parts) >= 3 {
			title = strings.Join(parts[2:], " ")
		}
		b.registerTGGroup(ctx, gid, title, "supergroup")
		v, kb := b.tgGroupsPickerView(ctx)
		b.send(m.Chat.ID, "✅ Groupe ajouté !\n\n"+v, kb)
	case "/find":
		b.findConfigs(ctx, m.Chat.ID, strings.TrimSpace(strings.TrimPrefix(raw, parts[0])))
	case "/device":
		if len(parts) < 2 {
			b.send(m.Chat.ID, "Usage : <code>/device HWID</code>", nil)
			return
		}
		v, kb := b.deviceView(ctx, parts[1])
		b.send(m.Chat.ID, v, kb)
	case "/setsni":
		if len(parts) < 2 {
			b.send(m.Chat.ID, "Usage : <code>/setsni ws.batch.com</code>", nil)
			return
		}
		_ = b.setSetting(ctx, "super_custom_sni", parts[1])
		b.logAudit(ctx, "tg_set_sni", "super_admin", parts[1])
		b.send(m.Chat.ID, "✅ SNI Super Admin : <code>"+htmlEsc(parts[1])+"</code>", backHomeKB("menu:sni"))
	case "/sethost":
		if len(parts) < 2 {
			b.send(m.Chat.ID, "Usage : <code>/sethost host.com</code>", nil)
			return
		}
		_ = b.setSetting(ctx, "super_custom_host", parts[1])
		b.logAudit(ctx, "tg_set_host", "super_admin", parts[1])
		b.send(m.Chat.ID, "✅ Host Super Admin : <code>"+htmlEsc(parts[1])+"</code>", backHomeKB("menu:sni"))
	case "/clearsni":
		_ = b.setSetting(ctx, "super_custom_sni", "")
		_ = b.setSetting(ctx, "super_custom_host", "")
		b.send(m.Chat.ID, "🔄 SNI & Host réinitialisés.", backHomeKB("menu:sni"))
	case "/revoke":
		if len(parts) >= 2 {
			id, _ := strconv.ParseInt(parts[1], 10, 64)
			_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.configs SET revoked=true, state='revoque', online_ts=0, rev=rev+1 WHERE id=$1`, id)
			b.logAudit(ctx, "tg_revoke", fmt.Sprintf("#%d", id), "cmd")
			b.send(m.Chat.ID, fmt.Sprintf("🚫 Config #%d révoquée.", id), nil)
		}
	case "/unrevoke":
		if len(parts) >= 2 {
			id, _ := strconv.ParseInt(parts[1], 10, 64)
			_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.configs SET revoked=false, state='actif', rev=rev+1 WHERE id=$1`, id)
			b.logAudit(ctx, "tg_unrevoke", fmt.Sprintf("#%d", id), "cmd")
			b.send(m.Chat.ID, fmt.Sprintf("✅ Config #%d réactivée.", id), nil)
		}
	case "/addgb":
		if len(parts) >= 3 {
			id, _ := strconv.ParseInt(parts[1], 10, 64)
			gb, _ := strconv.ParseFloat(parts[2], 64)
			_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.configs SET gb=gb+$2, state='actif', revoked=false, rev=rev+1 WHERE id=$1`, id, gb)
			b.send(m.Chat.ID, fmt.Sprintf("➕ +%g Go sur #%d.", gb, id), nil)
		}
	case "/extend":
		if len(parts) >= 3 {
			id, _ := strconv.ParseInt(parts[1], 10, 64)
			days, _ := strconv.Atoi(parts[2])
			_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.configs SET expires=to_char(GREATEST(now(), COALESCE(NULLIF(expires,'')::timestamp, now())) + ($2 || ' days')::interval,'YYYY-MM-DD HH24:MI:SS'), state='actif', revoked=false, rev=rev+1 WHERE id=$1`, id, strconv.Itoa(days))
			b.send(m.Chat.ID, fmt.Sprintf("⏳ +%dj sur #%d.", days, id), nil)
		}
	case "/del":
		if len(parts) >= 2 {
			id, _ := strconv.ParseInt(parts[1], 10, 64)
			_, _ = b.db.Exec(ctx, `DELETE FROM devs_vpn.configs WHERE id=$1`, id)
			b.send(m.Chat.ID, fmt.Sprintf("🗑️ Config #%d supprimée.", id), nil)
		}
	case "/kick":
		if len(parts) >= 2 {
			_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.devices SET force_kick=true WHERE hwid=$1`, parts[1])
			b.send(m.Chat.ID, "👢 Kick envoyé à <code>"+htmlEsc(parts[1])+"</code>.", nil)
		}
	case "/ban":
		if len(parts) >= 2 {
			_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.devices SET banned=true, force_kick=true WHERE hwid=$1`, parts[1])
			b.send(m.Chat.ID, "⛔ Banni : <code>"+htmlEsc(parts[1])+"</code>.", nil)
		}
	case "/unban":
		if len(parts) >= 2 {
			_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.devices SET banned=false WHERE hwid=$1`, parts[1])
			b.send(m.Chat.ID, "✅ Débanni : <code>"+htmlEsc(parts[1])+"</code>.", nil)
		}
	case "/msg":
		if len(parts) >= 3 {
			hw := parts[1]
			msg := strings.Join(parts[2:], " ")
			_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.devices SET device_message=$2 WHERE hwid=$1`, hw, msg)
			b.send(m.Chat.ID, "📩 Message envoyé à <code>"+htmlEsc(hw)+"</code>.", nil)
		}
	case "/resadd":
		if len(parts) >= 3 {
			id, _ := strconv.ParseInt(parts[1], 10, 64)
			gb, _ := strconv.ParseFloat(parts[2], 64)
			_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.resellers SET credit_gb=credit_gb+$2 WHERE id=$1`, id, gb)
			b.send(m.Chat.ID, fmt.Sprintf("💰 +%g Go ajoutés au revendeur #%d.", gb, id), nil)
		}
	case "/help":
		b.send(m.Chat.ID, b.helpText(), mainMenu())
	default:
		b.send(m.Chat.ID, "Commande inconnue. Tape /start ou /help.", mainMenu())
	}
}

func (b *Bot) helpText() string {
	return "<b>❓ AIDE COMPLÈTE · DEVS-PANEL v3</b>\n<code>" + divider + "</code>\n\n" +
		"• <b>/start</b> — Tableau de bord complet\n" +
		"• <b>/create</b> — Assistant config complet (App/NPV, serveur, client HWID, code libre, groupe, broadcast, quota/durée custom, max imports, débits, secours)\n" +
		"• <b>/configs</b> — Parcourir & éditer toutes les configs\n" +
		"• <b>/find <i>texte</i></b> — Chercher (ou envoie directement un ID/HWID/code)\n" +
		"• <b>/groups</b> — CRUD groupes & membres HWID\n" +
		"• <b>/device <i>HWID</i></b> — Bannir, kick, note, message\n" +
		"• <b>/plans</b> — CRUD forfaits · <b>/codes</b> — Codes MB\n" +
		"• <b>/resellers</b> — CRUD revendeurs · <b>/admins</b> — CRUD admins B\n" +
		"• <b>/servers</b> — CRUD serveurs (ON/OFF, failover, SNI, host, port, payload)\n" +
		"• <b>/pending</b> — Commandes, tickets, demandes · <b>/ads</b> — Pubs\n" +
		"• <b>/versions</b> — Mises à jour apps · <b>/sni</b> — SNI Super Admin\n" +
		"• <b>/status</b> · <b>/stats</b> · <b>/online</b> · <b>/active</b> · <b>/top</b> · <b>/audit</b>\n" +
		"• <b>/cancel</b> — Annuler l'assistant en cours"
}

// ---------- Multi-step text input handler ----------

func (b *Bot) handleWizardText(ctx context.Context, m *tgMessage, w *WizardState, txt string) {
	chatID := m.Chat.ID
	uid := m.From.ID
	d := w.Data

	switch w.Flow + ":" + w.Step {
	// Config wizard text steps
	case "cfg:hwid":
		d["hwid"] = txt
		d["target"] = "hwid"
		w.Step = "client"
		b.setWizard(uid, w)
		b.send(chatID, "👤 Entre le <b>nom du client</b> (ou clique Passer) :", &tgMarkup{InlineKeyboard: [][]tgButton{
			{{Text: "⏭️ Passer", CallbackData: "wiz:skip:client"}, {Text: "❌ Annuler", CallbackData: "wiz:cancel"}},
		}})
	case "cfg:client":
		d["client"] = txt
		if d["from_summary"] == "1" {
			d["from_summary"] = ""
			w.Step = ""
			b.setWizard(uid, w)
			b.wizSummaryView(ctx, chatID, b.send(chatID, "⏳", nil), w)
			return
		}
		w.Step = ""
		b.setWizard(uid, w)
		b.wizPickQuotaView(chatID, b.send(chatID, "⏳", nil))
	case "cfg:custom_gb":
		gb, err := strconv.ParseFloat(strings.ReplaceAll(txt, ",", "."), 64)
		if err != nil || gb < 0 {
			b.send(chatID, "⚠️ Quota invalide. Exemple : <code>1.5</code>, <code>15</code>, <code>0</code> (illimité).", cancelKB())
			return
		}
		d["gb"] = strconv.FormatFloat(gb, 'f', -1, 64)
		if d["quota_mode"] == "daily" {
			d["daily_gb"] = d["gb"]
		}
		w.Step = ""
		b.setWizard(uid, w)
		if d["from_summary"] == "1" {
			d["from_summary"] = ""
			b.wizSummaryView(ctx, chatID, b.send(chatID, "⏳", nil), w)
			return
		}
		b.wizPickDurationView(chatID, b.send(chatID, "⏳", nil))
	case "cfg:custom_dur":
		sec, lbl, ok := parseDurationInput(txt)
		if !ok {
			b.send(chatID, "⚠️ Durée invalide. Ex : <code>45m</code>, <code>12h</code>, <code>30j</code>, <code>0</code>.", cancelKB())
			return
		}
		d["dur_sec"] = strconv.FormatInt(sec, 10)
		d["dur_lbl"] = lbl
		w.Step = ""
		b.setWizard(uid, w)
		if d["from_summary"] == "1" {
			d["from_summary"] = ""
			b.wizSummaryView(ctx, chatID, b.send(chatID, "⏳", nil), w)
			return
		}
		b.wizPickMaxUsersView(chatID, b.send(chatID, "⏳", nil))
	case "cfg:custom_max":
		mx, err := strconv.Atoi(txt)
		if err != nil || mx <= 0 {
			b.send(chatID, "⚠️ Nombre invalide. Entre un entier ≥ 1.", cancelKB())
			return
		}
		d["max_users"] = strconv.Itoa(mx)
		w.Step = ""
		b.setWizard(uid, w)
		b.wizSummaryView(ctx, chatID, b.send(chatID, "⏳", nil), w)
	case "cfg:speed":
		// format: down up (e.g. "10 5" or "0 0")
		f := strings.Fields(txt)
		dn, up := 0, 0
		if len(f) >= 1 {
			dn, _ = strconv.Atoi(f[0])
		}
		if len(f) >= 2 {
			up, _ = strconv.Atoi(f[1])
		}
		d["down_mbps"] = strconv.Itoa(dn)
		d["up_mbps"] = strconv.Itoa(up)
		w.Step = ""
		b.setWizard(uid, w)
		b.wizSummaryView(ctx, chatID, b.send(chatID, "⏳", nil), w)

	// Edit existing config fields
	case "edit_cfg:val":
		cid, _ := strconv.ParseInt(d["id"], 10, 64)
		field := d["field"]
		switch field {
		case "client":
			_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.configs SET client=$2, rev=rev+1 WHERE id=$1`, cid, txt)
		case "hwid":
			_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.configs SET hwid=$2, rev=rev+1 WHERE id=$1`, cid, txt)
		case "gb":
			gb, _ := strconv.ParseFloat(strings.ReplaceAll(txt, ",", "."), 64)
			_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.configs SET gb=$2, rev=rev+1 WHERE id=$1`, cid, gb)
		case "daily_gb":
			gb, _ := strconv.ParseFloat(strings.ReplaceAll(txt, ",", "."), 64)
			_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.configs SET daily_gb=$2, quota_mode=CASE WHEN $2>0 THEN 'daily' ELSE 'total' END, rev=rev+1 WHERE id=$1`, cid, gb)
		case "max_users":
			mx, _ := strconv.Atoi(txt)
			if mx < 1 {
				mx = 1
			}
			_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.configs SET max_users=$2, rev=rev+1 WHERE id=$1`, cid, mx)
		case "speed":
			f := strings.Fields(txt)
			dn, up := 0, 0
			if len(f) >= 1 {
				dn, _ = strconv.Atoi(f[0])
			}
			if len(f) >= 2 {
				up, _ = strconv.Atoi(f[1])
			}
			_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.configs SET down_mbps=$2, up_mbps=$3, rev=rev+1 WHERE id=$1`, cid, dn, up)
		}
		b.logAudit(ctx, "tg_edit_cfg", fmt.Sprintf("#%d", cid), field+"="+shortStr(txt, 40))
		b.clearWizard(uid)
		if card, kb, ok := b.configCard(ctx, cid); ok {
			b.send(chatID, card, kb)
		}

	// New Group
	case "new_group:name":
		d["name"] = txt
		w.Step = "vps"
		b.setWizard(uid, w)
		b.send(chatID, "Choisis le VPS du groupe :", &tgMarkup{InlineKeyboard: [][]tgButton{
			{{Text: "VPS #1", CallbackData: "grp:newvps:1"}, {Text: "VPS #2", CallbackData: "grp:newvps:2"}, {Text: "VPS #3", CallbackData: "grp:newvps:3"}},
			{{Text: "❌ Annuler", CallbackData: "wiz:cancel"}},
		}})
	case "grp_add_hwid:hwid":
		gid, _ := strconv.ParseInt(d["gid"], 10, 64)
		_, _ = b.db.Exec(ctx, `INSERT INTO devs_vpn.group_members (group_id, hwid, added_at) VALUES ($1, $2, to_char(now(),'YYYY-MM-DD HH24:MI:SS')) ON CONFLICT DO NOTHING`, gid, txt)
		b.clearWizard(uid)
		v, kb := b.groupDetailView(ctx, gid)
		b.send(chatID, "✅ HWID ajouté !\n\n"+v, kb)

	// New Reseller: "username password credit_gb vps_id [display_name]"
	case "new_res:line":
		f := strings.Fields(txt)
		if len(f) < 4 {
			b.send(chatID, "⚠️ Format : <code>login motdepasse credit_go vps_id [nom]</code>", cancelKB())
			return
		}
		u, pw := f[0], f[1]
		cgb, _ := strconv.ParseFloat(f[2], 64)
		vid, _ := strconv.Atoi(f[3])
		if vid < 1 || vid > 3 {
			vid = 2
		}
		disp := u
		if len(f) >= 5 {
			disp = strings.Join(f[4:], " ")
		}
		var newID int64
		err := b.db.QueryRow(ctx, `
			INSERT INTO devs_vpn.resellers (username, password_hash, display_name, credit_gb, used_gb, max_codes, enabled, note, created, admin_id, vps_id)
			VALUES ($1, $2, $3, $4, 0, 500, true, 'TG-Bot', to_char(now(),'YYYY-MM-DD HH24:MI:SS'), 0, $5)
			RETURNING id
		`, u, hashPW(pw), disp, cgb, vid).Scan(&newID)
		b.clearWizard(uid)
		if err != nil {
			b.send(chatID, "❌ "+htmlEsc(err.Error()), backHomeKB("menu:resellers"))
			return
		}
		b.logAudit(ctx, "tg_new_reseller", u, fmt.Sprintf("vps=%d gb=%g", vid, cgb))
		v, kb := b.resellerDetailView(ctx, newID)
		b.send(chatID, "✅ Revendeur créé !\n\n"+v, kb)

	case "edit_res:gb":
		rid, _ := strconv.ParseInt(d["id"], 10, 64)
		gb, _ := strconv.ParseFloat(strings.ReplaceAll(txt, ",", "."), 64)
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.resellers SET credit_gb=$2, used_gb=0 WHERE id=$1`, rid, gb)
		b.clearWizard(uid)
		v, kb := b.resellerDetailView(ctx, rid)
		b.send(chatID, v, kb)
	case "edit_res:sni":
		rid, _ := strconv.ParseInt(d["id"], 10, 64)
		f := strings.Fields(txt)
		sni, host := "", ""
		if len(f) >= 1 && f[0] != "-" {
			sni = f[0]
		}
		if len(f) >= 2 && f[1] != "-" {
			host = f[1]
		}
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.resellers SET custom_sni=$2, custom_host=$3 WHERE id=$1`, rid, sni, host)
		b.clearWizard(uid)
		v, kb := b.resellerDetailView(ctx, rid)
		b.send(chatID, v, kb)

	// New Admin B: "username password quota_gb vps_id [display_name]"
	case "new_adm:line":
		f := strings.Fields(txt)
		if len(f) < 4 {
			b.send(chatID, "⚠️ Format : <code>login motdepasse quota_go vps_id [nom]</code>", cancelKB())
			return
		}
		u, pw := f[0], f[1]
		qgb, _ := strconv.ParseFloat(f[2], 64)
		vid, _ := strconv.Atoi(f[3])
		if vid < 1 || vid > 3 {
			vid = 2
		}
		disp := u
		if len(f) >= 5 {
			disp = strings.Join(f[4:], " ")
		}
		var newID int64
		err := b.db.QueryRow(ctx, `
			INSERT INTO devs_vpn.admins (username, password_hash, display_name, enabled, note, created, vps_id, admin_cat, quota_gb, used_gb)
			VALUES ($1, $2, $3, true, 'TG-Bot', to_char(now(),'YYYY-MM-DD HH24:MI:SS'), $4, 'B', $5, 0)
			RETURNING id
		`, u, hashPW(pw), disp, vid, qgb).Scan(&newID)
		b.clearWizard(uid)
		if err != nil {
			b.send(chatID, "❌ "+htmlEsc(err.Error()), backHomeKB("menu:admins"))
			return
		}
		b.logAudit(ctx, "tg_new_admin", u, fmt.Sprintf("cat=B vps=%d gb=%g", vid, qgb))
		v, kb := b.adminDetailView(ctx, newID)
		b.send(chatID, "✅ Admin Classe B créé !\n\n"+v, kb)

	case "edit_adm:sni":
		aid, _ := strconv.ParseInt(d["id"], 10, 64)
		f := strings.Fields(txt)
		sni, host := "", ""
		if len(f) >= 1 && f[0] != "-" {
			sni = f[0]
		}
		if len(f) >= 2 && f[1] != "-" {
			host = f[1]
		}
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.admins SET custom_sni=$2, custom_host=$3 WHERE id=$1`, aid, sni, host)
		b.clearWizard(uid)
		v, kb := b.adminDetailView(ctx, aid)
		b.send(chatID, v, kb)

	// New Plan: "nom | prix | gb | jours | carrier | max_users"
	case "new_plan:line":
		p := strings.Split(txt, "|")
		if len(p) < 4 {
			b.send(chatID, "⚠️ Format : <code>Nom | Prix | Go | Jours | orange/mtn | max_users</code>", cancelKB())
			return
		}
		nm := strings.TrimSpace(p[0])
		price, _ := strconv.ParseFloat(strings.TrimSpace(p[1]), 64)
		gb, _ := strconv.ParseFloat(strings.TrimSpace(p[2]), 64)
		days, _ := strconv.Atoi(strings.TrimSpace(p[3]))
		car := "orange"
		if len(p) >= 5 && strings.TrimSpace(p[4]) != "" {
			car = strings.ToLower(strings.TrimSpace(p[4]))
		}
		maxU := 1
		if len(p) >= 6 {
			if m, err := strconv.Atoi(strings.TrimSpace(p[5])); err == nil && m > 0 {
				maxU = m
			}
		}
		_, err := b.db.Exec(ctx, `
			INSERT INTO devs_vpn.plans (name, price, gb, duration_days, carrier, max_users, enabled, created)
			VALUES ($1, $2, $3, $4, $5, $6, true, to_char(now(),'YYYY-MM-DD HH24:MI:SS'))
		`, nm, price, gb, days, car, maxU)
		b.clearWizard(uid)
		if err != nil {
			b.send(chatID, "❌ "+htmlEsc(err.Error()), backHomeKB("menu:plans"))
			return
		}
		v, kb := b.plansView(ctx)
		b.send(chatID, "✅ Forfait créé !\n\n"+v, kb)

	// New Promo Code: "mb [note]"
	case "new_code:line":
		f := strings.Fields(txt)
		mb, err := strconv.ParseInt(f[0], 10, 64)
		if err != nil || mb <= 0 {
			b.send(chatID, "⚠️ Format : <code>MB [note]</code> (ex: <code>500 Promo Noel</code>)", cancelKB())
			return
		}
		note := "TG-Bot"
		if len(f) >= 2 {
			note = strings.Join(f[1:], " ")
		}
		code := randPromoCode()
		_, err = b.db.Exec(ctx, `
			INSERT INTO devs_vpn.codes (code, hwid, mb, note, created, admin_id)
			VALUES ($1, '', $2, $3, to_char(now(),'YYYY-MM-DD HH24:MI:SS'), 0)
		`, code, mb, note)
		b.clearWizard(uid)
		if err != nil {
			b.send(chatID, "❌ "+htmlEsc(err.Error()), backHomeKB("menu:codes"))
			return
		}
		b.send(chatID, fmt.Sprintf("🎟️ <b>Code généré !</b>\n<code>%s</code> (%d Mo · %s)", code, mb, htmlEsc(note)), backHomeKB("menu:codes"))

	// Edit server field
	case "edit_srv:val":
		sid, _ := strconv.ParseInt(d["id"], 10, 64)
		field := d["field"]
		switch field {
		case "sni":
			_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.servers SET sni=$2, rev=rev+1 WHERE id=$1`, sid, txt)
		case "host":
			_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.servers SET host=$2, rev=rev+1 WHERE id=$1`, sid, txt)
		case "port":
			pt, _ := strconv.Atoi(txt)
			_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.servers SET port=$2, rev=rev+1 WHERE id=$1`, sid, pt)
		case "payload":
			_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.servers SET payload=$2, rev=rev+1 WHERE id=$1`, sid, txt)
		}
		b.logAudit(ctx, "tg_edit_srv", fmt.Sprintf("srv#%d", sid), field)
		b.clearWizard(uid)
		v, kb := b.serverDetailView(ctx, sid)
		b.send(chatID, "✅ Serveur mis à jour !\n\n"+v, kb)

	// Device edit
	case "edit_dev:val":
		hw := d["hwid"]
		if d["field"] == "msg" {
			_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.devices SET device_message=$2 WHERE hwid=$1`, hw, txt)
		} else {
			_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.devices SET note=$2 WHERE hwid=$1`, hw, txt)
		}
		b.clearWizard(uid)
		v, kb := b.deviceView(ctx, hw)
		b.send(chatID, v, kb)

	// App Update edit: "latest_version | min_version | url | changelog"
	case "edit_upd:val":
		plat := d["plat"]
		p := strings.Split(txt, "|")
		if len(p) >= 1 && strings.TrimSpace(p[0]) != "" {
			_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.app_updates SET latest_version=$2, updated_at=to_char(now(),'YYYY-MM-DD HH24:MI:SS') WHERE platform=$1`, plat, strings.TrimSpace(p[0]))
		}
		if len(p) >= 2 && strings.TrimSpace(p[1]) != "" {
			_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.app_updates SET min_version=$2 WHERE platform=$1`, plat, strings.TrimSpace(p[1]))
		}
		if len(p) >= 3 && strings.TrimSpace(p[2]) != "" {
			_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.app_updates SET download_url=$2 WHERE platform=$1`, plat, strings.TrimSpace(p[2]))
		}
		if len(p) >= 4 && strings.TrimSpace(p[3]) != "" {
			_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.app_updates SET changelog=$2 WHERE platform=$1`, plat, strings.TrimSpace(p[3]))
		}
		b.clearWizard(uid)
		v, kb := b.versionsView(ctx)
		b.send(chatID, "✅ Version mise à jour !\n\n"+v, kb)

	// Super Admin SNI / Host
	case "set_sni:sni":
		_ = b.setSetting(ctx, "super_custom_sni", txt)
		b.clearWizard(uid)
		v, kb := b.sniView(ctx)
		b.send(chatID, v, kb)
	case "set_sni:host":
		_ = b.setSetting(ctx, "super_custom_host", txt)
		b.clearWizard(uid)
		v, kb := b.sniView(ctx)
		b.send(chatID, v, kb)

	// WA Auto-Groups settings input
	case "wa_cfg:code":
		f := strings.Fields(txt)
		if len(f) < 3 {
			b.send(chatID, "⚠️ Format : <code>GO HEURES MAX_PLACES</code> (ex: <code>5 24 20</code>)", cancelKB())
			return
		}
		_ = b.setSetting(ctx, "wa_daily_gb", f[0])
		_ = b.setSetting(ctx, "wa_daily_hours", f[1])
		_ = b.setSetting(ctx, "wa_daily_max_users", f[2])
		b.clearWizard(uid)
		v, kb := b.waAutoView(ctx)
		b.send(chatID, "✅ Paramètres code quotidien enregistrés !\n\n"+v, kb)
	case "wa_cfg:time":
		f := strings.Fields(txt)
		if len(f) < 2 {
			b.send(chatID, "⚠️ Format : <code>HH:MM INTERVALLE_H</code> (ex: <code>09:00 6</code>)", cancelKB())
			return
		}
		_ = b.setSetting(ctx, "wa_daily_hour", f[0])
		_ = b.setSetting(ctx, "wa_promo_interval_h", f[1])
		b.clearWizard(uid)
		v, kb := b.waAutoView(ctx)
		b.send(chatID, "✅ Horaires enregistrés !\n\n"+v, kb)
	case "wa_cfg:promo":
		_ = b.setSetting(ctx, "wa_promo_custom", txt)
		b.clearWizard(uid)
		v, kb := b.waAutoView(ctx)
		b.send(chatID, "✅ Message pub personnalisé enregistré !\n\n"+v, kb)
	case "tga_cfg:code":
		f := strings.Fields(txt)
		if len(f) < 3 {
			b.send(chatID, "⚠️ Format : <code>GO HEURES MAX_PLACES</code> (ex: <code>5 24 20</code>)", cancelKB())
			return
		}
		_ = b.setSetting(ctx, "tg_daily_gb", f[0])
		_ = b.setSetting(ctx, "tg_daily_hours", f[1])
		_ = b.setSetting(ctx, "tg_daily_max_users", f[2])
		b.clearWizard(uid)
		v, kb := b.tgAutoView(ctx)
		b.send(chatID, "✅ Paramètres code TG enregistrés !\n\n"+v, kb)
	case "tga_cfg:time":
		f := strings.Fields(txt)
		if len(f) < 2 {
			b.send(chatID, "⚠️ Format : <code>HH:MM INTERVALLE_MINUTES</code> (ex: <code>09:00 45</code>)", cancelKB())
			return
		}
		_ = b.setSetting(ctx, "tg_daily_hour", f[0])
		_ = b.setSetting(ctx, "tg_promo_interval_m", f[1])
		b.clearWizard(uid)
		v, kb := b.tgAutoView(ctx)
		b.send(chatID, "✅ Horaires TG enregistrés (toutes les "+f[1]+" min) !\n\n"+v, kb)
	case "tga_cfg:promo":
		n := b.addCustomPromo(ctx, txt)
		b.clearWizard(uid)
		v, kb := b.tgAutoView(ctx)
		b.send(chatID, fmt.Sprintf("✅ Message perso ajouté (#%d en rotation) !\n\n%s", n, v), kb)
	case "tga_cfg:goal":
		res, err := b.applyTGGoalRule(ctx, txt)
		if err != nil {
			b.send(chatID, "⚠️ "+err.Error(), cancelKB())
			return
		}
		b.clearWizard(uid)
		v, kb := b.tgAutoView(ctx)
		b.send(chatID, res+"\n\n"+v, kb)
	}
}

// ---------- Callback query handler ----------

func (b *Bot) handleCallback(baseCtx context.Context, cq *tgCallbackQuery) {
	if cq.Message == nil {
		b.answerCB(cq.ID, "⛔ Accès refusé", true)
		return
	}
	if !b.admins[cq.From.ID] {
		ctxR, cancelR := context.WithTimeout(baseCtx, 15*time.Second)
		defer cancelR()
		if strings.HasPrefix(cq.Data, "rm:") {
			if resID := b.getResellerSession(ctxR, cq.From.ID); resID > 0 {
				b.handleResellerCallback(ctxR, cq, resID)
				return
			}
		}
		b.answerCB(cq.ID, "⛔ Accès refusé", true)
		return
	}
	ctx, cancel := context.WithTimeout(baseCtx, 15*time.Second)
	defer cancel()

	uid := cq.From.ID
	chatID := cq.Message.Chat.ID
	msgID := cq.Message.MessageID
	data := cq.Data

	switch {
	// Main menu navigation
	case data == "menu:home":
		b.clearWizard(uid)
		b.answerCB(cq.ID, "", false)
		b.edit(chatID, msgID, b.homeText(ctx), mainMenu())
	case data == "menu:status":
		b.answerCB(cq.ID, "Actualisé", false)
		b.edit(chatID, msgID, b.statusText(ctx), backHomeKB("menu:status"))
	case data == "menu:stats":
		b.answerCB(cq.ID, "", false)
		b.edit(chatID, msgID, b.statsText(ctx), backHomeKB("menu:stats"))
	case data == "menu:active":
		b.answerCB(cq.ID, "", false)
		b.edit(chatID, msgID, b.activeText(ctx), backHomeKB("menu:active"))
	case data == "menu:online":
		b.answerCB(cq.ID, "", false)
		b.edit(chatID, msgID, b.onlineText(ctx), backHomeKB("menu:online"))
	case data == "menu:top":
		b.answerCB(cq.ID, "", false)
		b.edit(chatID, msgID, b.topText(ctx), backHomeKB("menu:top"))
	case strings.HasPrefix(data, "menu:configs:"):
		off, _ := strconv.Atoi(strings.TrimPrefix(data, "menu:configs:"))
		b.answerCB(cq.ID, "", false)
		v, kb := b.configsListView(ctx, off)
		b.edit(chatID, msgID, v, kb)
	case data == "menu:groups":
		b.answerCB(cq.ID, "", false)
		v, kb := b.groupsView(ctx)
		b.edit(chatID, msgID, v, kb)
	case data == "menu:plans":
		b.answerCB(cq.ID, "", false)
		v, kb := b.plansView(ctx)
		b.edit(chatID, msgID, v, kb)
	case data == "menu:codes":
		b.answerCB(cq.ID, "", false)
		v, kb := b.codesView(ctx)
		b.edit(chatID, msgID, v, kb)
	case data == "menu:resellers":
		b.answerCB(cq.ID, "", false)
		v, kb := b.resellersView(ctx)
		b.edit(chatID, msgID, v, kb)
	case data == "menu:admins":
		b.answerCB(cq.ID, "", false)
		v, kb := b.adminsView(ctx)
		b.edit(chatID, msgID, v, kb)
	case data == "menu:servers":
		b.answerCB(cq.ID, "", false)
		v, kb := b.serversView(ctx)
		b.edit(chatID, msgID, v, kb)
	case data == "menu:pending":
		b.answerCB(cq.ID, "", false)
		v, kb := b.pendingView(ctx)
		b.edit(chatID, msgID, v, kb)
	case data == "menu:ads":
		b.answerCB(cq.ID, "", false)
		v, kb := b.adsView(ctx)
		b.edit(chatID, msgID, v, kb)
	case data == "menu:versions":
		b.answerCB(cq.ID, "", false)
		v, kb := b.versionsView(ctx)
		b.edit(chatID, msgID, v, kb)
	case data == "menu:sni":
		b.answerCB(cq.ID, "", false)
		v, kb := b.sniView(ctx)
		b.edit(chatID, msgID, v, kb)
	case data == "menu:tools":
		b.answerCB(cq.ID, "", false)
		v, kb := b.toolsView(ctx)
		b.edit(chatID, msgID, v, kb)
	case data == "menu:audit":
		b.answerCB(cq.ID, "", false)
		b.edit(chatID, msgID, b.auditText(ctx), backHomeKB("menu:audit"))
	case data == "menu:waauto":
		b.answerCB(cq.ID, "", false)
		v, kb := b.waAutoView(ctx)
		b.edit(chatID, msgID, v, kb)
	case data == "menu:tgauto":
		b.answerCB(cq.ID, "", false)
		v, kb := b.tgAutoView(ctx)
		b.edit(chatID, msgID, v, kb)
	case data == "tga:groups":
		b.answerCB(cq.ID, "", false)
		v, kb := b.tgGroupsPickerView(ctx)
		b.edit(chatID, msgID, v, kb)
	case strings.HasPrefix(data, "tga:gtog:"):
		idx, _ := strconv.Atoi(strings.TrimPrefix(data, "tga:gtog:"))
		var groups []tgGroupCached
		_ = json.Unmarshal([]byte(b.getSetting(ctx, "tg_groups_cache")), &groups)
		if idx >= 0 && idx < len(groups) {
			gidStr := strconv.FormatInt(groups[idx].ID, 10)
			sel := map[string]bool{}
			for _, s := range strings.Split(b.getSetting(ctx, "tg_target_groups"), ",") {
				if s = strings.TrimSpace(s); s != "" {
					sel[s] = true
				}
			}
			if sel[gidStr] {
				delete(sel, gidStr)
			} else {
				sel[gidStr] = true
			}
			var list []string
			for k := range sel {
				list = append(list, k)
			}
			_ = b.setSetting(ctx, "tg_target_groups", strings.Join(list, ","))
		}
		b.answerCB(cq.ID, "Mis à jour", false)
		v, kb := b.tgGroupsPickerView(ctx)
		b.edit(chatID, msgID, v, kb)
	case strings.HasPrefix(data, "tga:daily:"):
		_ = b.setSetting(ctx, "tg_daily_enabled", strings.TrimPrefix(data, "tga:daily:"))
		b.answerCB(cq.ID, "Code quotidien TG mis à jour", false)
		v, kb := b.tgAutoView(ctx)
		b.edit(chatID, msgID, v, kb)
	case strings.HasPrefix(data, "tga:promo:"):
		sub := strings.TrimPrefix(data, "tga:promo:")
		if sub == "reset" {
			_ = b.setSetting(ctx, "tg_promo_custom", "")
			_ = b.setSetting(ctx, "tg_custom_promos", "[]")
			b.answerCB(cq.ID, "Rotation par défaut restaurée", false)
		} else {
			_ = b.setSetting(ctx, "tg_promo_enabled", sub)
			b.answerCB(cq.ID, "Pubs TG mises à jour", false)
		}
		v, kb := b.tgAutoView(ctx)
		b.edit(chatID, msgID, v, kb)
	case data == "tga:stickers:clear":
		_ = b.setSetting(ctx, "tg_sticker_ids", "[]")
		b.answerCB(cq.ID, "Stickers vidés", false)
		v, kb := b.tgAutoView(ctx)
		b.edit(chatID, msgID, v, kb)
	case strings.HasPrefix(data, "tga:send:"):
		if len(b.tgTargetGroupIDs(ctx)) == 0 {
			b.answerCB(cq.ID, "Aucun groupe TG sélectionné !", true)
			return
		}
		what := strings.TrimPrefix(data, "tga:send:")
		switch what {
		case "code":
			if _, msg, err := b.createTGDailySharedCode(ctx); err == nil {
				n := b.broadcastTGGroups(ctx, msg)
				b.answerCB(cq.ID, fmt.Sprintf("🎁 Code + bannière envoyés dans %d groupe(s) !", n), true)
			} else {
				b.answerCB(cq.ID, "Erreur : "+err.Error(), true)
			}
		case "poll":
			n := b.broadcastTGPoll(ctx)
			b.answerCB(cq.ID, fmt.Sprintf("📊 Sondage envoyé dans %d groupe(s) !", n), true)
		case "goal":
			if msg, ok := b.tgGoalAnnouncementText(ctx); ok {
				n := b.broadcastTGGroups(ctx, msg)
				b.answerCB(cq.ID, fmt.Sprintf("📣 Défi membres annoncé dans %d groupe(s) !", n), true)
			} else {
				b.answerCB(cq.ID, "Active d'abord un objectif (ex: /tggoal +10) !", true)
			}
		case "sticker":
			n := b.broadcastTGSticker(ctx)
			if n == 0 {
				b.answerCB(cq.ID, "Envoie d'abord un sticker ici en privé !", true)
			} else {
				b.answerCB(cq.ID, fmt.Sprintf("🎭 Sticker envoyé dans %d groupe(s) !", n), true)
			}
		default:
			n := b.broadcastTGGroups(ctx, b.nextTGPromoMessage(ctx))
			b.answerCB(cq.ID, fmt.Sprintf("🖼️ Bannière + pub envoyées dans %d groupe(s) !", n), true)
		}
		v, kb := b.tgAutoView(ctx)
		b.edit(chatID, msgID, v, kb)
	case data == "tga:edit:code":
		b.setWizard(uid, &WizardState{Flow: "tga_cfg", Step: "code"})
		b.answerCB(cq.ID, "", false)
		b.edit(chatID, msgID, "⚙️ Envoie : <code>GO HEURES MAX_PLACES</code>\nEx : <code>5 24 20</code>", cancelKB())
	case data == "tga:edit:time":
		b.setWizard(uid, &WizardState{Flow: "tga_cfg", Step: "time"})
		b.answerCB(cq.ID, "", false)
		b.edit(chatID, msgID, "⏰ Envoie : <code>HH:MM INTERVALLE_MINUTES</code>\nEx : <code>09:00 45</code> (code à 9h · pub toutes les 45 min)", cancelKB())
	case data == "tga:edit:promo":
		b.setWizard(uid, &WizardState{Flow: "tga_cfg", Step: "promo"})
		b.answerCB(cq.ID, "", false)
		b.edit(chatID, msgID, "✏️ Envoie un <b>message perso à ajouter</b> à la rotation (tu peux en ajouter plusieurs, un par un) :", cancelKB())
	case data == "tga:edit:goal":
		b.setWizard(uid, &WizardState{Flow: "tga_cfg", Step: "goal"})
		b.answerCB(cq.ID, "", false)
		b.edit(chatID, msgID, "🎯 <b>OBJECTIF MEMBRES</b>\n\nEnvoie :\n• <code>+10</code> → +10 membres à ajouter à partir d'aujourd'hui\n• <code>50</code> → palier total à atteindre\n• <code>off</code> → désactiver la règle", cancelKB())
	case data == "wa:groups":
		b.answerCB(cq.ID, "", false)
		v, kb := b.waGroupsPickerView(ctx)
		b.edit(chatID, msgID, v, kb)
	case strings.HasPrefix(data, "wa:gtog:"):
		idx, _ := strconv.Atoi(strings.TrimPrefix(data, "wa:gtog:"))
		var groups []waGroupCached
		_ = json.Unmarshal([]byte(b.getSetting(ctx, "wa_groups_cache")), &groups)
		if idx >= 0 && idx < len(groups) {
			jid := groups[idx].JID
			sel := map[string]bool{}
			for _, s := range strings.Split(b.getSetting(ctx, "wa_target_groups"), ",") {
				if s = strings.TrimSpace(s); s != "" {
					sel[s] = true
				}
			}
			if sel[jid] {
				delete(sel, jid)
			} else {
				sel[jid] = true
			}
			var list []string
			for k := range sel {
				list = append(list, k)
			}
			_ = b.setSetting(ctx, "wa_target_groups", strings.Join(list, ","))
		}
		b.answerCB(cq.ID, "Mis à jour", false)
		v, kb := b.waGroupsPickerView(ctx)
		b.edit(chatID, msgID, v, kb)
	case strings.HasPrefix(data, "wa:daily:"):
		_ = b.setSetting(ctx, "wa_daily_enabled", strings.TrimPrefix(data, "wa:daily:"))
		b.answerCB(cq.ID, "Code quotidien mis à jour", false)
		v, kb := b.waAutoView(ctx)
		b.edit(chatID, msgID, v, kb)
	case strings.HasPrefix(data, "wa:promo:"):
		sub := strings.TrimPrefix(data, "wa:promo:")
		if sub == "reset" {
			_ = b.setSetting(ctx, "wa_promo_custom", "")
			b.answerCB(cq.ID, "Rotation par défaut restaurée", false)
		} else {
			_ = b.setSetting(ctx, "wa_promo_enabled", sub)
			b.answerCB(cq.ID, "Pubs mises à jour", false)
		}
		v, kb := b.waAutoView(ctx)
		b.edit(chatID, msgID, v, kb)
	case strings.HasPrefix(data, "wa:send:"):
		what := strings.TrimPrefix(data, "wa:send:")
		_ = b.setSetting(ctx, "wa_trigger_"+what, "1")
		b.answerCB(cq.ID, "Ordre envoyé au bot WhatsApp (<20s) !", true)
		v, kb := b.waAutoView(ctx)
		b.edit(chatID, msgID, v, kb)
	case data == "wa:edit:code":
		b.setWizard(uid, &WizardState{Flow: "wa_cfg", Step: "code"})
		b.answerCB(cq.ID, "", false)
		b.edit(chatID, msgID, "⚙️ Envoie : <code>GO HEURES MAX_PLACES</code>\nEx : <code>5 24 20</code> (5 Go · 24h · 20 appareils max)", cancelKB())
	case data == "wa:edit:time":
		b.setWizard(uid, &WizardState{Flow: "wa_cfg", Step: "time"})
		b.answerCB(cq.ID, "", false)
		b.edit(chatID, msgID, "⏰ Envoie : <code>HH:MM INTERVALLE_H</code>\nEx : <code>09:00 6</code> (code à 9h · pub toutes les 6h)", cancelKB())
	case data == "wa:edit:promo":
		b.setWizard(uid, &WizardState{Flow: "wa_cfg", Step: "promo"})
		b.answerCB(cq.ID, "", false)
		b.edit(chatID, msgID, "✏️ Envoie le texte de ta <b>pub personnalisée</b> pour les groupes WhatsApp :", cancelKB())
	case data == "menu:emergency":
		b.answerCB(cq.ID, "", false)
		v, kb := b.emergencyView(ctx)
		b.edit(chatID, msgID, v, kb)
	case strings.HasPrefix(data, "emg:ask:"):
		p := strings.Split(data, ":")
		if len(p) < 4 {
			return
		}
		target, act := p[2], p[3]
		lbl, actLbl := emgConfirmMeta(target, act)
		b.answerCB(cq.ID, "", false)
		kb := &tgMarkup{InlineKeyboard: [][]tgButton{
			{{Text: "⚠️ OUI, CONFIRMER", CallbackData: "emg:do:" + target + ":" + act}},
			{{Text: "❌ Annuler", CallbackData: "menu:emergency"}},
		}}
		b.edit(chatID, msgID, fmt.Sprintf(
			"<b>⚠️ CONFIRMATION REQUISE</b>\n<code>%s</code>\n\nAction : <b>%s</b>\nCible : <b>%s</b>\n\n<i>Es-tu sûr de vouloir exécuter cette action ? (100%% réversible)</i>",
			divider, actLbl, htmlEsc(lbl),
		), kb)
	case strings.HasPrefix(data, "emg:do:"):
		p := strings.Split(data, ":")
		if len(p) < 4 {
			return
		}
		target, act := p[2], p[3]
		msg := b.executeEmergencyAction(ctx, target, act)
		b.answerCB(cq.ID, msg, false)
		v, kb := b.emergencyView(ctx)
		b.edit(chatID, msgID, v, kb)
	case data == "menu:help":
		b.answerCB(cq.ID, "", false)
		b.edit(chatID, msgID, b.helpText(), backHomeKB(""))

	// Alerts toggle
	case data == "al:on":
		_ = b.setSetting(ctx, "tg_alerts_enabled", "1")
		b.answerCB(cq.ID, "Alertes ON", false)
		v, kb := b.toolsView(ctx)
		b.edit(chatID, msgID, v, kb)
	case data == "al:off":
		_ = b.setSetting(ctx, "tg_alerts_enabled", "0")
		b.answerCB(cq.ID, "Alertes OFF", false)
		v, kb := b.toolsView(ctx)
		b.edit(chatID, msgID, v, kb)

	// ---- Full Config Creation Wizard ----
	case data == "wiz:start":
		b.answerCB(cq.ID, "", false)
		b.startConfigWizard(chatID, msgID, uid)
	case data == "wiz:cancel":
		b.clearWizard(uid)
		b.answerCB(cq.ID, "Annulé", false)
		b.edit(chatID, msgID, b.homeText(ctx), mainMenu())
	case strings.HasPrefix(data, "wiz:mode:"):
		w := b.getWizard(uid)
		if w == nil {
			b.startConfigWizard(chatID, msgID, uid)
			return
		}
		w.Data["mode"] = strings.TrimPrefix(data, "wiz:mode:")
		b.setWizard(uid, w)
		b.answerCB(cq.ID, "", false)
		b.wizPickServerView(ctx, chatID, msgID, w.Data["mode"])
	case strings.HasPrefix(data, "wiz:srv:"):
		w := b.getWizard(uid)
		if w == nil {
			return
		}
		sid := strings.TrimPrefix(data, "wiz:srv:")
		var sname string
		if sid == "auto" {
			var autoID int64
			err := b.db.QueryRow(ctx, `
				SELECT s.id, s.name
				FROM devs_vpn.servers s
				LEFT JOIN (
					SELECT server_id, count(*) AS cnt
					FROM devs_vpn.configs
					WHERE state='actif' AND NOT COALESCE(revoked,false) AND COALESCE(client_uuid,'')<>''
					GROUP BY server_id
				) c ON c.server_id = s.id
				WHERE s.enabled=true AND lower(s.protocol)='vless' AND lower(COALESCE(s.carrier,''))<>'mtn'
				ORDER BY COALESCE(c.cnt,0) ASC, s.last_ok DESC, s.last_ms ASC, s.id ASC
				LIMIT 1
			`).Scan(&autoID, &sname)
			if err != nil {
				b.answerCB(cq.ID, "Aucun serveur VLESS actif", true)
				return
			}
			sid = strconv.FormatInt(autoID, 10)
		} else {
			_ = b.db.QueryRow(ctx, `SELECT name FROM devs_vpn.servers WHERE id=$1`, sid).Scan(&sname)
		}
		if w.Data["picking_backup"] == "1" {
			w.Data["picking_backup"] = ""
			w.Data["backup_id"] = sid
			w.Data["backup_nm"] = sname
			b.setWizard(uid, w)
			b.answerCB(cq.ID, "Serveur secours défini", false)
			b.wizSummaryView(ctx, chatID, msgID, w)
			return
		}
		w.Data["srv_id"] = sid
		w.Data["srv_name"] = sname
		b.setWizard(uid, w)
		b.answerCB(cq.ID, "", false)
		if w.Data["from_summary"] == "1" {
			w.Data["from_summary"] = ""
			b.wizSummaryView(ctx, chatID, msgID, w)
			return
		}
		b.wizPickTargetView(chatID, msgID, w.Data["mode"])
	case data == "wiz:back:tgt":
		w := b.getWizard(uid)
		if w == nil {
			return
		}
		b.answerCB(cq.ID, "", false)
		b.wizPickTargetView(chatID, msgID, w.Data["mode"])
	case strings.HasPrefix(data, "wiz:tgt:"):
		w := b.getWizard(uid)
		if w == nil {
			return
		}
		t := strings.TrimPrefix(data, "wiz:tgt:")
		w.Data["target"] = t
		b.answerCB(cq.ID, "", false)
		switch t {
		case "hwid":
			w.Step = "hwid"
			b.setWizard(uid, w)
			b.edit(chatID, msgID, "👤 Envoie le <b>HWID</b> du client (ex: <code>C531-FB53-20D5-8D05</code>) :", cancelKB())
		case "group":
			b.setWizard(uid, w)
			b.wizPickGroupView(ctx, chatID, msgID)
		case "broadcast":
			w.Data["max_users"] = "999"
			b.setWizard(uid, w)
			b.wizPickQuotaView(chatID, msgID)
		default:
			w.Step = "client"
			b.setWizard(uid, w)
			b.edit(chatID, msgID, "👤 Entre le <b>nom du client</b> (ou clique Passer) :", &tgMarkup{InlineKeyboard: [][]tgButton{
				{{Text: "⏭️ Passer", CallbackData: "wiz:skip:client"}, {Text: "❌ Annuler", CallbackData: "wiz:cancel"}},
			}})
		}
	case data == "wiz:skip:client":
		w := b.getWizard(uid)
		if w == nil {
			return
		}
		w.Step = ""
		b.setWizard(uid, w)
		b.answerCB(cq.ID, "", false)
		if w.Data["from_summary"] == "1" {
			w.Data["from_summary"] = ""
			b.wizSummaryView(ctx, chatID, msgID, w)
			return
		}
		b.wizPickQuotaView(chatID, msgID)
	case strings.HasPrefix(data, "wiz:grp:"):
		w := b.getWizard(uid)
		if w == nil {
			return
		}
		p := strings.Split(data, ":")
		gid, _ := strconv.ParseInt(p[2], 10, 64)
		var gname string
		_ = b.db.QueryRow(ctx, `SELECT name FROM devs_vpn.groups WHERE id=$1`, gid).Scan(&gname)
		w.Data["group_id"] = p[2]
		w.Data["group_name"] = gname
		w.Data["target"] = "group"
		if len(p) >= 4 && p[3] != "0" {
			w.Data["max_users"] = p[3]
		}
		b.setWizard(uid, w)
		b.answerCB(cq.ID, "", false)
		b.wizPickQuotaView(chatID, msgID)
	case data == "wiz:qmode:ask":
		b.answerCB(cq.ID, "", false)
		b.edit(chatID, msgID, "🔄 Choisis le mode de quota :", &tgMarkup{InlineKeyboard: [][]tgButton{
			{{Text: "📦 Quota Total", CallbackData: "wiz:qmode:total"}, {Text: "📅 Quota Journalier", CallbackData: "wiz:qmode:daily"}},
		}})
	case strings.HasPrefix(data, "wiz:qmode:"):
		w := b.getWizard(uid)
		if w == nil {
			return
		}
		w.Data["quota_mode"] = strings.TrimPrefix(data, "wiz:qmode:")
		b.setWizard(uid, w)
		b.answerCB(cq.ID, "Mode: "+w.Data["quota_mode"], false)
		b.wizPickQuotaView(chatID, msgID)
	case data == "wiz:gb:custom":
		w := b.getWizard(uid)
		if w == nil {
			return
		}
		w.Step = "custom_gb"
		b.setWizard(uid, w)
		b.answerCB(cq.ID, "", false)
		b.edit(chatID, msgID, "✏️ Envoie le quota exact en <b>Go</b> (ex: <code>0.5</code>, <code>7.5</code>, <code>150</code>, ou <code>0</code> pour illimité) :", cancelKB())
	case strings.HasPrefix(data, "wiz:gb:"):
		w := b.getWizard(uid)
		if w == nil {
			return
		}
		val := strings.TrimPrefix(data, "wiz:gb:")
		w.Data["gb"] = val
		if w.Data["quota_mode"] == "daily" {
			w.Data["daily_gb"] = val
		}
		b.setWizard(uid, w)
		b.answerCB(cq.ID, "", false)
		if w.Data["from_summary"] == "1" {
			w.Data["from_summary"] = ""
			b.wizSummaryView(ctx, chatID, msgID, w)
			return
		}
		b.wizPickDurationView(chatID, msgID)
	case data == "wiz:dur:custom":
		w := b.getWizard(uid)
		if w == nil {
			return
		}
		w.Step = "custom_dur"
		b.setWizard(uid, w)
		b.answerCB(cq.ID, "", false)
		b.edit(chatID, msgID, "✏️ Envoie la durée (ex: <code>45m</code>, <code>12h</code>, <code>21j</code>, <code>90</code> ou <code>0</code> pour illimitée) :", cancelKB())
	case strings.HasPrefix(data, "wiz:dur:"):
		w := b.getWizard(uid)
		if w == nil {
			return
		}
		p := strings.Split(data, ":")
		w.Data["dur_sec"] = p[2]
		w.Data["dur_lbl"] = p[3]
		b.setWizard(uid, w)
		b.answerCB(cq.ID, "", false)
		if w.Data["from_summary"] == "1" {
			w.Data["from_summary"] = ""
			b.wizSummaryView(ctx, chatID, msgID, w)
			return
		}
		b.wizPickMaxUsersView(chatID, msgID)
	case data == "wiz:max:custom":
		w := b.getWizard(uid)
		if w == nil {
			return
		}
		w.Step = "custom_max"
		b.setWizard(uid, w)
		b.answerCB(cq.ID, "", false)
		b.edit(chatID, msgID, "✏️ Envoie le <b>nombre max d'importations</b> (entier ≥ 1) :", cancelKB())
	case strings.HasPrefix(data, "wiz:max:"):
		w := b.getWizard(uid)
		if w == nil {
			return
		}
		w.Data["max_users"] = strings.TrimPrefix(data, "wiz:max:")
		b.setWizard(uid, w)
		b.answerCB(cq.ID, "", false)
		b.wizSummaryView(ctx, chatID, msgID, w)
	case strings.HasPrefix(data, "wiz:edit:"):
		w := b.getWizard(uid)
		if w == nil {
			return
		}
		field := strings.TrimPrefix(data, "wiz:edit:")
		w.Data["from_summary"] = "1"
		b.answerCB(cq.ID, "", false)
		switch field {
		case "client":
			w.Step = "client"
			b.setWizard(uid, w)
			b.edit(chatID, msgID, "✏️ Envoie le nouveau <b>nom du client</b> :", cancelKB())
		case "gb":
			b.setWizard(uid, w)
			b.wizPickQuotaView(chatID, msgID)
		case "dur":
			b.setWizard(uid, w)
			b.wizPickDurationView(chatID, msgID)
		case "max":
			b.setWizard(uid, w)
			b.wizPickMaxUsersView(chatID, msgID)
		case "speed":
			w.Step = "speed"
			b.setWizard(uid, w)
			b.edit(chatID, msgID, "⚡ Envoie <code>DOWN UP</code> en Mbps (ex: <code>10 5</code> ou <code>0 0</code> pour illimité) :", cancelKB())
		case "srv":
			b.setWizard(uid, w)
			b.wizPickServerView(ctx, chatID, msgID, w.Data["mode"])
		case "backup":
			w.Data["picking_backup"] = "1"
			b.setWizard(uid, w)
			b.wizPickServerView(ctx, chatID, msgID, w.Data["mode"])
		case "tgt":
			w.Data["from_summary"] = ""
			b.setWizard(uid, w)
			b.wizPickTargetView(chatID, msgID, w.Data["mode"])
		}
	case data == "wiz:commit":
		w := b.getWizard(uid)
		if w == nil {
			return
		}
		b.answerCB(cq.ID, "Création...", false)
		msg, kb, err := b.commitConfigWizard(ctx, w)
		b.clearWizard(uid)
		if err != nil {
			b.edit(chatID, msgID, "❌ "+htmlEsc(err.Error()), mainMenu())
			return
		}
		b.edit(chatID, msgID, msg, kb)

	// ---- Config card actions ----
	case strings.HasPrefix(data, "cfg:view:"):
		id, _ := strconv.ParseInt(strings.TrimPrefix(data, "cfg:view:"), 10, 64)
		b.answerCB(cq.ID, "", false)
		if txt, kb, ok := b.configCard(ctx, id); ok {
			b.edit(chatID, msgID, txt, kb)
		}
	case strings.HasPrefix(data, "cfg:rev:"):
		id, _ := strconv.ParseInt(strings.TrimPrefix(data, "cfg:rev:"), 10, 64)
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.configs SET revoked=true, state='revoque', online_ts=0, rev=rev+1 WHERE id=$1`, id)
		b.answerCB(cq.ID, "Révoquée", false)
		if txt, kb, ok := b.configCard(ctx, id); ok {
			b.edit(chatID, msgID, txt, kb)
		}
	case strings.HasPrefix(data, "cfg:pause:"):
		id, _ := strconv.ParseInt(strings.TrimPrefix(data, "cfg:pause:"), 10, 64)
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.configs SET state='pause', rev=rev+1 WHERE id=$1`, id)
		b.answerCB(cq.ID, "En pause", false)
		if txt, kb, ok := b.configCard(ctx, id); ok {
			b.edit(chatID, msgID, txt, kb)
		}
	case strings.HasPrefix(data, "cfg:unrev:"):
		id, _ := strconv.ParseInt(strings.TrimPrefix(data, "cfg:unrev:"), 10, 64)
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.configs SET revoked=false, state='actif', rev=rev+1 WHERE id=$1`, id)
		b.answerCB(cq.ID, "Réactivée", false)
		if txt, kb, ok := b.configCard(ctx, id); ok {
			b.edit(chatID, msgID, txt, kb)
		}
	case strings.HasPrefix(data, "cfg:add:"):
		p := strings.Split(data, ":")
		id, _ := strconv.ParseInt(p[2], 10, 64)
		gb, _ := strconv.ParseFloat(p[3], 64)
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.configs SET gb=gb+$2, state='actif', revoked=false, rev=rev+1 WHERE id=$1`, id, gb)
		b.answerCB(cq.ID, fmt.Sprintf("+%g Go", gb), false)
		if txt, kb, ok := b.configCard(ctx, id); ok {
			b.edit(chatID, msgID, txt, kb)
		}
	case strings.HasPrefix(data, "cfg:ext:"):
		p := strings.Split(data, ":")
		id, _ := strconv.ParseInt(p[2], 10, 64)
		days, _ := strconv.Atoi(p[3])
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.configs SET expires=to_char(GREATEST(now(), COALESCE(NULLIF(expires,'')::timestamp, now())) + ($2 || ' days')::interval,'YYYY-MM-DD HH24:MI:SS'), state='actif', revoked=false, rev=rev+1 WHERE id=$1`, id, strconv.Itoa(days))
		b.answerCB(cq.ID, fmt.Sprintf("+%dj", days), false)
		if txt, kb, ok := b.configCard(ctx, id); ok {
			b.edit(chatID, msgID, txt, kb)
		}
	case strings.HasPrefix(data, "cfg:rst:"):
		id, _ := strconv.ParseInt(strings.TrimPrefix(data, "cfg:rst:"), 10, 64)
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.configs SET used=0, state='actif', revoked=false, rev=rev+1 WHERE id=$1`, id)
		b.answerCB(cq.ID, "Reset OK", false)
		if txt, kb, ok := b.configCard(ctx, id); ok {
			b.edit(chatID, msgID, txt, kb)
		}
	case strings.HasPrefix(data, "cfg:editm:"):
		id := strings.TrimPrefix(data, "cfg:editm:")
		b.answerCB(cq.ID, "", false)
		kb := &tgMarkup{InlineKeyboard: [][]tgButton{
			{{Text: "Nom client", CallbackData: "cfg:ef:" + id + ":client"}, {Text: "HWID", CallbackData: "cfg:ef:" + id + ":hwid"}},
			{{Text: "Quota Go", CallbackData: "cfg:ef:" + id + ":gb"}, {Text: "Daily Go", CallbackData: "cfg:ef:" + id + ":daily_gb"}},
			{{Text: "Max imports", CallbackData: "cfg:ef:" + id + ":max_users"}, {Text: "Débit", CallbackData: "cfg:ef:" + id + ":speed"}},
			{{Text: "⬅️ Retour", CallbackData: "cfg:view:" + id}},
		}}
		b.edit(chatID, msgID, "<b>✏️ ÉDITER LA CONFIG #"+id+"</b>\nChoisis le champ :", kb)
	case strings.HasPrefix(data, "cfg:ef:"):
		p := strings.Split(data, ":")
		b.setWizard(uid, &WizardState{Flow: "edit_cfg", Step: "val", Data: map[string]string{"id": p[2], "field": p[3]}})
		b.answerCB(cq.ID, "", false)
		b.edit(chatID, msgID, "✏️ Envoie la nouvelle valeur pour <b>"+p[3]+"</b> :", cancelKB())
	case strings.HasPrefix(data, "cfg:devs:"):
		id, _ := strconv.ParseInt(strings.TrimPrefix(data, "cfg:devs:"), 10, 64)
		b.answerCB(cq.ID, "", false)
		rows, _ := b.db.Query(ctx, `SELECT hwid, COALESCE(device_type,''), COALESCE(used,0) FROM devs_vpn.config_devices WHERE config_id=$1 LIMIT 15`, id)
		var sb strings.Builder
		sb.WriteString(fmt.Sprintf("<b>📱 APPAREILS IMPORTÉS · #%d</b>\n<code>%s</code>\n\n", id, divider))
		n := 0
		if rows != nil {
			defer rows.Close()
			for rows.Next() {
				var hw, dt string
				var u int64
				if rows.Scan(&hw, &dt, &u) == nil {
					n++
					sb.WriteString(fmt.Sprintf("%d. <code>%s</code> · %s · %s\n", n, htmlEsc(hw), htmlEsc(orDash(dt)), fmtBytes(u)))
				}
			}
		}
		if n == 0 {
			sb.WriteString("<i>Aucun appareil enregistré.</i>")
		}
		b.edit(chatID, msgID, sb.String(), &tgMarkup{InlineKeyboard: [][]tgButton{{{Text: "⬅️ Config", CallbackData: fmt.Sprintf("cfg:view:%d", id)}}}})
	case strings.HasPrefix(data, "cfg:clone:"):
		id, _ := strconv.ParseInt(strings.TrimPrefix(data, "cfg:clone:"), 10, 64)
		var newID int64
		code := randCode()
		err := b.db.QueryRow(ctx, `
			INSERT INTO devs_vpn.configs (hwid, server_id, server_name, created, expires, revoked, code, gb, daily_gb, down_mbps, up_mbps, plan_name, client, code9, state, used, max_users, online_ts, rev, carrier, admin_id, client_uuid, relay_host, quota_mode)
			SELECT '', server_id, server_name, to_char(now(),'YYYY-MM-DD HH24:MI:SS'), expires, false, '', gb, daily_gb, down_mbps, up_mbps, plan_name, client || ' (clone)', $2, 'actif', 0, max_users, 0, 1, carrier, admin_id, CASE WHEN COALESCE(client_uuid,'')<>'' THEN $3 ELSE '' END, relay_host, quota_mode
			FROM devs_vpn.configs WHERE id=$1 RETURNING id
		`, id, code, randUUID()).Scan(&newID)
		if err != nil {
			b.answerCB(cq.ID, "Erreur clone", true)
			return
		}
		b.answerCB(cq.ID, fmt.Sprintf("Clonée -> #%d", newID), false)
		if txt, kb, ok := b.configCard(ctx, newID); ok {
			b.edit(chatID, msgID, txt, kb)
		}
	case strings.HasPrefix(data, "cfg:uri:"):
		id, _ := strconv.ParseInt(strings.TrimPrefix(data, "cfg:uri:"), 10, 64)
		var srvID int64
		var uuid, cli string
		if b.db.QueryRow(ctx, `SELECT server_id, COALESCE(client_uuid,''), COALESCE(NULLIF(client,''),'DevsVpn') FROM devs_vpn.configs WHERE id=$1`, id).Scan(&srvID, &uuid, &cli) == nil && uuid != "" {
			uri, _ := b.buildVLESSURI(ctx, srvID, uuid, cli)
			b.answerCB(cq.ID, "Lien envoyé", false)
			b.send(chatID, fmt.Sprintf("🔗 <b>VLESS #%d</b>\n<code>%s</code>", id, htmlEsc(uri)), nil)
		}
	case strings.HasPrefix(data, "cfg:delq:"):
		id := strings.TrimPrefix(data, "cfg:delq:")
		b.answerCB(cq.ID, "", false)
		b.edit(chatID, msgID, "🗑️ Supprimer définitivement <b>#"+id+"</b> ?", &tgMarkup{InlineKeyboard: [][]tgButton{
			{{Text: "⚠️ Confirmer", CallbackData: "cfg:dely:" + id}, {Text: "Annuler", CallbackData: "cfg:view:" + id}},
		}})
	case strings.HasPrefix(data, "cfg:dely:"):
		id, _ := strconv.ParseInt(strings.TrimPrefix(data, "cfg:dely:"), 10, 64)
		_, _ = b.db.Exec(ctx, `DELETE FROM devs_vpn.configs WHERE id=$1`, id)
		b.logAudit(ctx, "tg_delete", fmt.Sprintf("#%d", id), "inline")
		b.answerCB(cq.ID, "Supprimée", false)
		v, kb := b.configsListView(ctx, 0)
		b.edit(chatID, msgID, v, kb)

	// ---- Groups ----
	case data == "grp:new":
		b.setWizard(uid, &WizardState{Flow: "new_group", Step: "name"})
		b.answerCB(cq.ID, "", false)
		b.edit(chatID, msgID, "👥 Envoie le <b>nom du nouveau groupe</b> :", cancelKB())
	case strings.HasPrefix(data, "grp:newvps:"):
		w := b.getWizard(uid)
		if w == nil {
			return
		}
		vid, _ := strconv.Atoi(strings.TrimPrefix(data, "grp:newvps:"))
		var gid int64
		_ = b.db.QueryRow(ctx, `INSERT INTO devs_vpn.groups (name, note, created, admin_id, vps_id) VALUES ($1, 'TG-Bot', to_char(now(),'YYYY-MM-DD HH24:MI:SS'), 0, $2) RETURNING id`, w.Data["name"], vid).Scan(&gid)
		b.clearWizard(uid)
		b.answerCB(cq.ID, "Groupe créé", false)
		v, kb := b.groupDetailView(ctx, gid)
		b.edit(chatID, msgID, v, kb)
	case strings.HasPrefix(data, "grp:view:"):
		gid, _ := strconv.ParseInt(strings.TrimPrefix(data, "grp:view:"), 10, 64)
		b.answerCB(cq.ID, "", false)
		v, kb := b.groupDetailView(ctx, gid)
		b.edit(chatID, msgID, v, kb)
	case strings.HasPrefix(data, "grp:add:"):
		gid := strings.TrimPrefix(data, "grp:add:")
		b.setWizard(uid, &WizardState{Flow: "grp_add_hwid", Step: "hwid", Data: map[string]string{"gid": gid}})
		b.answerCB(cq.ID, "", false)
		b.edit(chatID, msgID, "➕ Envoie le <b>HWID</b> à ajouter au groupe #"+gid+" :", cancelKB())
	case strings.HasPrefix(data, "grp:rm:"):
		p := strings.SplitN(data, ":", 4)
		gid, _ := strconv.ParseInt(p[2], 10, 64)
		_, _ = b.db.Exec(ctx, `DELETE FROM devs_vpn.group_members WHERE group_id=$1 AND hwid=$2`, gid, p[3])
		b.answerCB(cq.ID, "Retiré", false)
		v, kb := b.groupDetailView(ctx, gid)
		b.edit(chatID, msgID, v, kb)
	case strings.HasPrefix(data, "grp:del:"):
		gid, _ := strconv.ParseInt(strings.TrimPrefix(data, "grp:del:"), 10, 64)
		_, _ = b.db.Exec(ctx, `DELETE FROM devs_vpn.group_members WHERE group_id=$1`, gid)
		_, _ = b.db.Exec(ctx, `DELETE FROM devs_vpn.groups WHERE id=$1`, gid)
		b.answerCB(cq.ID, "Groupe supprimé", false)
		v, kb := b.groupsView(ctx)
		b.edit(chatID, msgID, v, kb)

	// ---- Devices ----
	case strings.HasPrefix(data, "dev:ban:"):
		hw := strings.TrimPrefix(data, "dev:ban:")
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.devices SET banned=true, force_kick=true WHERE hwid=$1`, hw)
		b.answerCB(cq.ID, "Banni", false)
		v, kb := b.deviceView(ctx, hw)
		b.edit(chatID, msgID, v, kb)
	case strings.HasPrefix(data, "dev:unban:"):
		hw := strings.TrimPrefix(data, "dev:unban:")
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.devices SET banned=false WHERE hwid=$1`, hw)
		b.answerCB(cq.ID, "Débanni", false)
		v, kb := b.deviceView(ctx, hw)
		b.edit(chatID, msgID, v, kb)
	case strings.HasPrefix(data, "dev:kick:"):
		hw := strings.TrimPrefix(data, "dev:kick:")
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.devices SET force_kick=true WHERE hwid=$1`, hw)
		b.answerCB(cq.ID, "Kick envoyé", false)
		v, kb := b.deviceView(ctx, hw)
		b.edit(chatID, msgID, v, kb)
	case strings.HasPrefix(data, "dev:msg:"):
		hw := strings.TrimPrefix(data, "dev:msg:")
		b.setWizard(uid, &WizardState{Flow: "edit_dev", Step: "val", Data: map[string]string{"hwid": hw, "field": "msg"}})
		b.answerCB(cq.ID, "", false)
		b.edit(chatID, msgID, "📩 Envoie le <b>message</b> pour <code>"+htmlEsc(hw)+"</code> :", cancelKB())
	case strings.HasPrefix(data, "dev:note:"):
		hw := strings.TrimPrefix(data, "dev:note:")
		b.setWizard(uid, &WizardState{Flow: "edit_dev", Step: "val", Data: map[string]string{"hwid": hw, "field": "note"}})
		b.answerCB(cq.ID, "", false)
		b.edit(chatID, msgID, "📝 Envoie la <b>note</b> pour <code>"+htmlEsc(hw)+"</code> :", cancelKB())

	// ---- Plans & Codes ----
	case data == "plan:new":
		b.setWizard(uid, &WizardState{Flow: "new_plan", Step: "line"})
		b.answerCB(cq.ID, "", false)
		b.edit(chatID, msgID, "💎 Format :\n<code>Nom | Prix | Go | Jours | orange/mtn | max_users</code>", cancelKB())
	case strings.HasPrefix(data, "plan:tog:"):
		p := strings.Split(data, ":")
		id, _ := strconv.ParseInt(p[2], 10, 64)
		en := p[3] == "true"
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.plans SET enabled=$2 WHERE id=$1`, id, en)
		b.answerCB(cq.ID, "Mis à jour", false)
		v, kb := b.plansView(ctx)
		b.edit(chatID, msgID, v, kb)
	case strings.HasPrefix(data, "plan:del:"):
		id, _ := strconv.ParseInt(strings.TrimPrefix(data, "plan:del:"), 10, 64)
		_, _ = b.db.Exec(ctx, `DELETE FROM devs_vpn.plans WHERE id=$1`, id)
		b.answerCB(cq.ID, "Supprimé", false)
		v, kb := b.plansView(ctx)
		b.edit(chatID, msgID, v, kb)
	case data == "code:new":
		b.setWizard(uid, &WizardState{Flow: "new_code", Step: "line"})
		b.answerCB(cq.ID, "", false)
		b.edit(chatID, msgID, "🎟️ Envoie : <code>MB [note]</code>\nEx : <code>500 Promo</code>", cancelKB())
	case strings.HasPrefix(data, "code:del:"):
		code := strings.TrimPrefix(data, "code:del:")
		_, _ = b.db.Exec(ctx, `DELETE FROM devs_vpn.codes WHERE code=$1`, code)
		b.answerCB(cq.ID, "Supprimé", false)
		v, kb := b.codesView(ctx)
		b.edit(chatID, msgID, v, kb)

	// ---- Resellers ----
	case data == "res:new":
		b.setWizard(uid, &WizardState{Flow: "new_res", Step: "line"})
		b.answerCB(cq.ID, "", false)
		b.edit(chatID, msgID, "🤝 Envoie :\n<code>login motdepasse credit_go vps_id [nom]</code>\nEx : <code>kevin pass123 100 2 Kevin</code>", cancelKB())
	case strings.HasPrefix(data, "res:view:"):
		id, _ := strconv.ParseInt(strings.TrimPrefix(data, "res:view:"), 10, 64)
		b.answerCB(cq.ID, "", false)
		v, kb := b.resellerDetailView(ctx, id)
		b.edit(chatID, msgID, v, kb)
	case strings.HasPrefix(data, "res:add:"):
		p := strings.Split(data, ":")
		id, _ := strconv.ParseInt(p[2], 10, 64)
		gb, _ := strconv.ParseFloat(p[3], 64)
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.resellers SET credit_gb=credit_gb+$2 WHERE id=$1`, id, gb)
		b.answerCB(cq.ID, fmt.Sprintf("+%g Go", gb), false)
		v, kb := b.resellerDetailView(ctx, id)
		b.edit(chatID, msgID, v, kb)
	case strings.HasPrefix(data, "res:editgb:"):
		id := strings.TrimPrefix(data, "res:editgb:")
		b.setWizard(uid, &WizardState{Flow: "edit_res", Step: "gb", Data: map[string]string{"id": id}})
		b.answerCB(cq.ID, "", false)
		b.edit(chatID, msgID, "✏️ Envoie le nouveau <b>solde exact en Go</b> :", cancelKB())
	case strings.HasPrefix(data, "res:editsni:"):
		id := strings.TrimPrefix(data, "res:editsni:")
		b.setWizard(uid, &WizardState{Flow: "edit_res", Step: "sni", Data: map[string]string{"id": id}})
		b.answerCB(cq.ID, "", false)
		b.edit(chatID, msgID, "🎯 Envoie : <code>SNI HOST</code> (ou <code>-</code> pour laisser vide) :", cancelKB())
	case strings.HasPrefix(data, "res:vps:"):
		id := strings.TrimPrefix(data, "res:vps:")
		b.answerCB(cq.ID, "", false)
		b.edit(chatID, msgID, "🛰️ Choisis le VPS du revendeur #"+id+" :", &tgMarkup{InlineKeyboard: [][]tgButton{
			{{Text: "VPS #1", CallbackData: "res:setvps:" + id + ":1"}, {Text: "VPS #2", CallbackData: "res:setvps:" + id + ":2"}, {Text: "VPS #3", CallbackData: "res:setvps:" + id + ":3"}},
		}})
	case strings.HasPrefix(data, "res:setvps:"):
		p := strings.Split(data, ":")
		id, _ := strconv.ParseInt(p[2], 10, 64)
		vid, _ := strconv.Atoi(p[3])
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.resellers SET vps_id=$2 WHERE id=$1`, id, vid)
		b.answerCB(cq.ID, "VPS mis à jour", false)
		v, kb := b.resellerDetailView(ctx, id)
		b.edit(chatID, msgID, v, kb)
	case strings.HasPrefix(data, "res:tog:"):
		p := strings.Split(data, ":")
		id, _ := strconv.ParseInt(p[2], 10, 64)
		en := p[3] == "1"
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.resellers SET enabled=$2 WHERE id=$1`, id, en)
		b.answerCB(cq.ID, "OK", false)
		v, kb := b.resellerDetailView(ctx, id)
		b.edit(chatID, msgID, v, kb)
	case strings.HasPrefix(data, "res:rst:"):
		id, _ := strconv.ParseInt(strings.TrimPrefix(data, "res:rst:"), 10, 64)
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.resellers SET credit_gb=GREATEST(0, credit_gb-used_gb), used_gb=0 WHERE id=$1`, id)
		b.answerCB(cq.ID, "Reset OK", false)
		v, kb := b.resellerDetailView(ctx, id)
		b.edit(chatID, msgID, v, kb)
	case strings.HasPrefix(data, "res:del:"):
		id, _ := strconv.ParseInt(strings.TrimPrefix(data, "res:del:"), 10, 64)
		_, _ = b.db.Exec(ctx, `DELETE FROM devs_vpn.resellers WHERE id=$1`, id)
		b.answerCB(cq.ID, "Supprimé", false)
		v, kb := b.resellersView(ctx)
		b.edit(chatID, msgID, v, kb)

	// ---- Admins B ----
	case data == "adm:new":
		b.setWizard(uid, &WizardState{Flow: "new_adm", Step: "line"})
		b.answerCB(cq.ID, "", false)
		b.edit(chatID, msgID, "👮 Envoie :\n<code>login motdepasse quota_go vps_id [nom]</code>\nEx : <code>marc pass123 500 1 Marc</code>", cancelKB())
	case strings.HasPrefix(data, "adm:view:"):
		id, _ := strconv.ParseInt(strings.TrimPrefix(data, "adm:view:"), 10, 64)
		b.answerCB(cq.ID, "", false)
		v, kb := b.adminDetailView(ctx, id)
		b.edit(chatID, msgID, v, kb)
	case strings.HasPrefix(data, "adm:add:"):
		p := strings.Split(data, ":")
		id, _ := strconv.ParseInt(p[2], 10, 64)
		gb, _ := strconv.ParseFloat(p[3], 64)
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.admins SET quota_gb=quota_gb+$2 WHERE id=$1`, id, gb)
		b.answerCB(cq.ID, fmt.Sprintf("+%g Go", gb), false)
		v, kb := b.adminDetailView(ctx, id)
		b.edit(chatID, msgID, v, kb)
	case strings.HasPrefix(data, "adm:rst:"):
		id, _ := strconv.ParseInt(strings.TrimPrefix(data, "adm:rst:"), 10, 64)
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.admins SET used_gb=0 WHERE id=$1`, id)
		b.answerCB(cq.ID, "Reset OK", false)
		v, kb := b.adminDetailView(ctx, id)
		b.edit(chatID, msgID, v, kb)
	case strings.HasPrefix(data, "adm:editsni:"):
		id := strings.TrimPrefix(data, "adm:editsni:")
		b.setWizard(uid, &WizardState{Flow: "edit_adm", Step: "sni", Data: map[string]string{"id": id}})
		b.answerCB(cq.ID, "", false)
		b.edit(chatID, msgID, "🎯 Envoie : <code>SNI HOST</code> :", cancelKB())
	case strings.HasPrefix(data, "adm:vps:"):
		id := strings.TrimPrefix(data, "adm:vps:")
		b.answerCB(cq.ID, "", false)
		b.edit(chatID, msgID, "🛰️ Choisis le VPS de l'admin #"+id+" :", &tgMarkup{InlineKeyboard: [][]tgButton{
			{{Text: "VPS #1", CallbackData: "adm:setvps:" + id + ":1"}, {Text: "VPS #2", CallbackData: "adm:setvps:" + id + ":2"}, {Text: "VPS #3", CallbackData: "adm:setvps:" + id + ":3"}},
		}})
	case strings.HasPrefix(data, "adm:setvps:"):
		p := strings.Split(data, ":")
		id, _ := strconv.ParseInt(p[2], 10, 64)
		vid, _ := strconv.Atoi(p[3])
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.admins SET vps_id=$2 WHERE id=$1`, id, vid)
		b.answerCB(cq.ID, "VPS OK", false)
		v, kb := b.adminDetailView(ctx, id)
		b.edit(chatID, msgID, v, kb)
	case strings.HasPrefix(data, "adm:tog:"):
		p := strings.Split(data, ":")
		id, _ := strconv.ParseInt(p[2], 10, 64)
		en := p[3] == "1"
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.admins SET enabled=$2 WHERE id=$1`, id, en)
		b.answerCB(cq.ID, "OK", false)
		v, kb := b.adminDetailView(ctx, id)
		b.edit(chatID, msgID, v, kb)
	case strings.HasPrefix(data, "adm:del:"):
		id, _ := strconv.ParseInt(strings.TrimPrefix(data, "adm:del:"), 10, 64)
		_, _ = b.db.Exec(ctx, `DELETE FROM devs_vpn.admins WHERE id=$1`, id)
		b.answerCB(cq.ID, "Supprimé", false)
		v, kb := b.adminsView(ctx)
		b.edit(chatID, msgID, v, kb)

	// ---- Servers ----
	case strings.HasPrefix(data, "srv:view:"):
		id, _ := strconv.ParseInt(strings.TrimPrefix(data, "srv:view:"), 10, 64)
		b.answerCB(cq.ID, "", false)
		v, kb := b.serverDetailView(ctx, id)
		b.edit(chatID, msgID, v, kb)
	case strings.HasPrefix(data, "srv:tog:"):
		p := strings.Split(data, ":")
		id, _ := strconv.ParseInt(p[2], 10, 64)
		en := p[3] == "true"
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.servers SET enabled=$2, rev=rev+1 WHERE id=$1`, id, en)
		b.answerCB(cq.ID, "Serveur OK", false)
		v, kb := b.serverDetailView(ctx, id)
		b.edit(chatID, msgID, v, kb)
	case strings.HasPrefix(data, "srv:fail:"):
		p := strings.Split(data, ":")
		id, _ := strconv.ParseInt(p[2], 10, 64)
		fl := p[3] == "true"
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.servers SET allow_failover=$2, rev=rev+1 WHERE id=$1`, id, fl)
		b.answerCB(cq.ID, "Failover OK", false)
		v, kb := b.serverDetailView(ctx, id)
		b.edit(chatID, msgID, v, kb)
	case strings.HasPrefix(data, "srv:edit:"):
		p := strings.Split(data, ":")
		b.setWizard(uid, &WizardState{Flow: "edit_srv", Step: "val", Data: map[string]string{"field": p[2], "id": p[3]}})
		b.answerCB(cq.ID, "", false)
		b.edit(chatID, msgID, "✏️ Envoie la nouvelle valeur pour <b>"+p[2]+"</b> du serveur #"+p[3]+" :", cancelKB())

	// ---- Pending / Ads / Versions / SNI ----
	case strings.HasPrefix(data, "ord:ok:"):
		id, _ := strconv.ParseInt(strings.TrimPrefix(data, "ord:ok:"), 10, 64)
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.orders SET status='approved', reviewed_at=to_char(now(),'YYYY-MM-DD HH24:MI:SS') WHERE id=$1`, id)
		b.answerCB(cq.ID, "Validée", false)
		v, kb := b.pendingView(ctx)
		b.edit(chatID, msgID, v, kb)
	case strings.HasPrefix(data, "ord:rej:"):
		id, _ := strconv.ParseInt(strings.TrimPrefix(data, "ord:rej:"), 10, 64)
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.orders SET status='rejected', reviewed_at=to_char(now(),'YYYY-MM-DD HH24:MI:SS') WHERE id=$1`, id)
		b.answerCB(cq.ID, "Rejetée", false)
		v, kb := b.pendingView(ctx)
		b.edit(chatID, msgID, v, kb)
	case strings.HasPrefix(data, "sup:done:"):
		id, _ := strconv.ParseInt(strings.TrimPrefix(data, "sup:done:"), 10, 64)
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.support_requests SET status='closed' WHERE id=$1`, id)
		b.answerCB(cq.ID, "Fermé", false)
		v, kb := b.pendingView(ctx)
		b.edit(chatID, msgID, v, kb)
	case strings.HasPrefix(data, "rreq:ok:"):
		id, _ := strconv.ParseInt(strings.TrimPrefix(data, "rreq:ok:"), 10, 64)
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.reseller_requests SET status='approved' WHERE id=$1`, id)
		b.answerCB(cq.ID, "Approuvée", false)
		v, kb := b.pendingView(ctx)
		b.edit(chatID, msgID, v, kb)
	case strings.HasPrefix(data, "rreq:rej:"):
		id, _ := strconv.ParseInt(strings.TrimPrefix(data, "rreq:rej:"), 10, 64)
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.reseller_requests SET status='rejected' WHERE id=$1`, id)
		b.answerCB(cq.ID, "Rejetée", false)
		v, kb := b.pendingView(ctx)
		b.edit(chatID, msgID, v, kb)
	case strings.HasPrefix(data, "ad:ok:"):
		id, _ := strconv.ParseInt(strings.TrimPrefix(data, "ad:ok:"), 10, 64)
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.ads SET status='active' WHERE id=$1`, id)
		b.answerCB(cq.ID, "Pub activée", false)
		v, kb := b.adsView(ctx)
		b.edit(chatID, msgID, v, kb)
	case strings.HasPrefix(data, "ad:rej:"):
		id, _ := strconv.ParseInt(strings.TrimPrefix(data, "ad:rej:"), 10, 64)
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.ads SET status='rejected' WHERE id=$1`, id)
		b.answerCB(cq.ID, "Pub rejetée", false)
		v, kb := b.adsView(ctx)
		b.edit(chatID, msgID, v, kb)
	case strings.HasPrefix(data, "upd:edit:"):
		plat := strings.TrimPrefix(data, "upd:edit:")
		b.setWizard(uid, &WizardState{Flow: "edit_upd", Step: "val", Data: map[string]string{"plat": plat}})
		b.answerCB(cq.ID, "", false)
		b.edit(chatID, msgID, "📱 Envoie : <code>latest | min | url | changelog</code> pour <b>"+plat+"</b> :", cancelKB())
	case strings.HasPrefix(data, "upd:force:"):
		p := strings.Split(data, ":")
		f := p[3] == "true"
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.app_updates SET force_update=$2 WHERE platform=$1`, p[2], f)
		b.answerCB(cq.ID, "Force OK", false)
		v, kb := b.versionsView(ctx)
		b.edit(chatID, msgID, v, kb)
	case data == "sni:set:sni":
		b.setWizard(uid, &WizardState{Flow: "set_sni", Step: "sni"})
		b.answerCB(cq.ID, "", false)
		b.edit(chatID, msgID, "🎯 Envoie le <b>SNI Super Admin</b> :", cancelKB())
	case data == "sni:set:host":
		b.setWizard(uid, &WizardState{Flow: "set_sni", Step: "host"})
		b.answerCB(cq.ID, "", false)
		b.edit(chatID, msgID, "🎯 Envoie le <b>Host Super Admin</b> :", cancelKB())
	case data == "sni:clear":
		_ = b.setSetting(ctx, "super_custom_sni", "")
		_ = b.setSetting(ctx, "super_custom_host", "")
		b.answerCB(cq.ID, "Réinitialisé", false)
		v, kb := b.sniView(ctx)
		b.edit(chatID, msgID, v, kb)
	default:
		b.answerCB(cq.ID, "", false)
	}
}
