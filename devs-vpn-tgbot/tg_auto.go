package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"
)

type tgGroupCached struct {
	ID    int64  `json:"id"`
	Title string `json:"title"`
	Type  string `json:"type"`
}

var tgPromoMessages = []string{
	"<b>🚀 DEVS-VPN · CONNEXION RAPIDE &amp; STABLE</b>\n<code>" + divider + "</code>\n\nProfite d'une connexion fluide pour le streaming, les téléchargements et tes apps quotidiennes.\n\n📱 Android (32 &amp; 64 bits) · 💻 Windows · 🐧 Linux · 🍓 Raspberry Pi\n\n<i>Besoin d'un forfait privé ou d'un compte revendeur ? Contacte l'admin !</i>",
	"<b>🔥 ASTUCE DEVS-VPN</b>\n<code>" + divider + "</code>\n\nPense à appuyer sur <b>Synchroniser</b> dans l'application pour recevoir tes nouvelles configs et profiter des routes de secours automatiques.\n\n⚡ Basculement multi-SNI intelligent · Protection anti-coupure.",
	"<b>💼 DEVENIR REVENDEUR DEVS-VPN</b>\n<code>" + divider + "</code>\n\nTu veux générer tes propres codes et liens NPV avec ton crédit dédié ?\n\n✅ Portail revendeur en ligne\n✅ Solde Go temps réel\n✅ Support rapide\n\n<i>Écris en privé à l'admin pour ouvrir ton accès !</i>",
	"<b>🎁 RESTE ACTIF DANS LE GROUPE !</b>\n<code>" + divider + "</code>\n\nChaque jour, un code <b>Devs-Vpn</b> à quota partagé est offert ici (nombre de places limité — premier arrivé, premier servi !).\n\n⏱️ Active les notifications du groupe pour ne rien rater !",
	"<b>🛡️ POURQUOI CHOISIR DEVS-VPN ?</b>\n<code>" + divider + "</code>\n\n• Serveurs multi-VPS équilibrés\n• Application légère avec moteur Go haute vitesse\n• Partage local Wi-Fi / port dédié sur PC\n• Mises à jour régulières\n\n<i>Bonne navigation à tous !</i>",
}

func (b *Bot) registerTGGroup(ctx context.Context, chatID int64, title, chatType string) {
	if chatID >= 0 || chatType == "private" {
		return
	}
	if strings.TrimSpace(title) == "" {
		title = fmt.Sprintf("Groupe %d", chatID)
	}
	var list []tgGroupCached
	_ = json.Unmarshal([]byte(b.getSetting(ctx, "tg_groups_cache")), &list)
	found := false
	for i := range list {
		if list[i].ID == chatID {
			if list[i].Title == title && list[i].Type == chatType {
				return
			}
			list[i].Title = title
			list[i].Type = chatType
			found = true
			break
		}
	}
	if !found {
		list = append(list, tgGroupCached{ID: chatID, Title: title, Type: chatType})
	}
	raw, _ := json.Marshal(list)
	_ = b.setSetting(ctx, "tg_groups_cache", string(raw))
}

func (b *Bot) tgTargetGroupIDs(ctx context.Context) []int64 {
	raw := b.getSetting(ctx, "tg_target_groups")
	if raw == "" {
		return nil
	}
	var out []int64
	for _, s := range strings.Split(raw, ",") {
		if id, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64); err == nil && id < 0 {
			out = append(out, id)
		}
	}
	return out
}

func (b *Bot) createTGDailySharedCode(ctx context.Context) (string, string, error) {
	gb, err := strconv.ParseFloat(strings.ReplaceAll(b.getSetting(ctx, "tg_daily_gb"), ",", "."), 64)
	if err != nil || gb <= 0 {
		gb = 5.0
	}
	hrs, err := strconv.Atoi(b.getSetting(ctx, "tg_daily_hours"))
	if err != nil || hrs <= 0 {
		hrs = 24
	}
	maxU, err := strconv.Atoi(b.getSetting(ctx, "tg_daily_max_users"))
	if err != nil || maxU <= 0 {
		maxU = 20
	}

	var srvID int64
	var srvName string
	err = b.db.QueryRow(ctx, `
		SELECT s.id, s.name
		FROM devs_vpn.servers s
		LEFT JOIN (
			SELECT server_id, count(*) AS cnt FROM devs_vpn.configs
			WHERE state='actif' AND NOT COALESCE(revoked,false)
			GROUP BY server_id
		) c ON c.server_id = s.id
		WHERE s.enabled=true AND lower(s.protocol)='vless' AND lower(COALESCE(s.carrier,''))<>'mtn'
		ORDER BY COALESCE(c.cnt,0) ASC, s.last_ok DESC, s.id ASC
		LIMIT 1
	`).Scan(&srvID, &srvName)
	if err != nil {
		return "", "", fmt.Errorf("aucun serveur actif")
	}

	code := randCode()
	exp := time.Now().UTC().Add(time.Duration(hrs) * time.Hour).Format("2006-01-02 15:04:05")
	lbl := "Promo TG " + time.Now().Format("02/01")
	var newID int64
	err = b.db.QueryRow(ctx, `
		INSERT INTO devs_vpn.configs (
			hwid, server_id, server_name, created, expires, revoked, code, gb,
			down_mbps, up_mbps, plan_name, client, code9, state, used, max_users,
			online_ts, rev, carrier, admin_id, client_uuid, quota_mode
		) VALUES (
			'', $1, $2, to_char(now(),'YYYY-MM-DD HH24:MI:SS'), $3, false, '', $4,
			0, 0, 'Promo Quotidienne TG', $5, $6, 'actif', 0, $7,
			0, 1, 'orange', 0, '', 'shared'
		) RETURNING id
	`, srvID, srvName, exp, gb, lbl, code, maxU).Scan(&newID)
	if err != nil {
		return "", "", err
	}

	durTxt := fmt.Sprintf("%dh", hrs)
	if hrs%24 == 0 {
		durTxt = fmt.Sprintf("%dj", hrs/24)
	}
	msg := fmt.Sprintf(
		"<b>🎁 CODE GRATUIT DU JOUR · DEVS-VPN</b>\n<code>%s</code>\n\n"+
			"• Quota partagé : <b>%g Go</b>\n"+
			"• Validité : <b>%s</b>\n"+
			"• Places max : <b>%d appareils</b>\n"+
			"• Serveur : <b>%s</b>\n\n"+
			"<code>%s</code>\n\n"+
			"<i>Ouvre Devs-Vpn → Importer un code et colle le code ci-dessus ! Premier arrivé, premier servi 🔥</i>",
		divider, gb, durTxt, maxU, htmlEsc(srvName), code,
	)
	b.logAudit(ctx, "tg_daily_code", fmt.Sprintf("#%d", newID), fmt.Sprintf("%gGo %s max=%d", gb, durTxt, maxU))
	return code, msg, nil
}

func (b *Bot) nextTGPromoMessage(ctx context.Context) string {
	custom := strings.TrimSpace(b.getSetting(ctx, "tg_promo_custom"))
	if custom != "" {
		return custom
	}
	idx, _ := strconv.Atoi(b.getSetting(ctx, "tg_promo_idx"))
	msg := tgPromoMessages[idx%len(tgPromoMessages)]
	_ = b.setSetting(ctx, "tg_promo_idx", strconv.Itoa((idx+1)%len(tgPromoMessages)))
	return msg
}

func (b *Bot) broadcastTGGroups(ctx context.Context, text string) int {
	ids := b.tgTargetGroupIDs(ctx)
	kb := &tgMarkup{InlineKeyboard: [][]tgButton{
		{{Text: "📥 Télécharger Devs-Vpn", URL: "https://vpn.devs-dylan.site:8443/"}},
	}}
	sent := 0
	for _, id := range ids {
		b.send(id, text, kb)
		sent++
		time.Sleep(300 * time.Millisecond)
	}
	return sent
}

func (b *Bot) tgAutoView(ctx context.Context) (string, *tgMarkup) {
	dailyOn := b.getSetting(ctx, "tg_daily_enabled") == "1"
	promoOn := b.getSetting(ctx, "tg_promo_enabled") == "1"
	gb := orDefault(b.getSetting(ctx, "tg_daily_gb"), "5")
	hrs := orDefault(b.getSetting(ctx, "tg_daily_hours"), "24")
	maxU := orDefault(b.getSetting(ctx, "tg_daily_max_users"), "20")
	hour := orDefault(b.getSetting(ctx, "tg_daily_hour"), "09:00")
	ivH := orDefault(b.getSetting(ctx, "tg_promo_interval_h"), "6")
	customPromo := b.getSetting(ctx, "tg_promo_custom")

	sel := map[string]bool{}
	for _, s := range strings.Split(b.getSetting(ctx, "tg_target_groups"), ",") {
		if s = strings.TrimSpace(s); s != "" {
			sel[s] = true
		}
	}
	var groups []tgGroupCached
	_ = json.Unmarshal([]byte(b.getSetting(ctx, "tg_groups_cache")), &groups)

	onTxt := func(v bool) string {
		if v {
			return "🟢 ON"
		}
		return "🔴 OFF"
	}
	promoMode := "Rotation auto (5 messages)"
	if customPromo != "" {
		promoMode = "Message perso"
	}

	txt := fmt.Sprintf(
		"<b>📣 AUTO-GROUPES TELEGRAM</b>\n"+
			"<code>%s</code>\n\n"+
			"• Groupes/canaux sélectionnés : <b>%d / %d</b>\n"+
			"• Code gratuit quotidien : <b>%s</b>\n"+
			"  └ <b>%s Go</b> · <b>%sh</b> · <b>%d places</b> · à <code>%s</code>\n"+
			"• Pubs &amp; animation : <b>%s</b>\n"+
			"  └ Toutes les <b>%sh</b> · <i>%s</i>\n\n"+
			"<i>Pour détecter un groupe : ajoute <b>@paneldevs_bot</b> au groupe (admin si canal) ou tape <code>/addtg -100XXXX Nom</code>.</i>",
		divider, len(sel), len(groups),
		onTxt(dailyOn), gb, hrs, atoiSafe(maxU, 20), hour,
		onTxt(promoOn), ivH, promoMode,
	)

	dBtn := tgButton{Text: "🟢 Activer Code/jour", CallbackData: "tga:daily:1"}
	if dailyOn {
		dBtn = tgButton{Text: "🔴 Couper Code/jour", CallbackData: "tga:daily:0"}
	}
	pBtn := tgButton{Text: "🟢 Activer Pubs", CallbackData: "tga:promo:1"}
	if promoOn {
		pBtn = tgButton{Text: "🔴 Couper Pubs", CallbackData: "tga:promo:0"}
	}

	kb := &tgMarkup{InlineKeyboard: [][]tgButton{
		{dBtn, pBtn},
		{
			{Text: "🎁 Envoyer code maintenant", CallbackData: "tga:send:code"},
			{Text: "📢 Envoyer pub maintenant", CallbackData: "tga:send:promo"},
		},
		{
			{Text: "👥 Choisir les groupes TG", CallbackData: "tga:groups"},
		},
		{
			{Text: "⚙️ Régler code (Go/h/max)", CallbackData: "tga:edit:code"},
			{Text: "⏰ Heure / Intervalle", CallbackData: "tga:edit:time"},
		},
		{
			{Text: "✏️ Pub personnalisée", CallbackData: "tga:edit:promo"},
			{Text: "🔁 Reset rotation pubs", CallbackData: "tga:promo:reset"},
		},
		{{Text: "🔄 Actualiser", CallbackData: "menu:tgauto"}, {Text: "🏠 Menu", CallbackData: "menu:home"}},
	}}
	return txt, kb
}

func (b *Bot) tgGroupsPickerView(ctx context.Context) (string, *tgMarkup) {
	sel := map[string]bool{}
	for _, s := range strings.Split(b.getSetting(ctx, "tg_target_groups"), ",") {
		if s = strings.TrimSpace(s); s != "" {
			sel[s] = true
		}
	}
	var groups []tgGroupCached
	_ = json.Unmarshal([]byte(b.getSetting(ctx, "tg_groups_cache")), &groups)
	if len(groups) == 0 {
		return "<b>👥 GROUPES TELEGRAM</b>\n\n<i>Aucun groupe détecté. Ajoute <b>@paneldevs_bot</b> dans ton groupe/canal ou utilise <code>/addtg -100XXXX Nom</code>.</i>", &tgMarkup{
			InlineKeyboard: [][]tgButton{{{Text: "⬅️ Retour", CallbackData: "menu:tgauto"}}},
		}
	}
	var btns [][]tgButton
	for i, g := range groups {
		if i >= 20 {
			break
		}
		ic := "⬜"
		if sel[strconv.FormatInt(g.ID, 10)] {
			ic = "✅"
		}
		btns = append(btns, []tgButton{
			{Text: fmt.Sprintf("%s %s", ic, shortStr(g.Title, 28)), CallbackData: fmt.Sprintf("tga:gtog:%d", i)},
		})
	}
	btns = append(btns, []tgButton{{Text: "⬅️ Retour Auto-Groupes TG", CallbackData: "menu:tgauto"}})
	return "<b>👥 SÉLECTIONNE TES GROUPES / CANAUX TELEGRAM</b>\n<code>" + divider + "</code>\n\n<i>Clique pour activer / désactiver :</i>", &tgMarkup{InlineKeyboard: btns}
}

func (b *Bot) startTGGroupScheduler(baseCtx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		ctx, cancel := context.WithTimeout(baseCtx, 25*time.Second)
		now := time.Now()
		today := now.Format("2006-01-02")

		if b.getSetting(ctx, "tg_daily_enabled") == "1" && len(b.tgTargetGroupIDs(ctx)) > 0 {
			hourStr := orDefault(b.getSetting(ctx, "tg_daily_hour"), "09:00")
			if now.Format("15:04") >= hourStr && b.getSetting(ctx, "tg_daily_last_day") != today {
				_ = b.setSetting(ctx, "tg_daily_last_day", today)
				if _, msg, err := b.createTGDailySharedCode(ctx); err == nil {
					n := b.broadcastTGGroups(ctx, msg)
					log.Printf("[tg daily code] sent to %d group(s)", n)
				}
			}
		}

		if b.getSetting(ctx, "tg_promo_enabled") == "1" && len(b.tgTargetGroupIDs(ctx)) > 0 {
			ivH := atoiSafe(b.getSetting(ctx, "tg_promo_interval_h"), 6)
			lastTs, _ := strconv.ParseInt(b.getSetting(ctx, "tg_promo_last_ts"), 10, 64)
			if now.Unix()-lastTs >= int64(ivH)*3600 {
				_ = b.setSetting(ctx, "tg_promo_last_ts", strconv.FormatInt(now.Unix(), 10))
				n := b.broadcastTGGroups(ctx, b.nextTGPromoMessage(ctx))
				log.Printf("[tg scheduled promo] sent to %d group(s)", n)
			}
		}
		cancel()
	}
}
