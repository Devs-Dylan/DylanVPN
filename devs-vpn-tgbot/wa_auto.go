package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

type waGroupCached struct {
	JID  string `json:"jid"`
	Name string `json:"name"`
	Size int    `json:"size"`
}

func (b *Bot) waAutoView(ctx context.Context) (string, *tgMarkup) {
	dailyOn := b.getSetting(ctx, "wa_daily_enabled") == "1"
	promoOn := b.getSetting(ctx, "wa_promo_enabled") == "1"
	gb := orDefault(b.getSetting(ctx, "wa_daily_gb"), "5")
	hrs := orDefault(b.getSetting(ctx, "wa_daily_hours"), "24")
	maxU := orDefault(b.getSetting(ctx, "wa_daily_max_users"), "20")
	hour := orDefault(b.getSetting(ctx, "wa_daily_hour"), "09:00")
	ivH := orDefault(b.getSetting(ctx, "wa_promo_interval_h"), "6")
	customPromo := b.getSetting(ctx, "wa_promo_custom")

	selectedRaw := b.getSetting(ctx, "wa_target_groups")
	selected := map[string]bool{}
	for _, s := range strings.Split(selectedRaw, ",") {
		if s = strings.TrimSpace(s); s != "" {
			selected[s] = true
		}
	}

	var groups []waGroupCached
	_ = json.Unmarshal([]byte(b.getSetting(ctx, "wa_groups_cache")), &groups)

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
		"<b>📢 AUTO-GROUPES WHATSAPP</b>\n"+
			"<code>%s</code>\n\n"+
			"• Groupes sélectionnés : <b>%d / %d</b>\n"+
			"• Code gratuit quotidien : <b>%s</b>\n"+
			"  └ <b>%s Go</b> · <b>%sh</b> · <b>%d places</b> · à <code>%s</code>\n"+
			"• Pubs & animation groupe : <b>%s</b>\n"+
			"  └ Toutes les <b>%sh</b> · <i>%s</i>\n\n"+
			"<i>Les envois passent automatiquement par ton bot WhatsApp connecté (&lt;20s pour les déclenchements manuels).</i>",
		divider, len(selected), len(groups),
		onTxt(dailyOn), gb, hrs, atoiSafe(maxU, 20), hour,
		onTxt(promoOn), ivH, promoMode,
	)

	dBtn := tgButton{Text: "🟢 Activer Code/jour", CallbackData: "wa:daily:1"}
	if dailyOn {
		dBtn = tgButton{Text: "🔴 Couper Code/jour", CallbackData: "wa:daily:0"}
	}
	pBtn := tgButton{Text: "🟢 Activer Pubs", CallbackData: "wa:promo:1"}
	if promoOn {
		pBtn = tgButton{Text: "🔴 Couper Pubs", CallbackData: "wa:promo:0"}
	}

	kb := &tgMarkup{InlineKeyboard: [][]tgButton{
		{dBtn, pBtn},
		{
			{Text: "🎁 Envoyer code maintenant", CallbackData: "wa:send:code"},
			{Text: "📢 Envoyer pub maintenant", CallbackData: "wa:send:promo"},
		},
		{
			{Text: "👥 Choisir les groupes", CallbackData: "wa:groups"},
			{Text: "🔄 Synchro groupes", CallbackData: "wa:send:sync"},
		},
		{
			{Text: "⚙️ Régler code (Go/h/max)", CallbackData: "wa:edit:code"},
			{Text: "⏰ Heure / Intervalle", CallbackData: "wa:edit:time"},
		},
		{
			{Text: "✏️ Pub personnalisée", CallbackData: "wa:edit:promo"},
			{Text: "🔁 Reset rotation pubs", CallbackData: "wa:promo:reset"},
		},
		{{Text: "🔄 Actualiser", CallbackData: "menu:waauto"}, {Text: "🏠 Menu", CallbackData: "menu:home"}},
	}}
	return txt, kb
}

func (b *Bot) waGroupsPickerView(ctx context.Context) (string, *tgMarkup) {
	selected := map[string]bool{}
	for _, s := range strings.Split(b.getSetting(ctx, "wa_target_groups"), ",") {
		if s = strings.TrimSpace(s); s != "" {
			selected[s] = true
		}
	}
	var groups []waGroupCached
	_ = json.Unmarshal([]byte(b.getSetting(ctx, "wa_groups_cache")), &groups)
	var btns [][]tgButton
	if len(groups) == 0 {
		return "<b>👥 GROUPES WHATSAPP</b>\n\n<i>Aucun groupe encore synchronisé. Clique sur « Synchro groupes » et patiente 20 secondes.</i>", &tgMarkup{
			InlineKeyboard: [][]tgButton{
				{{Text: "🔄 Synchro groupes", CallbackData: "wa:send:sync"}},
				{{Text: "⬅️ Retour", CallbackData: "menu:waauto"}},
			},
		}
	}
	for i, g := range groups {
		if i >= 20 {
			break
		}
		ic := "⬜"
		if selected[g.JID] {
			ic = "✅"
		}
		btns = append(btns, []tgButton{
			{Text: fmt.Sprintf("%s %s (%d)", ic, shortStr(g.Name, 26), g.Size), CallbackData: fmt.Sprintf("wa:gtog:%d", i)},
		})
	}
	btns = append(btns, []tgButton{{Text: "⬅️ Retour Auto-Groupes", CallbackData: "menu:waauto"}})
	return "<b>👥 SÉLECTIONNE TES GROUPES WHATSAPP</b>\n<code>" + divider + "</code>\n\n<i>Clique sur un groupe pour l'activer / désactiver :</i>", &tgMarkup{InlineKeyboard: btns}
}

func orDefault(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return strings.TrimSpace(v)
}

func atoiSafe(s string, def int) int {
	v, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || v <= 0 {
		return def
	}
	return v
}
