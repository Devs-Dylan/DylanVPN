package main

import (
	"context"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

// ---------- Formatting helpers ----------

func fmtBytes(n int64) string {
	if n >= 1073741824 {
		return fmt.Sprintf("%.2f Go", float64(n)/1073741824.0)
	}
	if n >= 1048576 {
		return fmt.Sprintf("%.1f Mo", float64(n)/1048576.0)
	}
	if n >= 1024 {
		return fmt.Sprintf("%.0f Ko", float64(n)/1024.0)
	}
	return fmt.Sprintf("%d o", n)
}

func htmlEsc(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "—"
	}
	return s
}

func shortStr(s string, max int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) <= max {
		return string(r)
	}
	return string(r[:max-1]) + "…"
}

func progressBar(pct float64, width int) string {
	if math.IsNaN(pct) || math.IsInf(pct, 0) || pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	filled := int(math.Round((pct / 100.0) * float64(width)))
	if filled > width {
		filled = width
	}
	return strings.Repeat("█", filled) + strings.Repeat("░", width-filled)
}

func carrierBadge(c string) string {
	switch strings.ToLower(strings.TrimSpace(c)) {
	case "mtn":
		return "🟡 MTN"
	case "orange":
		return "🟠 Orange"
	default:
		if c == "" {
			return "⚪ —"
		}
		return "🔵 " + htmlEsc(c)
	}
}

func ageStr(ts int64) string {
	if ts <= 0 {
		return "jamais"
	}
	age := time.Now().Unix() - ts
	if age < 0 {
		age = 0
	}
	if age < 60 {
		return fmt.Sprintf("%ds", age)
	}
	if age < 3600 {
		return fmt.Sprintf("%dm%ds", age/60, age%60)
	}
	if age < 86400 {
		return fmt.Sprintf("%dh%dm", age/3600, (age%3600)/60)
	}
	return fmt.Sprintf("%dj", age/86400)
}

// parseDurationInput accepts "30", "30j", "30d", "12h", "45m", "0" (illimité) -> returns total seconds (0 = illimité) and label
func parseDurationInput(raw string) (int64, string, bool) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" || s == "0" || s == "illimite" || s == "illimité" || s == "inf" {
		return 0, "Illimitée", true
	}
	mult := int64(86400)
	unit := "j"
	if strings.HasSuffix(s, "min") {
		mult = 60
		unit = "m"
		s = strings.TrimSuffix(s, "min")
	} else if strings.HasSuffix(s, "m") {
		mult = 60
		unit = "m"
		s = strings.TrimSuffix(s, "m")
	} else if strings.HasSuffix(s, "h") {
		mult = 3600
		unit = "h"
		s = strings.TrimSuffix(s, "h")
	} else if strings.HasSuffix(s, "j") || strings.HasSuffix(s, "d") {
		s = s[:len(s)-1]
	}
	val, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if err != nil || val < 0 {
		return 0, "", false
	}
	if val == 0 {
		return 0, "Illimitée", true
	}
	return val * mult, fmt.Sprintf("%d%s", val, unit), true
}

// ---------- Menus ----------

func mainMenu() *tgMarkup {
	return &tgMarkup{
		InlineKeyboard: [][]tgButton{
			{
				{Text: "➕ NOUVELLE CONFIG (COMPLET)", CallbackData: "wiz:start"},
			},
			{
				{Text: "📊 Statut", CallbackData: "menu:status"},
				{Text: "📈 Trafic 7j", CallbackData: "menu:stats"},
				{Text: "🟢 Live", CallbackData: "menu:online"},
			},
			{
				{Text: "📦 Configs", CallbackData: "menu:configs:0"},
				{Text: "👥 Groupes", CallbackData: "menu:groups"},
				{Text: "🏆 Top 10", CallbackData: "menu:top"},
			},
			{
				{Text: "💎 Forfaits", CallbackData: "menu:plans"},
				{Text: "🎟️ Codes MB", CallbackData: "menu:codes"},
				{Text: "📢 Pubs", CallbackData: "menu:ads"},
			},
			{
				{Text: "🤝 Revendeurs", CallbackData: "menu:resellers"},
				{Text: "👮 Admins B", CallbackData: "menu:admins"},
				{Text: "🌐 Serveurs", CallbackData: "menu:servers"},
			},
			{
				{Text: "🧾 En attente", CallbackData: "menu:pending"},
				{Text: "⚙️ Outils & Param.", CallbackData: "menu:tools"},
			},
			{
				{Text: "🚨 URGENCE / MAINTENANCE", CallbackData: "menu:emergency"},
			},
			{
				{Text: "📢 AUTO-GROUPES WHATSAPP", CallbackData: "menu:waauto"},
			},
			{
				{Text: "📣 AUTO-GROUPES TELEGRAM", CallbackData: "menu:tgauto"},
			},
			{
				{Text: "🖥️ Ouvrir le Panel Web", URL: "https://panel.devs-dylan.site"},
			},
		},
	}
}

func backHomeKB(refreshCB string) *tgMarkup {
	if refreshCB != "" {
		return &tgMarkup{InlineKeyboard: [][]tgButton{
			{{Text: "🔄 Actualiser", CallbackData: refreshCB}, {Text: "🏠 Menu", CallbackData: "menu:home"}},
		}}
	}
	return &tgMarkup{InlineKeyboard: [][]tgButton{
		{{Text: "🏠 Retour au menu", CallbackData: "menu:home"}},
	}}
}

func cancelKB() *tgMarkup {
	return &tgMarkup{InlineKeyboard: [][]tgButton{
		{{Text: "❌ Annuler", CallbackData: "wiz:cancel"}},
	}}
}

// ---------- Core Dashboard Views ----------

func (b *Bot) homeText(ctx context.Context) string {
	now := time.Now().Unix()
	var online5m, actives, groups, pendingOrders, pendingSup, pendingRes, pendingAds int64
	_ = b.db.QueryRow(ctx, `SELECT count(*) FROM devs_vpn.config_online WHERE online_ts > $1`, now-300).Scan(&online5m)
	_ = b.db.QueryRow(ctx, `SELECT count(*) FROM devs_vpn.configs WHERE state='actif' AND NOT COALESCE(revoked,false)`).Scan(&actives)
	_ = b.db.QueryRow(ctx, `SELECT count(*) FROM devs_vpn.groups`).Scan(&groups)
	_ = b.db.QueryRow(ctx, `SELECT count(*) FROM devs_vpn.orders WHERE lower(COALESCE(status,'pending')) IN ('pending','en_attente')`).Scan(&pendingOrders)
	_ = b.db.QueryRow(ctx, `SELECT count(*) FROM devs_vpn.support_requests WHERE lower(COALESCE(status,'pending')) IN ('pending','open','en_attente')`).Scan(&pendingSup)
	_ = b.db.QueryRow(ctx, `SELECT count(*) FROM devs_vpn.reseller_requests WHERE lower(COALESCE(status,'pending')) IN ('pending','en_attente')`).Scan(&pendingRes)
	_ = b.db.QueryRow(ctx, `SELECT count(*) FROM devs_vpn.ads WHERE lower(COALESCE(status,'pending')) IN ('pending','en_attente')`).Scan(&pendingAds)
	pending := pendingOrders + pendingSup + pendingRes + pendingAds

	alertTag := "🔔 ON"
	if !b.alertsEnabled(ctx) {
		alertTag = "🔕 OFF"
	}

	return fmt.Sprintf(
		"<b>%s</b>\n"+
			"<code>%s</code>\n\n"+
			"🟢 <b>%d</b> en ligne · 📦 <b>%d</b> configs actives · 👥 <b>%d</b> groupes\n"+
			"🧾 <b>%d</b> en attente · Alertes : <b>%s</b>\n\n"+
			"<i>Tout le panel web est accessible ici : création avancée, édition, groupes, forfaits, revendeurs, admins, serveurs, pubs et appareils.</i>",
		botTitle, divider, online5m, actives, groups, pending, alertTag,
	)
}

func (b *Bot) statusText(ctx context.Context) string {
	now := time.Now().Unix()
	var total, npv, appC, actives, paused, expired, revoked, online5m, online1h, devs int64
	_ = b.db.QueryRow(ctx, `
		SELECT count(*),
		       count(*) FILTER (WHERE COALESCE(client_uuid,'') <> ''),
		       count(*) FILTER (WHERE COALESCE(client_uuid,'') = ''),
		       count(*) FILTER (WHERE state='actif' AND NOT COALESCE(revoked,false)),
		       count(*) FILTER (WHERE state='pause'),
		       count(*) FILTER (WHERE state='expire'),
		       count(*) FILTER (WHERE COALESCE(revoked,false) OR state='revoque')
		FROM devs_vpn.configs
	`).Scan(&total, &npv, &appC, &actives, &paused, &expired, &revoked)
	_ = b.db.QueryRow(ctx, `SELECT count(*) FROM devs_vpn.config_online WHERE online_ts > $1`, now-300).Scan(&online5m)
	_ = b.db.QueryRow(ctx, `SELECT count(*) FROM devs_vpn.config_online WHERE online_ts > $1`, now-3600).Scan(&online1h)
	_ = b.db.QueryRow(ctx, `SELECT count(*) FROM devs_vpn.devices`).Scan(&devs)

	today := time.Now().UTC().Format("2006-01-02")
	weekAgo := time.Now().UTC().AddDate(0, 0, -6).Format("2006-01-02")
	var trafToday, traf7d int64
	_ = b.db.QueryRow(ctx, `SELECT COALESCE(SUM(bytes_used),0) FROM devs_vpn.traffic_logs WHERE day=$1`, today).Scan(&trafToday)
	_ = b.db.QueryRow(ctx, `SELECT COALESCE(SUM(bytes_used),0) FROM devs_vpn.traffic_logs WHERE day >= $1`, weekAgo).Scan(&traf7d)

	var srvOn, srvTotal int64
	_ = b.db.QueryRow(ctx, `SELECT count(*) FILTER (WHERE enabled), count(*) FROM devs_vpn.servers`).Scan(&srvOn, &srvTotal)

	syncLine := func(key, label string) string {
		val := b.getSetting(ctx, key)
		ts, _ := strconv.ParseInt(val, 10, 64)
		if ts <= 0 {
			return fmt.Sprintf("  • %s : ⚪ <i>aucune synchro</i>", label)
		}
		age := now - ts
		icon := "🟢"
		if age > 180 {
			icon = "🟠"
		}
		if age > 600 {
			icon = "🔴"
		}
		return fmt.Sprintf("  %s <b>%s</b> — il y a <code>%s</code>", icon, label, ageStr(ts))
	}

	return fmt.Sprintf(
		"<b>📊 STATUT LIVE · DEVS-VPN</b>\n"+
			"<code>%s</code>\n\n"+
			"<b>👥 Activité</b>\n"+
			"  🟢 En ligne (5m) : <b>%d</b> <i>(1h : %d)</i> · Appareils : <b>%d</b>\n"+
			"  🌐 Serveurs actifs : <b>%d / %d</b>\n\n"+
			"<b>📦 Configs (%d total)</b>\n"+
			"  • Actives : <b>%d</b>  |  App : <b>%d</b>  |  NPV : <b>%d</b>\n"+
			"  • Pause : <b>%d</b>  |  Expirées : <b>%d</b>  |  Révoquées : <b>%d</b>\n\n"+
			"<b>📈 Trafic réseau (UTC)</b>\n"+
			"  • Aujourd'hui : <b>%s</b>\n"+
			"  • 7 derniers jours : <b>%s</b>\n\n"+
			"<b>🛰️ Synchronisation des nœuds</b>\n%s\n%s\n%s\n\n"+
			"<i>%s</i>",
		divider, online5m, online1h, devs, srvOn, srvTotal,
		total, actives, appC, npv, paused, expired, revoked,
		fmtBytes(trafToday), fmtBytes(traf7d),
		syncLine("vps_last_sync_ts", "VPS #1"),
		syncLine("vps_last_sync_ts_2", "VPS #2"),
		syncLine("vps_last_sync_ts_3", "VPS #3"),
		time.Now().Format("15:04:05"),
	)
}

func (b *Bot) statsText(ctx context.Context) string {
	rows, err := b.db.Query(ctx, `
		SELECT day, COALESCE(SUM(bytes_used),0)
		FROM devs_vpn.traffic_logs
		WHERE day >= $1
		GROUP BY day ORDER BY day ASC
	`, time.Now().UTC().AddDate(0, 0, -6).Format("2006-01-02"))
	if err != nil {
		return "❌ Erreur DB : " + htmlEsc(err.Error())
	}
	defer rows.Close()

	type dayRow struct {
		day   string
		bytes int64
	}
	var list []dayRow
	var maxB, totalB int64
	for rows.Next() {
		var r dayRow
		if rows.Scan(&r.day, &r.bytes) == nil {
			list = append(list, r)
			if r.bytes > maxB {
				maxB = r.bytes
			}
			totalB += r.bytes
		}
	}
	var sb strings.Builder
	sb.WriteString("<b>📈 TRAFIC DES 7 DERNIERS JOURS</b>\n<code>" + divider + "</code>\n\n")
	if len(list) == 0 {
		sb.WriteString("<i>Aucune donnée.</i>\n")
	} else {
		for _, r := range list {
			pct := 0.0
			if maxB > 0 {
				pct = float64(r.bytes) * 100.0 / float64(maxB)
			}
			sd := r.day
			if len(sd) == 10 {
				sd = sd[5:]
			}
			sb.WriteString(fmt.Sprintf("<code>%s</code> <code>%s</code> <b>%s</b>\n", sd, progressBar(pct, 10), fmtBytes(r.bytes)))
		}
		sb.WriteString(fmt.Sprintf("\nTotal 7j : <b>%s</b>\n", fmtBytes(totalB)))
	}
	sb.WriteString("\n<b>📡 Par opérateur</b>\n")
	cRows, err := b.db.Query(ctx, `SELECT COALESCE(NULLIF(lower(carrier),''),'autre'), count(*), COALESCE(SUM(used),0) FROM devs_vpn.configs GROUP BY 1 ORDER BY 3 DESC`)
	if err == nil {
		defer cRows.Close()
		for cRows.Next() {
			var car string
			var cnt, used int64
			if cRows.Scan(&car, &cnt, &used) == nil {
				sb.WriteString(fmt.Sprintf("  %s : <b>%d</b> · <b>%s</b>\n", carrierBadge(car), cnt, fmtBytes(used)))
			}
		}
	}
	sb.WriteString("\n<b>🖥️ Par VPS</b>\n")
	vRows, err := b.db.Query(ctx, `
		SELECT COALESCE(s.vps_id, 0), count(c.id), COALESCE(SUM(c.used),0)
		FROM devs_vpn.configs c LEFT JOIN devs_vpn.servers s ON s.id = c.server_id
		GROUP BY 1 ORDER BY 1
	`)
	if err == nil {
		defer vRows.Close()
		for vRows.Next() {
			var vid, cnt, used int64
			if vRows.Scan(&vid, &cnt, &used) == nil {
				lbl := fmt.Sprintf("VPS #%d", vid)
				if vid == 0 {
					lbl = "Autre"
				}
				sb.WriteString(fmt.Sprintf("  • <b>%s</b> : %d · <b>%s</b>\n", lbl, cnt, fmtBytes(used)))
			}
		}
	}
	return sb.String()
}

func (b *Bot) activeText(ctx context.Context) string {
	rows, err := b.db.Query(ctx, `
		SELECT id, COALESCE(server_name,'—'), COALESCE(NULLIF(client,''), plan_name, '—'),
		       COALESCE(carrier,''), COALESCE(used,0), COALESCE(gb,0), COALESCE(online_ts,0)
		FROM devs_vpn.configs
		WHERE state='actif' AND NOT COALESCE(revoked,false) AND online_ts > 0
		ORDER BY online_ts DESC LIMIT 10
	`)
	if err != nil {
		return "❌ Erreur DB : " + htmlEsc(err.Error())
	}
	defer rows.Close()
	var sb strings.Builder
	sb.WriteString("<b>⚡ 10 DERNIÈRES CONFIGS ACTIVES</b>\n<code>" + divider + "</code>\n\n")
	n := 0
	for rows.Next() {
		var id, used, ots int64
		var gb float64
		var srv, cli, car string
		if rows.Scan(&id, &srv, &cli, &car, &used, &gb, &ots) != nil {
			continue
		}
		n++
		pct := 0.0
		if gb > 0 {
			pct = (float64(used) / (gb * 1073741824.0)) * 100.0
		}
		sb.WriteString(fmt.Sprintf("<code>#%d</code> <b>%s</b> · %s\n  <code>%s</code> %s / %g Go · <i>%s</i>\n  <i>%s</i>\n\n",
			id, htmlEsc(cli), carrierBadge(car), progressBar(pct, 8), fmtBytes(used), gb, ageStr(ots), htmlEsc(srv)))
	}
	if n == 0 {
		sb.WriteString("<i>Aucune config active.</i>")
	}
	return sb.String()
}

func (b *Bot) onlineText(ctx context.Context) string {
	now := time.Now().Unix()
	rows, err := b.db.Query(ctx, `
		SELECT o.config_id, COALESCE(c.client,'—'), COALESCE(o.hwid,''), COALESCE(o.model,''),
		       COALESCE(o.ip,''), COALESCE(o.country,''), COALESCE(o.city,''), o.online_ts
		FROM devs_vpn.config_online o LEFT JOIN devs_vpn.configs c ON c.id = o.config_id
		WHERE o.online_ts > $1 ORDER BY o.online_ts DESC LIMIT 15
	`, now-1800)
	if err != nil {
		return "❌ Erreur DB : " + htmlEsc(err.Error())
	}
	defer rows.Close()
	var sb strings.Builder
	sb.WriteString("<b>🟢 EN LIGNE (30 min)</b>\n<code>" + divider + "</code>\n\n")
	n := 0
	for rows.Next() {
		var cid, ots int64
		var cli, hw, mod, ip, country, city string
		if rows.Scan(&cid, &cli, &hw, &mod, &ip, &country, &city, &ots) != nil {
			continue
		}
		n++
		loc := strings.TrimSpace(strings.Trim(city+", "+country, ", "))
		if loc == "" {
			loc = "—"
		}
		sb.WriteString(fmt.Sprintf("• <code>#%d</code> <b>%s</b> <i>(%s)</i>\n  📱 %s · <code>%s</code>\n  🌍 %s · <code>%s</code>\n\n",
			cid, htmlEsc(cli), ageStr(ots), htmlEsc(orDash(mod)), htmlEsc(shortStr(hw, 16)), htmlEsc(loc), htmlEsc(orDash(ip))))
	}
	if n == 0 {
		sb.WriteString("<i>Aucun appareil en ligne récemment.</i>")
	}
	return sb.String()
}

func (b *Bot) topText(ctx context.Context) string {
	rows, err := b.db.Query(ctx, `
		SELECT id, COALESCE(NULLIF(client,''), plan_name, '—'), COALESCE(server_name,'—'),
		       COALESCE(used,0), COALESCE(gb,0), COALESCE(state,'')
		FROM devs_vpn.configs WHERE COALESCE(used,0) > 0 ORDER BY used DESC LIMIT 10
	`)
	if err != nil {
		return "❌ Erreur DB : " + htmlEsc(err.Error())
	}
	defer rows.Close()
	var sb strings.Builder
	sb.WriteString("<b>🏆 TOP 10 CONSOMMATION</b>\n<code>" + divider + "</code>\n\n")
	medals := []string{"🥇", "🥈", "🥉", "4️⃣", "5️⃣", "6️⃣", "7️⃣", "8️⃣", "9️⃣", "🔟"}
	n := 0
	for rows.Next() {
		var id, used int64
		var gb float64
		var cli, srv, st string
		if rows.Scan(&id, &cli, &srv, &used, &gb, &st) != nil {
			continue
		}
		m := "•"
		if n < len(medals) {
			m = medals[n]
		}
		n++
		sb.WriteString(fmt.Sprintf("%s <code>#%d</code> <b>%s</b> — <b>%s</b> / %g Go\n    <i>%s · %s</i>\n",
			m, id, htmlEsc(cli), fmtBytes(used), gb, htmlEsc(srv), htmlEsc(st)))
	}
	if n == 0 {
		sb.WriteString("<i>Aucune consommation.</i>")
	}
	return sb.String()
}

func (b *Bot) auditText(ctx context.Context) string {
	rows, err := b.db.Query(ctx, `
		SELECT COALESCE(action,''), COALESCE(target,''), COALESCE(detail,''), COALESCE(created,'')
		FROM devs_vpn.audit_logs ORDER BY id DESC LIMIT 12
	`)
	if err != nil {
		return "❌ Erreur DB : " + htmlEsc(err.Error())
	}
	defer rows.Close()
	var sb strings.Builder
	sb.WriteString("<b>📜 JOURNAL D'AUDIT</b>\n<code>" + divider + "</code>\n\n")
	n := 0
	for rows.Next() {
		var act, tgt, det, cr string
		if rows.Scan(&act, &tgt, &det, &cr) != nil {
			continue
		}
		n++
		sb.WriteString(fmt.Sprintf("• <code>%s</code> <b>%s</b> → <code>%s</code>\n  <i>%s</i>\n",
			htmlEsc(shortStr(cr, 19)), htmlEsc(act), htmlEsc(tgt), htmlEsc(shortStr(det, 80))))
	}
	if n == 0 {
		sb.WriteString("<i>Aucune entrée.</i>")
	}
	return sb.String()
}
