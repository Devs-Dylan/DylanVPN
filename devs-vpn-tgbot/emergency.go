package main

import (
	"context"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

func systemctlIsActive(unit string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "systemctl", "is-active", unit).Output()
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(out)) == "active"
}

func systemctlAction(unit, action string) error {
	allowedUnits := map[string]bool{
		"devsvpn-panel-web": true,
		"devsvpn-panel-go":  true,
		"xray-relay":        true,
		"caddy":             true,
	}
	if !allowedUnits[unit] {
		return fmt.Errorf("service non autorisé : %s", unit)
	}
	if action != "start" && action != "stop" && action != "restart" {
		return fmt.Errorf("action invalide : %s", action)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "systemctl", action, unit).Run()
}

func (b *Bot) isNPVGlobalBlocked(ctx context.Context) bool {
	for _, k := range []string{"npv_global_blocked", "npv_global_blocked_2", "npv_global_blocked_3"} {
		if b.getSetting(ctx, k) == "1" {
			return true
		}
	}
	return false
}

func (b *Bot) setNPVGlobalBlocked(ctx context.Context, blocked bool) {
	v := "0"
	if blocked {
		v = "1"
	}
	for _, k := range []string{"npv_global_blocked", "npv_global_blocked_2", "npv_global_blocked_3"} {
		_ = b.setSetting(ctx, k, v)
	}
	// Bump server rev so Xray sync nodes react immediately (< 12s)
	_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.servers SET rev = rev + 1`)
}

func (b *Bot) pauseAllConfigs(ctx context.Context) int {
	rows, err := b.db.Query(ctx, `SELECT id FROM devs_vpn.configs WHERE state='actif' AND NOT COALESCE(revoked,false)`)
	if err != nil {
		return 0
	}
	var ids []string
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			ids = append(ids, strconv.FormatInt(id, 10))
		}
	}
	rows.Close()
	if len(ids) == 0 {
		return 0
	}
	// Merge with any previously saved IDs so repeated calls don't lose the original list
	existing := b.getSetting(ctx, "emergency_paused_ids")
	if existing != "" {
		seen := map[string]bool{}
		for _, s := range strings.Split(existing, ",") {
			if s != "" {
				seen[s] = true
			}
		}
		for _, s := range ids {
			seen[s] = true
		}
		merged := make([]string, 0, len(seen))
		for s := range seen {
			merged = append(merged, s)
		}
		_ = b.setSetting(ctx, "emergency_paused_ids", strings.Join(merged, ","))
	} else {
		_ = b.setSetting(ctx, "emergency_paused_ids", strings.Join(ids, ","))
	}
	_, _ = b.db.Exec(ctx, `
		UPDATE devs_vpn.configs
		SET state='pause', online_ts=0, rev=rev+1
		WHERE state='actif' AND NOT COALESCE(revoked,false)
	`)
	return len(ids)
}

func (b *Bot) resumeAllConfigs(ctx context.Context) int {
	raw := b.getSetting(ctx, "emergency_paused_ids")
	if raw == "" {
		return 0
	}
	var ids []int64
	for _, s := range strings.Split(raw, ",") {
		if id, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64); err == nil && id > 0 {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return 0
	}
	tag, _ := b.db.Exec(ctx, `
		UPDATE devs_vpn.configs
		SET state='actif', rev=rev+1
		WHERE id = ANY($1) AND state='pause' AND NOT COALESCE(revoked,false)
	`, ids)
	_ = b.setSetting(ctx, "emergency_paused_ids", "")
	return int(tag.RowsAffected())
}

func (b *Bot) disableAllServers(ctx context.Context) int {
	rows, err := b.db.Query(ctx, `SELECT id FROM devs_vpn.servers WHERE enabled=true`)
	if err != nil {
		return 0
	}
	var ids []string
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			ids = append(ids, strconv.FormatInt(id, 10))
		}
	}
	rows.Close()
	if len(ids) == 0 {
		return 0
	}
	_ = b.setSetting(ctx, "emergency_disabled_srvs", strings.Join(ids, ","))
	_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.servers SET enabled=false, rev=rev+1 WHERE enabled=true`)
	return len(ids)
}

func (b *Bot) restoreAllServers(ctx context.Context) int {
	raw := b.getSetting(ctx, "emergency_disabled_srvs")
	if raw == "" {
		return 0
	}
	var ids []int64
	for _, s := range strings.Split(raw, ",") {
		if id, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64); err == nil && id > 0 {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return 0
	}
	tag, _ := b.db.Exec(ctx, `UPDATE devs_vpn.servers SET enabled=true, rev=rev+1 WHERE id = ANY($1)`, ids)
	_ = b.setSetting(ctx, "emergency_disabled_srvs", "")
	return int(tag.RowsAffected())
}

func (b *Bot) emergencyView(ctx context.Context) (string, *tgMarkup) {
	webOn := systemctlIsActive("devsvpn-panel-web")
	goOn := systemctlIsActive("devsvpn-panel-go")
	xrayOn := systemctlIsActive("xray-relay")
	caddyOn := systemctlIsActive("caddy")
	npvBlk := b.isNPVGlobalBlocked(ctx)

	var activeCfg, pausedCfg, activeSrv, totalSrv int64
	_ = b.db.QueryRow(ctx, `SELECT count(*) FILTER (WHERE state='actif' AND NOT COALESCE(revoked,false)), count(*) FILTER (WHERE state='pause') FROM devs_vpn.configs`).Scan(&activeCfg, &pausedCfg)
	_ = b.db.QueryRow(ctx, `SELECT count(*) FILTER (WHERE enabled), count(*) FROM devs_vpn.servers`).Scan(&activeSrv, &totalSrv)

	st := func(on bool) string {
		if on {
			return "🟢 OUVERT"
		}
		return "🔴 FERMÉ"
	}
	npvSt := "🟢 AUTORISÉS"
	if npvBlk {
		npvSt = "🔴 BLOQUÉS"
	}

	txt := fmt.Sprintf(
		"<b>🚨 URGENCE & MAINTENANCE</b>\n"+
			"<code>%s</code>\n\n"+
			"<b>Services VPS #2 :</b>\n"+
			"  • Panel Web : <b>%s</b>\n"+
			"  • API Clients (Go) : <b>%s</b>\n"+
			"  • Tunnel Xray Relay : <b>%s</b>\n"+
			"  • Proxy HTTPS (Caddy) : <b>%s</b>\n"+
			"  • Bot Telegram : <b>🟢 TOUJOURS ACTIF</b>\n\n"+
			"<b>État global VPN :</b>\n"+
			"  • Configs : <b>%d</b> actives · <b>%d</b> en pause\n"+
			"  • Utilisateurs NPV : <b>%s</b>\n"+
			"  • Serveurs en base : <b>%d / %d</b> actifs\n\n"+
			"<i>Toutes les actions sont 100%% réversibles (aucune donnée supprimée). Le bot et PostgreSQL restent toujours actifs pour tout rouvrir.</i>",
		divider, st(webOn), st(goOn), st(xrayOn), st(caddyOn),
		activeCfg, pausedCfg, npvSt, activeSrv, totalSrv,
	)

	btn := func(label string, on bool, unit string) tgButton {
		if on {
			return tgButton{Text: "🔴 Fermer " + label, CallbackData: "emg:svc:" + unit + ":stop"}
		}
		return tgButton{Text: "🟢 Ouvrir " + label, CallbackData: "emg:svc:" + unit + ":start"}
	}

	npvBtn := tgButton{Text: "🔴 Bloquer tous les NPV", CallbackData: "emg:npv:block"}
	if npvBlk {
		npvBtn = tgButton{Text: "🟢 Débloquer tous les NPV", CallbackData: "emg:npv:unblock"}
	}
	cfgBtn := tgButton{Text: "⏸️ Pause TOUTES configs", CallbackData: "emg:cfg:pause"}
	if b.getSetting(ctx, "emergency_paused_ids") != "" {
		cfgBtn = tgButton{Text: "▶️ Reprendre configs", CallbackData: "emg:cfg:resume"}
	}
	srvBtn := tgButton{Text: "🔴 Fermer serveurs DB", CallbackData: "emg:srv:off"}
	if b.getSetting(ctx, "emergency_disabled_srvs") != "" {
		srvBtn = tgButton{Text: "🟢 Rouvrir serveurs DB", CallbackData: "emg:srv:on"}
	}

	kb := &tgMarkup{InlineKeyboard: [][]tgButton{
		{
			{Text: "🛑 COUPER TOUT", CallbackData: "emg:all:ask"},
			{Text: "✅ TOUT RÉOUVRIR", CallbackData: "emg:all:start"},
		},
		{btn("Panel Web", webOn, "devsvpn-panel-web"), btn("API Go", goOn, "devsvpn-panel-go")},
		{btn("Xray Relay", xrayOn, "xray-relay"), btn("Caddy HTTPS", caddyOn, "caddy")},
		{npvBtn},
		{cfgBtn, srvBtn},
		{{Text: "🔄 Actualiser", CallbackData: "menu:emergency"}, {Text: "🏠 Menu", CallbackData: "menu:home"}},
	}}
	return txt, kb
}
