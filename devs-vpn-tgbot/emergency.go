package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

const (
	vps1Host    = "root@77.216.180.202"
	vps1KeyPath = "/root/.ssh/id_ed25519_bot"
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
		"devsvpn-npv-sync":  true,
		"caddy":             true,
	}
	if !allowedUnits[unit] {
		return fmt.Errorf("service non autorisé : %s", unit)
	}
	if action != "start" && action != "stop" && action != "restart" {
		return fmt.Errorf("action invalide : %s", action)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "systemctl", action, unit).Run()
}

func vps1StatusAll() map[string]bool {
	res := map[string]bool{}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "ssh",
		"-i", vps1KeyPath,
		"-o", "BatchMode=yes",
		"-o", "ConnectTimeout=4",
		"-o", "StrictHostKeyChecking=accept-new",
		vps1Host, "status-all",
	)
	out, err := cmd.Output()
	if err != nil {
		return res
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if idx := strings.Index(line, "="); idx > 0 {
			k := strings.TrimSpace(line[:idx])
			v := strings.TrimSpace(line[idx+1:])
			res[k] = (v == "active")
		}
	}
	return res
}

func vps1Action(unit, action string) error {
	allowed := map[string]bool{
		"nginx":            true,
		"ws-proxy":         true,
		"xray-relay":       true,
		"devsvpn-npv-sync": true,
	}
	if !allowed[unit] {
		return fmt.Errorf("service VPS1 non autorisé : %s", unit)
	}
	if action != "start" && action != "stop" && action != "restart" {
		return fmt.Errorf("action invalide : %s", action)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "ssh",
		"-i", vps1KeyPath,
		"-o", "BatchMode=yes",
		"-o", "ConnectTimeout=5",
		"-o", "StrictHostKeyChecking=accept-new",
		vps1Host, action+" "+unit,
	).Run()
}

func localHealthSummary() string {
	load := "—"
	if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		f := strings.Fields(string(b))
		if len(f) >= 3 {
			load = f[0] + " / " + f[1]
		}
	}
	mem := "—"
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		var tot, avail int64
		for _, ln := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(ln, "MemTotal:") {
				f := strings.Fields(ln)
				if len(f) >= 2 {
					tot, _ = strconv.ParseInt(f[1], 10, 64)
				}
			} else if strings.HasPrefix(ln, "MemAvailable:") {
				f := strings.Fields(ln)
				if len(f) >= 2 {
					avail, _ = strconv.ParseInt(f[1], 10, 64)
				}
			}
		}
		if tot > 0 {
			used := tot - avail
			mem = fmt.Sprintf("%.0f/%.0f Mo (%.0f%%)", float64(used)/1024, float64(tot)/1024, float64(used)*100/float64(tot))
		}
	}
	return fmt.Sprintf("Load: <code>%s</code> · RAM: <code>%s</code>", load, mem)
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
	seen := map[string]bool{}
	for _, s := range strings.Split(b.getSetting(ctx, "emergency_paused_ids"), ",") {
		if s = strings.TrimSpace(s); s != "" {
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
	_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.configs SET state='pause', online_ts=0, rev=rev+1 WHERE state='actif' AND NOT COALESCE(revoked,false)`)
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
	tag, _ := b.db.Exec(ctx, `UPDATE devs_vpn.configs SET state='actif', rev=rev+1 WHERE id = ANY($1) AND state='pause' AND NOT COALESCE(revoked,false)`, ids)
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

func (b *Bot) disableAllResellers(ctx context.Context) int {
	rows, err := b.db.Query(ctx, `SELECT id FROM devs_vpn.resellers WHERE enabled=true`)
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
	_ = b.setSetting(ctx, "emergency_disabled_res", strings.Join(ids, ","))
	_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.resellers SET enabled=false WHERE enabled=true`)
	return len(ids)
}

func (b *Bot) restoreAllResellers(ctx context.Context) int {
	raw := b.getSetting(ctx, "emergency_disabled_res")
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
	tag, _ := b.db.Exec(ctx, `UPDATE devs_vpn.resellers SET enabled=true WHERE id = ANY($1)`, ids)
	_ = b.setSetting(ctx, "emergency_disabled_res", "")
	return int(tag.RowsAffected())
}

func (b *Bot) emergencyView(ctx context.Context) (string, *tgMarkup) {
	webOn := systemctlIsActive("devsvpn-panel-web")
	goOn := systemctlIsActive("devsvpn-panel-go")
	xrayOn := systemctlIsActive("xray-relay")
	syncOn := systemctlIsActive("devsvpn-npv-sync")
	caddyOn := systemctlIsActive("caddy")
	v1 := vps1StatusAll()
	dlOn := v1["nginx"]
	ws1On := v1["ws-proxy"]
	xr1On := v1["xray-relay"]
	sy1On := v1["devsvpn-npv-sync"]
	npvBlk := b.isNPVGlobalBlocked(ctx)

	var activeCfg, pausedCfg, activeSrv, totalSrv, activeRes, totalRes int64
	_ = b.db.QueryRow(ctx, `SELECT count(*) FILTER (WHERE state='actif' AND NOT COALESCE(revoked,false)), count(*) FILTER (WHERE state='pause') FROM devs_vpn.configs`).Scan(&activeCfg, &pausedCfg)
	_ = b.db.QueryRow(ctx, `SELECT count(*) FILTER (WHERE enabled), count(*) FROM devs_vpn.servers`).Scan(&activeSrv, &totalSrv)
	_ = b.db.QueryRow(ctx, `SELECT count(*) FILTER (WHERE enabled), count(*) FROM devs_vpn.resellers`).Scan(&activeRes, &totalRes)

	st := func(on bool) string {
		if on {
			return "🟢"
		}
		return "🔴"
	}
	npvSt := "🟢 AUTORISÉS"
	if npvBlk {
		npvSt = "🔴 BLOQUÉS"
	}

	txt := fmt.Sprintf(
		"<b>🚨 URGENCE & MAINTENANCE</b>\n"+
			"<code>%s</code>\n"+
			"%s\n\n"+
			"<b>🛰️ VPS #2 (Principal) :</b>\n"+
			"  %s Panel Web · %s API Go · %s Caddy HTTPS\n"+
			"  %s Xray Relay · %s NPV Sync · 🟢 <b>Bot actif</b>\n\n"+
			"<b>📥 VPS #1 (Téléchargements & MTN) :</b>\n"+
			"  %s Site Download (nginx) · %s ws-proxy MTN\n"+
			"  %s Xray Relay · %s NPV Sync\n\n"+
			"<b>🗄️ Base globale :</b>\n"+
			"  • Configs : <b>%d</b> actives · <b>%d</b> en pause\n"+
			"  • NPV : <b>%s</b>\n"+
			"  • Serveurs : <b>%d/%d</b> · Revendeurs : <b>%d/%d</b>\n\n"+
			"<i>⚠️ Chaque action demande une confirmation. Rien n'est supprimé (100%% réversible).</i>",
		divider, localHealthSummary(),
		st(webOn), st(goOn), st(caddyOn), st(xrayOn), st(syncOn),
		st(dlOn), st(ws1On), st(xr1On), st(sy1On),
		activeCfg, pausedCfg, npvSt, activeSrv, totalSrv, activeRes, totalRes,
	)

	btn := func(label string, on bool, cbPrefix string) tgButton {
		if on {
			return tgButton{Text: "🔴 Fermer " + label, CallbackData: "emg:ask:" + cbPrefix + ":stop"}
		}
		return tgButton{Text: "🟢 Ouvrir " + label, CallbackData: "emg:ask:" + cbPrefix + ":start"}
	}

	npvBtn := tgButton{Text: "🔴 Bloquer tous NPV", CallbackData: "emg:ask:npv:block"}
	if npvBlk {
		npvBtn = tgButton{Text: "🟢 Débloquer tous NPV", CallbackData: "emg:ask:npv:unblock"}
	}
	cfgBtn := tgButton{Text: "⏸️ Pause configs", CallbackData: "emg:ask:cfg:pause"}
	if b.getSetting(ctx, "emergency_paused_ids") != "" {
		cfgBtn = tgButton{Text: "▶️ Reprendre configs", CallbackData: "emg:ask:cfg:resume"}
	}
	srvBtn := tgButton{Text: "🔴 Fermer serveurs", CallbackData: "emg:ask:srv:off"}
	if b.getSetting(ctx, "emergency_disabled_srvs") != "" {
		srvBtn = tgButton{Text: "🟢 Rouvrir serveurs", CallbackData: "emg:ask:srv:on"}
	}
	resBtn := tgButton{Text: "🔴 Couper revendeurs", CallbackData: "emg:ask:res:off"}
	if b.getSetting(ctx, "emergency_disabled_res") != "" {
		resBtn = tgButton{Text: "🟢 Rouvrir revendeurs", CallbackData: "emg:ask:res:on"}
	}

	kb := &tgMarkup{InlineKeyboard: [][]tgButton{
		{
			{Text: "🛑 COUPER TOUT", CallbackData: "emg:ask:all:stop"},
			{Text: "✅ TOUT RÉOUVRIR", CallbackData: "emg:ask:all:start"},
		},
		{btn("Site Download", dlOn, "v1_nginx"), btn("ws-proxy MTN", ws1On, "v1_ws-proxy")},
		{btn("Panel Web", webOn, "svc_devsvpn-panel-web"), btn("API Go", goOn, "svc_devsvpn-panel-go")},
		{btn("Xray VPS#2", xrayOn, "svc_xray-relay"), btn("Xray VPS#1", xr1On, "v1_xray-relay")},
		{btn("Caddy HTTPS", caddyOn, "svc_caddy"), btn("Sync VPS#2", syncOn, "svc_devsvpn-npv-sync")},
		{npvBtn, cfgBtn},
		{srvBtn, resBtn},
		{
			{Text: "🔁 Restart Panel", CallbackData: "emg:ask:svc_devsvpn-panel-web:restart"},
			{Text: "🔁 Restart API Go", CallbackData: "emg:ask:svc_devsvpn-panel-go:restart"},
		},
		{{Text: "🔄 Actualiser", CallbackData: "menu:emergency"}, {Text: "🏠 Menu", CallbackData: "menu:home"}},
	}}
	return txt, kb
}

func emgConfirmMeta(target, action string) (string, string) {
	labels := map[string]string{
		"all":                   "TOUS LES SERVICES (VPS #1 + VPS #2 + DB)",
		"v1_nginx":              "Site de téléchargement des apps (nginx VPS #1)",
		"v1_ws-proxy":           "Proxy MTN ws-proxy (VPS #1)",
		"v1_xray-relay":         "Tunnel Xray Relay (VPS #1)",
		"v1_devsvpn-npv-sync":   "Agent NPV Sync (VPS #1)",
		"svc_devsvpn-panel-web": "Panel Web (VPS #2)",
		"svc_devsvpn-panel-go":  "API Clients Go (VPS #2)",
		"svc_xray-relay":        "Tunnel Xray Relay (VPS #2)",
		"svc_devsvpn-npv-sync":  "Agent NPV Sync (VPS #2)",
		"svc_caddy":             "Proxy HTTPS Caddy (VPS #2)",
		"npv":                   "Accès global utilisateurs NPV",
		"cfg":                   "Toutes les configs VPN actives",
		"srv":                   "Tous les serveurs VPN en base",
		"res":                   "Tous les comptes revendeurs",
	}
	lbl := labels[target]
	if lbl == "" {
		lbl = target
	}
	actLbl := map[string]string{
		"stop":    "🛑 FERMER / ARRÊTER",
		"start":   "✅ OUVRIR / DÉMARRER",
		"restart": "🔁 REDÉMARRER",
		"block":   "🔴 BLOQUER",
		"unblock": "🟢 DÉBLOQUER",
		"pause":   "⏸️ METTRE EN PAUSE",
		"resume":  "▶️ REPRENDRE",
		"off":     "🔴 DÉSACTIVER",
		"on":      "🟢 RÉACTIVER",
	}[action]
	if actLbl == "" {
		actLbl = strings.ToUpper(action)
	}
	return lbl, actLbl
}

func (b *Bot) executeEmergencyAction(ctx context.Context, target, action string) string {
	switch {
	case target == "all" && action == "stop":
		pc := b.pauseAllConfigs(ctx)
		b.setNPVGlobalBlocked(ctx, true)
		ds := b.disableAllServers(ctx)
		dr := b.disableAllResellers(ctx)
		_ = vps1Action("nginx", "stop")
		_ = vps1Action("ws-proxy", "stop")
		_ = vps1Action("xray-relay", "stop")
		_ = systemctlAction("xray-relay", "stop")
		_ = systemctlAction("devsvpn-panel-go", "stop")
		_ = systemctlAction("devsvpn-panel-web", "stop")
		b.logAudit(ctx, "tg_emg_all", "stop", fmt.Sprintf("cfg=%d srv=%d res=%d", pc, ds, dr))
		return fmt.Sprintf("🛑 Tout coupé (configs=%d, serveurs=%d, rev=%d, site download OFF)", pc, ds, dr)
	case target == "all" && action == "start":
		_ = systemctlAction("devsvpn-panel-web", "start")
		_ = systemctlAction("devsvpn-panel-go", "start")
		_ = systemctlAction("xray-relay", "start")
		_ = systemctlAction("devsvpn-npv-sync", "start")
		_ = systemctlAction("caddy", "start")
		_ = vps1Action("nginx", "start")
		_ = vps1Action("ws-proxy", "start")
		_ = vps1Action("xray-relay", "start")
		_ = vps1Action("devsvpn-npv-sync", "start")
		rs := b.restoreAllServers(ctx)
		rr := b.restoreAllResellers(ctx)
		b.setNPVGlobalBlocked(ctx, false)
		rc := b.resumeAllConfigs(ctx)
		b.logAudit(ctx, "tg_emg_all", "start", fmt.Sprintf("cfg=%d srv=%d res=%d", rc, rs, rr))
		return fmt.Sprintf("✅ Tout réouvert (configs=%d, serveurs=%d, rev=%d)", rc, rs, rr)
	case strings.HasPrefix(target, "v1_"):
		unit := strings.TrimPrefix(target, "v1_")
		if err := vps1Action(unit, action); err != nil {
			return "❌ VPS #1 " + unit + " : " + err.Error()
		}
		b.logAudit(ctx, "tg_emg_vps1", unit, action)
		return fmt.Sprintf("OK VPS #1 %s → %s", unit, action)
	case strings.HasPrefix(target, "svc_"):
		unit := strings.TrimPrefix(target, "svc_")
		if err := systemctlAction(unit, action); err != nil {
			return "❌ " + unit + " : " + err.Error()
		}
		b.logAudit(ctx, "tg_emg_svc", unit, action)
		return fmt.Sprintf("OK %s → %s", unit, action)
	case target == "npv":
		blk := action == "block"
		b.setNPVGlobalBlocked(ctx, blk)
		b.logAudit(ctx, "tg_emg_npv", "all", action)
		if blk {
			return "🔴 Tous les NPV bloqués (<15s)"
		}
		return "🟢 Tous les NPV débloqués (<15s)"
	case target == "cfg":
		if action == "pause" {
			n := b.pauseAllConfigs(ctx)
			b.logAudit(ctx, "tg_emg_cfg", "all", fmt.Sprintf("paused=%d", n))
			return fmt.Sprintf("⏸️ %d configs en pause", n)
		}
		n := b.resumeAllConfigs(ctx)
		b.logAudit(ctx, "tg_emg_cfg", "all", fmt.Sprintf("resumed=%d", n))
		return fmt.Sprintf("▶️ %d configs reprises", n)
	case target == "srv":
		if action == "off" {
			n := b.disableAllServers(ctx)
			b.logAudit(ctx, "tg_emg_srv", "all", fmt.Sprintf("disabled=%d", n))
			return fmt.Sprintf("🔴 %d serveurs fermés", n)
		}
		n := b.restoreAllServers(ctx)
		b.logAudit(ctx, "tg_emg_srv", "all", fmt.Sprintf("restored=%d", n))
		return fmt.Sprintf("🟢 %d serveurs rouverts", n)
	case target == "res":
		if action == "off" {
			n := b.disableAllResellers(ctx)
			b.logAudit(ctx, "tg_emg_res", "all", fmt.Sprintf("disabled=%d", n))
			return fmt.Sprintf("🔴 %d revendeurs coupés", n)
		}
		n := b.restoreAllResellers(ctx)
		b.logAudit(ctx, "tg_emg_res", "all", fmt.Sprintf("restored=%d", n))
		return fmt.Sprintf("🟢 %d revendeurs rouverts", n)
	default:
		return "Action inconnue"
	}
}
