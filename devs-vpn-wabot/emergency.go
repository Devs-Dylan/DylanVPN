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
	allowed := map[string]bool{
		"devsvpn-panel-web": true, "devsvpn-panel-go": true,
		"xray-relay": true, "devsvpn-npv-sync": true, "caddy": true,
	}
	if !allowed[unit] || (action != "start" && action != "stop" && action != "restart") {
		return fmt.Errorf("action non autorisée")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "systemctl", action, unit).Run()
}

func vps1StatusAll() map[string]bool {
	res := map[string]bool{}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "ssh",
		"-i", vps1KeyPath, "-o", "BatchMode=yes", "-o", "ConnectTimeout=4",
		"-o", "StrictHostKeyChecking=accept-new", vps1Host, "status-all",
	).Output()
	if err != nil {
		return res
	}
	for _, line := range strings.Split(string(out), "\n") {
		if idx := strings.Index(line, "="); idx > 0 {
			res[strings.TrimSpace(line[:idx])] = strings.TrimSpace(line[idx+1:]) == "active"
		}
	}
	return res
}

func vps1Action(unit, action string) error {
	allowed := map[string]bool{"nginx": true, "ws-proxy": true, "xray-relay": true, "devsvpn-npv-sync": true}
	if !allowed[unit] || (action != "start" && action != "stop" && action != "restart") {
		return fmt.Errorf("action VPS1 non autorisée")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "ssh",
		"-i", vps1KeyPath, "-o", "BatchMode=yes", "-o", "ConnectTimeout=5",
		"-o", "StrictHostKeyChecking=accept-new", vps1Host, action+" "+unit,
	).Run()
}

func localHealthSummary() string {
	load := "—"
	if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		f := strings.Fields(string(b))
		if len(f) >= 2 {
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
	return fmt.Sprintf("Load: `%s` · RAM: `%s`", load, mem)
}

func (b *WABot) isNPVBlocked(ctx context.Context) bool {
	for _, k := range []string{"npv_global_blocked", "npv_global_blocked_2", "npv_global_blocked_3"} {
		if b.getSetting(ctx, k) == "1" {
			return true
		}
	}
	return false
}

func (b *WABot) setNPVBlocked(ctx context.Context, blocked bool) {
	v := "0"
	if blocked {
		v = "1"
	}
	for _, k := range []string{"npv_global_blocked", "npv_global_blocked_2", "npv_global_blocked_3"} {
		b.setSetting(ctx, k, v)
	}
	_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.servers SET rev=rev+1`)
}

func (b *WABot) toggleBulkIDs(ctx context.Context, settingKey, selectSQL, disableSQL, restoreSQL string, disable bool) int {
	if disable {
		rows, err := b.db.Query(ctx, selectSQL)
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
		b.setSetting(ctx, settingKey, strings.Join(ids, ","))
		_, _ = b.db.Exec(ctx, disableSQL)
		return len(ids)
	}
	raw := b.getSetting(ctx, settingKey)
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
	tag, _ := b.db.Exec(ctx, restoreSQL, ids)
	b.setSetting(ctx, settingKey, "")
	return int(tag.RowsAffected())
}

func (b *WABot) urgenceStatus(ctx context.Context) string {
	st := func(on bool) string {
		if on {
			return "🟢"
		}
		return "🔴"
	}
	v1 := vps1StatusAll()
	npv := "🟢 AUTORISÉS"
	if b.isNPVBlocked(ctx) {
		npv = "🔴 BLOQUÉS"
	}
	var ac, pc, as, ts, ar, tr int64
	_ = b.db.QueryRow(ctx, `SELECT count(*) FILTER (WHERE state='actif' AND NOT COALESCE(revoked,false)), count(*) FILTER (WHERE state='pause') FROM devs_vpn.configs`).Scan(&ac, &pc)
	_ = b.db.QueryRow(ctx, `SELECT count(*) FILTER (WHERE enabled), count(*) FROM devs_vpn.servers`).Scan(&as, &ts)
	_ = b.db.QueryRow(ctx, `SELECT count(*) FILTER (WHERE enabled), count(*) FROM devs_vpn.resellers`).Scan(&ar, &tr)

	return cardHeader("🚨 URGENCE & MAINTENANCE") + "\n" +
		localHealthSummary() + "\n\n" +
		"*🛰️ VPS #2 (Principal)*\n" +
		fmt.Sprintf("  %s Panel · %s API Go · %s Caddy\n", st(systemctlIsActive("devsvpn-panel-web")), st(systemctlIsActive("devsvpn-panel-go")), st(systemctlIsActive("caddy"))) +
		fmt.Sprintf("  %s Xray · %s Sync · 🟢 *WA/TG Bots*\n\n", st(systemctlIsActive("xray-relay")), st(systemctlIsActive("devsvpn-npv-sync"))) +
		"*📥 VPS #1 (Téléchargements & MTN)*\n" +
		fmt.Sprintf("  %s Site Download · %s ws-proxy MTN\n", st(v1["nginx"]), st(v1["ws-proxy"])) +
		fmt.Sprintf("  %s Xray · %s Sync\n\n", st(v1["xray-relay"]), st(v1["devsvpn-npv-sync"])) +
		fmt.Sprintf("*🗄️ DB* · Configs: *%d* act / *%d* pause · NPV: *%s*\n", ac, pc, npv) +
		fmt.Sprintf("  Serveurs: *%d/%d* · Revendeurs: *%d/%d*\n\n", as, ts, ar, tr) +
		"*Actions (ajoute `CONFIRM` à la fin) :*\n" +
		"```/urgence stopall CONFIRM\n" +
		"/urgence startall CONFIRM\n" +
		"/urgence dl_stop | dl_start\n" +
		"/urgence web_stop | web_start | web_restart\n" +
		"/urgence go_stop | go_start | go_restart\n" +
		"/urgence xray2_stop | xray2_start\n" +
		"/urgence xray1_stop | xray1_start\n" +
		"/urgence ws1_stop | ws1_start\n" +
		"/urgence caddy_stop | caddy_start\n" +
		"/urgence npv_block | npv_unblock\n" +
		"/urgence cfg_pause | cfg_resume\n" +
		"/urgence srv_off | srv_on\n" +
		"/urgence res_off | res_on```"
}

func (b *WABot) handleUrgence(ctx context.Context, parts []string) string {
	if len(parts) < 2 {
		return b.urgenceStatus(ctx)
	}
	act := strings.ToLower(parts[1])
	confirmed := len(parts) >= 3 && strings.ToUpper(parts[2]) == "CONFIRM"
	if !confirmed {
		return fmt.Sprintf("⚠️ *CONFIRMATION REQUISE*\n\nAction : `%s`\nPour exécuter, renvoie exactement :\n```/urgence %s CONFIRM```\n\n> _100%% réversible. Aucune donnée supprimée._", act, act)
	}
	b.logAudit(ctx, "wa_urgence", act, "confirmed")
	switch act {
	case "stopall":
		pc := b.toggleBulkIDs(ctx, "emergency_paused_ids", `SELECT id FROM devs_vpn.configs WHERE state='actif' AND NOT COALESCE(revoked,false)`, `UPDATE devs_vpn.configs SET state='pause', online_ts=0, rev=rev+1 WHERE state='actif' AND NOT COALESCE(revoked,false)`, ``, true)
		b.setNPVBlocked(ctx, true)
		ds := b.toggleBulkIDs(ctx, "emergency_disabled_srvs", `SELECT id FROM devs_vpn.servers WHERE enabled=true`, `UPDATE devs_vpn.servers SET enabled=false, rev=rev+1 WHERE enabled=true`, ``, true)
		dr := b.toggleBulkIDs(ctx, "emergency_disabled_res", `SELECT id FROM devs_vpn.resellers WHERE enabled=true`, `UPDATE devs_vpn.resellers SET enabled=false WHERE enabled=true`, ``, true)
		_ = vps1Action("nginx", "stop")
		_ = vps1Action("ws-proxy", "stop")
		_ = vps1Action("xray-relay", "stop")
		_ = systemctlAction("xray-relay", "stop")
		_ = systemctlAction("devsvpn-panel-go", "stop")
		_ = systemctlAction("devsvpn-panel-web", "stop")
		return fmt.Sprintf("🚨 *TOUT COUPÉ* (cfg=%d, srv=%d, rev=%d, site download OFF).\nBots Telegram/WhatsApp & PostgreSQL restent actifs.", pc, ds, dr)
	case "startall":
		_ = systemctlAction("devsvpn-panel-web", "start")
		_ = systemctlAction("devsvpn-panel-go", "start")
		_ = systemctlAction("xray-relay", "start")
		_ = systemctlAction("devsvpn-npv-sync", "start")
		_ = systemctlAction("caddy", "start")
		_ = vps1Action("nginx", "start")
		_ = vps1Action("ws-proxy", "start")
		_ = vps1Action("xray-relay", "start")
		_ = vps1Action("devsvpn-npv-sync", "start")
		rs := b.toggleBulkIDs(ctx, "emergency_disabled_srvs", ``, ``, `UPDATE devs_vpn.servers SET enabled=true, rev=rev+1 WHERE id=ANY($1)`, false)
		rr := b.toggleBulkIDs(ctx, "emergency_disabled_res", ``, ``, `UPDATE devs_vpn.resellers SET enabled=true WHERE id=ANY($1)`, false)
		b.setNPVBlocked(ctx, false)
		rc := b.toggleBulkIDs(ctx, "emergency_paused_ids", ``, ``, `UPDATE devs_vpn.configs SET state='actif', rev=rev+1 WHERE id=ANY($1) AND state='pause' AND NOT COALESCE(revoked,false)`, false)
		return fmt.Sprintf("✅ *TOUT RÉOUVERT* (cfg=%d, srv=%d, rev=%d, site download ON).", rc, rs, rr)
	case "dl_stop":
		if err := vps1Action("nginx", "stop"); err != nil {
			return "❌ " + err.Error()
		}
		return "🚨 Site de téléchargement (`nginx` VPS #1) *FERMÉ*."
	case "dl_start":
		if err := vps1Action("nginx", "start"); err != nil {
			return "❌ " + err.Error()
		}
		return "✅ Site de téléchargement (`nginx` VPS #1) *OUVERT*."
	case "web_stop":
		_ = systemctlAction("devsvpn-panel-web", "stop")
		return "🚨 Panel Web *FERMÉ*."
	case "web_start":
		_ = systemctlAction("devsvpn-panel-web", "start")
		return "✅ Panel Web *OUVERT*."
	case "web_restart":
		_ = systemctlAction("devsvpn-panel-web", "restart")
		return "🔄 Panel Web *REDÉMARRÉ*."
	case "go_stop":
		_ = systemctlAction("devsvpn-panel-go", "stop")
		return "🚨 API Clients Go *FERMÉE*."
	case "go_start":
		_ = systemctlAction("devsvpn-panel-go", "start")
		return "✅ API Clients Go *OUVERTE*."
	case "go_restart":
		_ = systemctlAction("devsvpn-panel-go", "restart")
		return "🔄 API Clients Go *REDÉMARRÉE*."
	case "xray2_stop":
		_ = systemctlAction("xray-relay", "stop")
		return "🚨 Xray Relay VPS #2 *FERMÉ*."
	case "xray2_start":
		_ = systemctlAction("xray-relay", "start")
		return "✅ Xray Relay VPS #2 *OUVERT*."
	case "xray1_stop":
		_ = vps1Action("xray-relay", "stop")
		return "🚨 Xray Relay VPS #1 *FERMÉ*."
	case "xray1_start":
		_ = vps1Action("xray-relay", "start")
		return "✅ Xray Relay VPS #1 *OUVERT*."
	case "ws1_stop":
		_ = vps1Action("ws-proxy", "stop")
		return "🚨 ws-proxy MTN VPS #1 *FERMÉ*."
	case "ws1_start":
		_ = vps1Action("ws-proxy", "start")
		return "✅ ws-proxy MTN VPS #1 *OUVERT*."
	case "caddy_stop":
		_ = systemctlAction("caddy", "stop")
		return "🚨 Caddy HTTPS *FERMÉ*."
	case "caddy_start":
		_ = systemctlAction("caddy", "start")
		return "✅ Caddy HTTPS *OUVERT*."
	case "npv_block", "npvblock":
		b.setNPVBlocked(ctx, true)
		return "🚨 Tous les NPV *BLOQUÉS* (<15s)."
	case "npv_unblock", "npvunblock":
		b.setNPVBlocked(ctx, false)
		return "✅ Tous les NPV *DÉBLOQUÉS* (<15s)."
	case "cfg_pause":
		n := b.toggleBulkIDs(ctx, "emergency_paused_ids", `SELECT id FROM devs_vpn.configs WHERE state='actif' AND NOT COALESCE(revoked,false)`, `UPDATE devs_vpn.configs SET state='pause', online_ts=0, rev=rev+1 WHERE state='actif' AND NOT COALESCE(revoked,false)`, ``, true)
		return fmt.Sprintf("🚨 *%d* configs mises en pause.", n)
	case "cfg_resume":
		n := b.toggleBulkIDs(ctx, "emergency_paused_ids", ``, ``, `UPDATE devs_vpn.configs SET state='actif', rev=rev+1 WHERE id=ANY($1) AND state='pause' AND NOT COALESCE(revoked,false)`, false)
		return fmt.Sprintf("✅ *%d* configs reprises.", n)
	case "srv_off":
		n := b.toggleBulkIDs(ctx, "emergency_disabled_srvs", `SELECT id FROM devs_vpn.servers WHERE enabled=true`, `UPDATE devs_vpn.servers SET enabled=false, rev=rev+1 WHERE enabled=true`, ``, true)
		return fmt.Sprintf("🚨 *%d* serveurs désactivés.", n)
	case "srv_on":
		n := b.toggleBulkIDs(ctx, "emergency_disabled_srvs", ``, ``, `UPDATE devs_vpn.servers SET enabled=true, rev=rev+1 WHERE id=ANY($1)`, false)
		return fmt.Sprintf("✅ *%d* serveurs réactivés.", n)
	case "res_off":
		n := b.toggleBulkIDs(ctx, "emergency_disabled_res", `SELECT id FROM devs_vpn.resellers WHERE enabled=true`, `UPDATE devs_vpn.resellers SET enabled=false WHERE enabled=true`, ``, true)
		return fmt.Sprintf("🚨 *%d* revendeurs coupés.", n)
	case "res_on":
		n := b.toggleBulkIDs(ctx, "emergency_disabled_res", ``, ``, `UPDATE devs_vpn.resellers SET enabled=true WHERE id=ANY($1)`, false)
		return fmt.Sprintf("✅ *%d* revendeurs rouverts.", n)
	default:
		return "⚠️ Action inconnue. Envoie `/urgence`."
	}
}
