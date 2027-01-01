package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math"
	"math/big"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib"
	qrcode "github.com/skip2/go-qrcode"
	"go.mau.fi/whatsmeow"
	"go.mau.fi/whatsmeow/proto/waE2E"
	"go.mau.fi/whatsmeow/store/sqlstore"
	"go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/types/events"
	waLog "go.mau.fi/whatsmeow/util/log"
	"google.golang.org/protobuf/proto"
)

const (
	waTop = "╭───────────────────────╮"
	waBot = "╰───────────────────────╯"
	waSep = "┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄"
)

type WABot struct {
	client  *whatsmeow.Client
	db      *pgxpool.Pool
	admins  map[string]bool
	tgToken string
	tgAdmin string
}

func (b *WABot) reply(chat types.JID, text string) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_, err := b.client.SendMessage(ctx, chat, &waE2E.Message{
		Conversation: proto.String(text),
	})
	if err != nil {
		log.Printf("[wa send err] %v", err)
	}
}

func (b *WABot) sendQRToTelegram(pngPath string) {
	if b.tgToken == "" || b.tgAdmin == "" {
		return
	}
	f, err := os.Open(pngPath)
	if err != nil {
		return
	}
	defer f.Close()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("chat_id", b.tgAdmin)
	_ = mw.WriteField("caption", "📱 QR Code WhatsApp Devs-Panel — Ouvre WhatsApp → Appareils liés → Lier un appareil.")
	part, err := mw.CreateFormFile("photo", "wa-qr.png")
	if err != nil {
		return
	}
	_, _ = io.Copy(part, f)
	_ = mw.Close()

	req, err := http.NewRequest("POST", "https://api.telegram.org/bot"+b.tgToken+"/sendPhoto", &buf)
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		log.Printf("[tg qr err] %v", err)
		return
	}
	defer resp.Body.Close()
	log.Printf("[tg qr sent] http=%d", resp.StatusCode)
}

func (b *WABot) isAllowed(v *events.Message) bool {
	if v.Info.IsFromMe {
		txt := extractText(v.Message)
		if strings.HasPrefix(txt, "╭─") || strings.HasPrefix(txt, "⚡") || strings.HasPrefix(txt, "✅") ||
			strings.HasPrefix(txt, "❌") || strings.HasPrefix(txt, "🚫") || strings.HasPrefix(txt, "⚠️") ||
			strings.HasPrefix(txt, "🔄") || strings.HasPrefix(txt, "🗑️") || strings.HasPrefix(txt, "💰") ||
			strings.HasPrefix(txt, "👢") || strings.HasPrefix(txt, "⛔") || strings.HasPrefix(txt, "⏳") ||
			strings.HasPrefix(txt, "🚨") || strings.HasPrefix(txt, "🚪") || strings.HasPrefix(txt, "🔗") ||
			strings.HasPrefix(txt, "🔑") || strings.HasPrefix(txt, "📩") || strings.HasPrefix(txt, "⏸️") {
			return false
		}
		return true
	}
	if len(b.admins) == 0 {
		return false
	}
	return b.admins[strings.TrimSpace(v.Info.Sender.User)]
}

func extractText(m *waE2E.Message) string {
	if m == nil {
		return ""
	}
	if c := m.GetConversation(); c != "" {
		return strings.TrimSpace(c)
	}
	if e := m.GetExtendedTextMessage(); e != nil {
		return strings.TrimSpace(e.GetText())
	}
	return ""
}

func cardHeader(title string) string {
	return fmt.Sprintf("%s\n   *%s*\n%s\n", waTop, title, waBot)
}

func bar(pct float64, width int) string {
	if math.IsNaN(pct) || math.IsInf(pct, 0) || pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	filled := int(math.Round((pct / 100.0) * float64(width)))
	return strings.Repeat("█", filled) + strings.Repeat("░", width-filled)
}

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

func ageStr(ts int64) string {
	if ts <= 0 {
		return "jamais"
	}
	a := time.Now().Unix() - ts
	if a < 0 {
		a = 0
	}
	if a < 60 {
		return fmt.Sprintf("%ds", a)
	}
	if a < 3600 {
		return fmt.Sprintf("%dm%ds", a/60, a%60)
	}
	return fmt.Sprintf("%dh%dm", a/3600, (a%3600)/60)
}

func randUUID() string {
	var u [16]byte
	_, _ = rand.Read(u[:])
	u[6] = (u[6] & 0x0f) | 0x40
	u[8] = (u[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
}

func randCode() string {
	const alpha = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	seg := func(n int) string {
		s := make([]byte, n)
		for i := range s {
			k, _ := rand.Int(rand.Reader, big.NewInt(int64(len(alpha))))
			s[i] = alpha[k.Int64()]
		}
		return string(s)
	}
	return fmt.Sprintf("BLK-USER-%s-%s-%s", seg(4), seg(4), seg(4))
}

func (b *WABot) getSetting(ctx context.Context, key string) string {
	var v string
	_ = b.db.QueryRow(ctx, `SELECT COALESCE(value,'') FROM devs_vpn.app_settings WHERE key=$1`, key).Scan(&v)
	return strings.TrimSpace(v)
}

func (b *WABot) setSetting(ctx context.Context, key, val string) {
	_, _ = b.db.Exec(ctx, `INSERT INTO devs_vpn.app_settings (key, value) VALUES ($1,$2) ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value`, key, val)
}

func menuText() string {
	return cardHeader("⚡ DEVS-PANEL · CONTROL") + "\n" +
		"*📊 SUPERVISION*\n" +
		"  *1* › Statut live & sync VPS\n" +
		"  *2* › Configs actives\n" +
		"  *3* › Appareils en ligne\n" +
		"  *4* › Top 10 consommation\n" +
		"  *8* › Graphique trafic 7j\n\n" +
		"*🛠️ GESTION*\n" +
		"  *5* › Revendeurs & soldes\n" +
		"  *6* › Serveurs VPN\n" +
		"  *7* › Urgence / Maintenance\n\n" +
		waSep + "\n" +
		"*➕ CRÉER*\n" +
		"```/npv 5 30 ClientX```\n" +
		"_(auto VPS #2/#3 + anti-doublon)_\n" +
		"```/code orange 2 10 30 Nom```\n\n" +
		"*⚙️ CONTRÔLER*\n" +
		"```/find <id|nom|code|hwid>\n" +
		"/revoke <id>  | /unrevoke <id>\n" +
		"/addgb <id> <go>\n" +
		"/extend <id> <jours>\n" +
		"/resetused <id> | /del <id>\n" +
		"/resadd <id> <go>\n" +
		"/kick | /ban | /unban <hwid>```\n\n" +
		"> _Envoie *1*–*8* ou `/all` pour les 50+ commandes !_"
}

func (b *WABot) statusText(ctx context.Context) string {
	now := time.Now().Unix()
	var total, npv, appC, actives, paused, revoked, online5m int64
	_ = b.db.QueryRow(ctx, `
		SELECT count(*),
		       count(*) FILTER (WHERE COALESCE(client_uuid,'')<>''),
		       count(*) FILTER (WHERE COALESCE(client_uuid,'')=''),
		       count(*) FILTER (WHERE state='actif' AND NOT COALESCE(revoked,false)),
		       count(*) FILTER (WHERE state='pause'),
		       count(*) FILTER (WHERE COALESCE(revoked,false) OR state='revoque')
		FROM devs_vpn.configs
	`).Scan(&total, &npv, &appC, &actives, &paused, &revoked)
	_ = b.db.QueryRow(ctx, `SELECT count(*) FROM devs_vpn.config_online WHERE online_ts > $1`, now-300).Scan(&online5m)
	var trafToday, traf7d int64
	_ = b.db.QueryRow(ctx, `SELECT COALESCE(SUM(bytes_used),0) FROM devs_vpn.traffic_logs WHERE day=$1`, time.Now().UTC().Format("2006-01-02")).Scan(&trafToday)
	_ = b.db.QueryRow(ctx, `SELECT COALESCE(SUM(bytes_used),0) FROM devs_vpn.traffic_logs WHERE day>=$1`, time.Now().UTC().AddDate(0, 0, -6).Format("2006-01-02")).Scan(&traf7d)

	syncLine := func(key, lbl string) string {
		ts, _ := strconv.ParseInt(b.getSetting(ctx, key), 10, 64)
		if ts <= 0 {
			return fmt.Sprintf("  ⚪ %s  ·  _aucune synchro_", lbl)
		}
		ic := "🟢"
		if now-ts > 600 {
			ic = "🔴"
		} else if now-ts > 180 {
			ic = "🟠"
		}
		return fmt.Sprintf("  %s *%s*  ·  il y a `%s`", ic, lbl, ageStr(ts))
	}

	return cardHeader("📊 STATUT LIVE · DEVS-VPN") + "\n" +
		fmt.Sprintf("🟢 *%d* appareil(s) en ligne _(5 min)_\n\n", online5m) +
		fmt.Sprintf("*📦 CONFIGS (%d)*\n", total) +
		fmt.Sprintf("  ✅ Actives : *%d*   ⏸️ Pause : *%d*   🚫 Rév : *%d*\n", actives, paused, revoked) +
		fmt.Sprintf("  🔑 App : *%d*   ·   🔗 NPV : *%d*\n\n", appC, npv) +
		"*📈 TRAFIC RÉSEAU (UTC)*\n" +
		fmt.Sprintf("  • Aujourd'hui : *%s*\n", fmtBytes(trafToday)) +
		fmt.Sprintf("  • 7 derniers jours : *%s*\n\n", fmtBytes(traf7d)) +
		"*🛰️ SYNCHRONISATION VPS*\n" +
		syncLine("vps_last_sync_ts", "VPS #1") + "\n" +
		syncLine("vps_last_sync_ts_2", "VPS #2") + "\n" +
		syncLine("vps_last_sync_ts_3", "VPS #3") + "\n\n" +
		fmt.Sprintf("> _Mis à jour à %s · Réponds *0* pour menu_", time.Now().Format("15:04:05"))
}

func (b *WABot) statsText(ctx context.Context) string {
	rows, err := b.db.Query(ctx, `
		SELECT day, COALESCE(SUM(bytes_used),0)
		FROM devs_vpn.traffic_logs WHERE day >= $1
		GROUP BY day ORDER BY day ASC
	`, time.Now().UTC().AddDate(0, 0, -6).Format("2006-01-02"))
	if err != nil {
		return "❌ Erreur DB : " + err.Error()
	}
	defer rows.Close()
	type dr struct {
		day string
		b   int64
	}
	var list []dr
	var maxB, tot int64
	for rows.Next() {
		var r dr
		if rows.Scan(&r.day, &r.b) == nil {
			list = append(list, r)
			if r.b > maxB {
				maxB = r.b
			}
			tot += r.b
		}
	}
	var sb strings.Builder
	sb.WriteString(cardHeader("📈 TRAFIC 7 DERNIERS JOURS") + "\n```\n")
	for _, r := range list {
		pct := 0.0
		if maxB > 0 {
			pct = float64(r.b) * 100.0 / float64(maxB)
		}
		sd := r.day
		if len(sd) == 10 {
			sd = sd[5:]
		}
		sb.WriteString(fmt.Sprintf("%s %s %s\n", sd, bar(pct, 10), fmtBytes(r.b)))
	}
	if len(list) == 0 {
		sb.WriteString("Aucune donnée.\n")
	}
	sb.WriteString("```\n")
	sb.WriteString(fmt.Sprintf("Total 7 jours : *%s*\n\n> _Réponds *1* statut · *0* menu_", fmtBytes(tot)))
	return sb.String()
}

func (b *WABot) activeText(ctx context.Context) string {
	rows, err := b.db.Query(ctx, `
		SELECT id, COALESCE(NULLIF(client,''),'—'), COALESCE(server_name,'—'), COALESCE(carrier,''), COALESCE(used,0), COALESCE(gb,0), COALESCE(online_ts,0)
		FROM devs_vpn.configs WHERE state='actif' AND NOT COALESCE(revoked,false) AND online_ts > 0
		ORDER BY online_ts DESC LIMIT 10
	`)
	if err != nil {
		return "❌ Erreur DB : " + err.Error()
	}
	defer rows.Close()
	var sb strings.Builder
	sb.WriteString(cardHeader("⚡ CONFIGS ACTIVES (LIVE)") + "\n")
	n := 0
	for rows.Next() {
		var id, used, ots int64
		var gb float64
		var cli, srv, car string
		if rows.Scan(&id, &cli, &srv, &car, &used, &gb, &ots) == nil {
			n++
			pct := 0.0
			if gb > 0 {
				pct = (float64(used) / (gb * 1073741824.0)) * 100.0
			}
			ic := "🟠"
			if strings.ToLower(car) == "mtn" {
				ic = "🟡"
			}
			sb.WriteString(fmt.Sprintf("%s *#%d · %s* _(%s)_\n", ic, id, cli, ageStr(ots)))
			sb.WriteString(fmt.Sprintf("```%s``` %s / %g Go\n_%s_\n\n", bar(pct, 10), fmtBytes(used), gb, srv))
		}
	}
	if n == 0 {
		sb.WriteString("_Aucune config active._\n")
	}
	sb.WriteString("> _Réponds *0* pour menu_")
	return sb.String()
}

func (b *WABot) onlineText(ctx context.Context) string {
	rows, err := b.db.Query(ctx, `
		SELECT o.config_id, COALESCE(c.client,'—'), COALESCE(o.model,'—'), COALESCE(o.ip,'—'), COALESCE(o.city,''), COALESCE(o.country,''), o.online_ts
		FROM devs_vpn.config_online o LEFT JOIN devs_vpn.configs c ON c.id=o.config_id
		WHERE o.online_ts > $1 ORDER BY o.online_ts DESC LIMIT 12
	`, time.Now().Unix()-1800)
	if err != nil {
		return "❌ Erreur DB : " + err.Error()
	}
	defer rows.Close()
	var sb strings.Builder
	sb.WriteString(cardHeader("🟢 EN LIGNE (30 MIN)") + "\n")
	n := 0
	for rows.Next() {
		var cid, ots int64
		var cli, mod, ip, city, country string
		if rows.Scan(&cid, &cli, &mod, &ip, &city, &country, &ots) == nil {
			n++
			loc := strings.TrimSpace(strings.Trim(city+", "+country, ", "))
			if loc == "" {
				loc = "—"
			}
			sb.WriteString(fmt.Sprintf("• *#%d %s* _(%s)_\n  📱 %s · 🌍 %s\n  `%s`\n\n", cid, cli, ageStr(ots), mod, loc, ip))
		}
	}
	if n == 0 {
		sb.WriteString("_Aucun appareil en ligne._\n")
	}
	sb.WriteString("> _Réponds *0* pour menu_")
	return sb.String()
}

func (b *WABot) topText(ctx context.Context) string {
	rows, err := b.db.Query(ctx, `
		SELECT id, COALESCE(NULLIF(client,''),'—'), COALESCE(used,0), COALESCE(gb,0)
		FROM devs_vpn.configs WHERE COALESCE(used,0)>0 ORDER BY used DESC LIMIT 10
	`)
	if err != nil {
		return "❌ Erreur DB : " + err.Error()
	}
	defer rows.Close()
	medals := []string{"🥇", "🥈", "🥉", "4️⃣", "5️⃣", "6️⃣", "7️⃣", "8️⃣", "9️⃣", "🔟"}
	var sb strings.Builder
	sb.WriteString(cardHeader("🏆 TOP 10 CONSOMMATION") + "\n")
	n := 0
	for rows.Next() {
		var id, used int64
		var gb float64
		var cli string
		if rows.Scan(&id, &cli, &used, &gb) == nil {
			m := "•"
			if n < len(medals) {
				m = medals[n]
			}
			n++
			pct := 0.0
			if gb > 0 {
				pct = (float64(used) / (gb * 1073741824.0)) * 100.0
			}
			sb.WriteString(fmt.Sprintf("%s *#%d %s*\n   ```%s``` *%s* / %g Go\n", m, id, cli, bar(pct, 8), fmtBytes(used), gb))
		}
	}
	if n == 0 {
		sb.WriteString("_Aucune consommation._\n")
	}
	sb.WriteString("\n> _Réponds *0* pour menu_")
	return sb.String()
}

func (b *WABot) resellersText(ctx context.Context) string {
	rows, err := b.db.Query(ctx, `
		SELECT id, username, COALESCE(NULLIF(display_name,''),username), COALESCE(credit_gb,0), COALESCE(used_gb,0), COALESCE(vps_id,2), COALESCE(enabled,true)
		FROM devs_vpn.resellers ORDER BY id
	`)
	if err != nil {
		return "❌ Erreur DB : " + err.Error()
	}
	defer rows.Close()
	var sb strings.Builder
	sb.WriteString(cardHeader("🤝 REVENDEURS & SOLDES") + "\n")
	for rows.Next() {
		var id, vid int64
		var u, d string
		var cgb, ugb float64
		var en bool
		if rows.Scan(&id, &u, &d, &cgb, &ugb, &vid, &en) == nil {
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
			sb.WriteString(fmt.Sprintf("%s *#%d %s* (`%s`) · VPS#%d\n   ```%s``` *%.1f* / %.0f Go\n", ic, id, d, u, vid, bar(pct, 8), rem, cgb))
		}
	}
	sb.WriteString("\n> _Recharge : `/resadd <id> <go>` · Menu : *0*_")
	return sb.String()
}

func (b *WABot) serversText(ctx context.Context) string {
	rows, err := b.db.Query(ctx, `
		SELECT s.id, s.name, COALESCE(s.vps_id,1), COALESCE(s.protocol,''), COALESCE(s.carrier,''), COALESCE(s.enabled,false),
		       (SELECT count(*) FROM devs_vpn.configs c WHERE c.server_id=s.id AND c.state='actif' AND NOT COALESCE(c.revoked,false))
		FROM devs_vpn.servers s ORDER BY s.vps_id, s.id
	`)
	if err != nil {
		return "❌ Erreur DB : " + err.Error()
	}
	defer rows.Close()
	var sb strings.Builder
	sb.WriteString(cardHeader("🌐 SERVEURS VPN") + "\n")
	var lastV int64 = -1
	for rows.Next() {
		var id, vid, ac int64
		var nm, proto, car string
		var en bool
		if rows.Scan(&id, &nm, &vid, &proto, &car, &en, &ac) == nil {
			if vid != lastV {
				lastV = vid
				sb.WriteString(fmt.Sprintf("\n*🛰️ VPS #%d*\n", vid))
			}
			ic := "🟢"
			if !en {
				ic = "🔴"
			}
			sb.WriteString(fmt.Sprintf("  %s `#%d` *%s*\n     %s · %s · *%d* actives\n", ic, id, nm, strings.ToUpper(proto), car, ac))
		}
	}
	sb.WriteString("\n> _Réponds *0* pour menu_")
	return sb.String()
}

func (b *WABot) findText(ctx context.Context, q string) string {
	if q == "" {
		return "⚠️ Usage : `/find id|nom|code|hwid`"
	}
	like := "%" + q + "%"
	rows, err := b.db.Query(ctx, `
		SELECT id, COALESCE(NULLIF(client,''),'—'), COALESCE(server_name,'—'), COALESCE(state,''),
		       COALESCE(used,0), COALESCE(gb,0), COALESCE(code9,''), COALESCE(hwid,''), COALESCE(expires,'—')
		FROM devs_vpn.configs
		WHERE id::text=$1 OR COALESCE(client,'') ILIKE $2 OR COALESCE(code9,'') ILIKE $2 OR COALESCE(hwid,'') ILIKE $2 OR COALESCE(client_uuid,'') ILIKE $2
		ORDER BY id DESC LIMIT 5
	`, q, like)
	if err != nil {
		return "❌ Erreur DB : " + err.Error()
	}
	defer rows.Close()
	var sb strings.Builder
	n := 0
	for rows.Next() {
		var id, used int64
		var gb float64
		var cli, srv, st, code, hw, exp string
		if rows.Scan(&id, &cli, &srv, &st, &used, &gb, &code, &hw, &exp) == nil {
			n++
			pct := 0.0
			if gb > 0 {
				pct = (float64(used) / (gb * 1073741824.0)) * 100.0
			}
			sb.WriteString(cardHeader(fmt.Sprintf("🔍 CONFIG #%d · %s", id, cli)))
			sb.WriteString(fmt.Sprintf("• État : *%s*\n• Serveur : %s\n• Expiration : `%s`\n", st, srv, exp))
			sb.WriteString(fmt.Sprintf("• Trafic : ```%s``` *%s* / %g Go\n", bar(pct, 10), fmtBytes(used), gb))
			if code != "" {
				sb.WriteString(fmt.Sprintf("• Code : ```%s```\n", code))
			}
			if hw != "" {
				sb.WriteString(fmt.Sprintf("• HWID : `%s`\n", hw))
			}
			sb.WriteString(fmt.Sprintf("\n> _`/revoke %d` · `/addgb %d 5` · `/extend %d 7`_\n\n", id, id, id))
		}
	}
	if n == 0 {
		return "⚠️ Aucun résultat pour *" + q + "*."
	}
	return strings.TrimSpace(sb.String())
}

func (b *WABot) createNPV(ctx context.Context, gb float64, days int, label string) string {
	var dupID int64
	if b.db.QueryRow(ctx, `SELECT id FROM devs_vpn.configs WHERE revoked=false AND state IN ('actif','pause') AND LOWER(TRIM(COALESCE(client,'')))=LOWER($1) AND COALESCE(client_uuid,'')<>'' LIMIT 1`, label).Scan(&dupID) == nil {
		return fmt.Sprintf("⚠️ Doublon bloqué : un utilisateur NPV nommé *%s* existe déjà (`#%d`).", label, dupID)
	}
	var srvID, srvPort, vpsID int64
	var srvName, srvHost, srvSni, vlessStr string
	err := b.db.QueryRow(ctx, `
		SELECT s.id, s.name, s.vps_id, s.host, s.port, COALESCE(s.sni,''), COALESCE(s.vless_cfg,'')
		FROM devs_vpn.servers s
		LEFT JOIN (
			SELECT server_id, count(*) AS cnt FROM devs_vpn.configs
			WHERE state='actif' AND NOT COALESCE(revoked,false) AND COALESCE(client_uuid,'')<>''
			GROUP BY server_id
		) c ON c.server_id = s.id
		WHERE s.enabled=true AND lower(s.protocol)='vless' AND lower(COALESCE(s.carrier,''))<>'mtn'
		ORDER BY COALESCE(c.cnt,0) ASC, s.last_ok DESC, s.last_ms ASC, s.id ASC
		LIMIT 1
	`).Scan(&srvID, &srvName, &vpsID, &srvHost, &srvPort, &srvSni, &vlessStr)
	if err != nil {
		return "❌ Aucun serveur VLESS actif."
	}
	if s := b.getSetting(ctx, "super_custom_sni"); s != "" {
		srvSni = s
	}
	if h := b.getSetting(ctx, "super_custom_host"); h != "" {
		srvHost = h
	}
	vc := map[string]any{}
	_ = json.Unmarshal([]byte(vlessStr), &vc)
	wsHost := "devs-vpn-relay-turbo.ai.studio"
	if h, ok := vc["host_hdr"].(string); ok && strings.TrimSpace(h) != "" {
		wsHost = strings.TrimSpace(h)
	}
	path := "/vless"
	if p, ok := vc["path"].(string); ok && strings.TrimSpace(p) != "" {
		path = strings.TrimSpace(p)
	}
	uuid := randUUID()
	code := randCode()
	var newID int64
	err = b.db.QueryRow(ctx, `
		INSERT INTO devs_vpn.configs (
			hwid, server_id, server_name, created, expires, revoked, code, gb, down_mbps, up_mbps,
			plan_name, client, code9, state, used, max_users, online_ts, rev, carrier, admin_id, client_uuid, relay_host
		) VALUES (
			'', $1, $2, to_char(now(),'YYYY-MM-DD HH24:MI:SS'),
			to_char(now() + ($3 || ' days')::interval, 'YYYY-MM-DD HH24:MI:SS'),
			false, '', $4, 0, 0, $5, $6, $7, 'actif', 0, 1, 0, 1, 'orange', 0, $8, $9
		) RETURNING id
	`, srvID, srvName, strconv.Itoa(days), gb, fmt.Sprintf("WA NPV %g Go · %dj", gb, days), label, code, uuid, wsHost).Scan(&newID)
	if err != nil {
		return "❌ Erreur creation : " + err.Error()
	}
	uri := fmt.Sprintf("vless://%s@%s:%d?encryption=none&security=tls&sni=%s&fp=chrome&alpn=http/1.1&allowInsecure=1&verifyPeerCertByName=%s&type=ws&host=%s&path=%s#%s",
		uuid, srvHost, srvPort, url.QueryEscape(srvSni), url.QueryEscape(srvHost), url.QueryEscape(wsHost), url.QueryEscape(path), url.QueryEscape(label))
	return cardHeader(fmt.Sprintf("✅ NPV CRÉÉ · #%d", newID)) + "\n" +
		fmt.Sprintf("• Client : *%s*\n• Serveur : *%s* (VPS #%d)\n• Quota : *%g Go* · Validité : *%dj*\n• Sync Xray : automatique (<12s)\n\n```%s```", label, srvName, vpsID, gb, days, uri)
}

func (b *WABot) createCode(ctx context.Context, kind string, vpsID int, gb float64, days int, label string) string {
	var srvID int64
	var srvName, carrier string
	var err error
	switch kind {
	case "mtn500":
		carrier = "mtn"
		gb = 0.5
		err = b.db.QueryRow(ctx, `SELECT id, name FROM devs_vpn.servers WHERE vps_id=$1 AND enabled=true AND name ILIKE '%RAMAN%' LIMIT 1`, vpsID).Scan(&srvID, &srvName)
	case "mtn1g":
		carrier = "mtn"
		gb = 1.0
		err = b.db.QueryRow(ctx, `SELECT id, name FROM devs_vpn.servers WHERE vps_id=$1 AND enabled=true AND name ILIKE '%MTN1%' LIMIT 1`, vpsID).Scan(&srvID, &srvName)
	case "ossh":
		carrier = "orange"
		err = b.db.QueryRow(ctx, `SELECT id, name FROM devs_vpn.servers WHERE vps_id=$1 AND enabled=true AND name ILIKE '%Orange-SSH%' LIMIT 1`, vpsID).Scan(&srvID, &srvName)
	default:
		carrier = "orange"
		err = b.db.QueryRow(ctx, `SELECT id, name FROM devs_vpn.servers WHERE vps_id=$1 AND enabled=true AND lower(protocol)='vless' AND lower(carrier)='orange' LIMIT 1`, vpsID).Scan(&srvID, &srvName)
	}
	if err != nil {
		return fmt.Sprintf("❌ Serveur %s introuvable sur VPS #%d.", kind, vpsID)
	}
	code := randCode()
	daily := 0.0
	if kind == "mtn500" || kind == "mtn1g" {
		daily = gb
	}
	var newID int64
	err = b.db.QueryRow(ctx, `
		INSERT INTO devs_vpn.configs (
			hwid, server_id, server_name, created, expires, revoked, code, gb, daily_gb, down_mbps, up_mbps,
			plan_name, client, code9, state, used, max_users, online_ts, rev, carrier, admin_id, client_uuid
		) VALUES (
			'', $1, $2, to_char(now(),'YYYY-MM-DD HH24:MI:SS'),
			to_char(now() + ($3 || ' days')::interval, 'YYYY-MM-DD HH24:MI:SS'),
			false, '', $4, $5, 0, 0, $6, $7, $8, 'actif', 0, 1, 0, 1, $9, 0, ''
		) RETURNING id
	`, srvID, srvName, strconv.Itoa(days), gb, daily, fmt.Sprintf("WA %s · %dj", strings.ToUpper(kind), days), label, code, carrier).Scan(&newID)
	if err != nil {
		return "❌ Erreur : " + err.Error()
	}
	return cardHeader(fmt.Sprintf("✅ CODE APP CRÉÉ · #%d", newID)) + "\n" +
		fmt.Sprintf("• Client : *%s*\n• Serveur : *%s* (VPS #%d)\n• Quota : *%g Go* · Validité : *%dj*\n\n```%s```", label, srvName, vpsID, gb, days, code)
}

func (b *WABot) handleCmd(ctx context.Context, text string) string {
	parts := strings.Fields(text)
	if len(parts) == 0 {
		return ""
	}
	cmd := strings.ToLower(parts[0])
	switch cmd {
	case "0", "menu", "/start", "/menu", "/help":
		return menuText()
	case "1", "/status":
		return b.statusText(ctx)
	case "2", "/active":
		return b.activeText(ctx)
	case "3", "/online":
		return b.onlineText(ctx)
	case "4", "/top":
		return b.topText(ctx)
	case "5", "/resellers":
		return b.resellersText(ctx)
	case "6", "/servers":
		return b.serversText(ctx)
	case "8", "/stats":
		return b.statsText(ctx)
	case "7", "/urgence", "/emergency":
		return b.handleUrgence(ctx, parts)
	case "/find":
		return b.findText(ctx, strings.TrimSpace(strings.TrimPrefix(text, parts[0])))
	case "/npv":
		return b.handleWANPVUnified(ctx, parts)
	case "/dev":
		return b.handleWADevUnified(ctx, parts)
	case "/code":
		if len(parts) < 5 {
			return "⚠️ Usage : ```/code orange 2 10 30 Nom```"
		}
		vid, _ := strconv.Atoi(parts[2])
		gb, _ := strconv.ParseFloat(parts[3], 64)
		days, _ := strconv.Atoi(parts[4])
		lbl := "WA-Bot"
		if len(parts) >= 6 {
			lbl = strings.Join(parts[5:], " ")
		}
		return b.createCode(ctx, strings.ToLower(parts[1]), vid, gb, days, lbl)
	case "/revoke":
		if len(parts) < 2 {
			return "⚠️ Usage : `/revoke <id>`"
		}
		id, _ := strconv.ParseInt(parts[1], 10, 64)
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.configs SET revoked=true, state='revoque', online_ts=0, rev=rev+1 WHERE id=$1`, id)
		return fmt.Sprintf("🚫 Config *#%d* révoquée.", id)
	case "/unrevoke":
		if len(parts) < 2 {
			return "⚠️ Usage : `/unrevoke <id>`"
		}
		id, _ := strconv.ParseInt(parts[1], 10, 64)
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.configs SET revoked=false, state='actif', rev=rev+1 WHERE id=$1`, id)
		return fmt.Sprintf("✅ Config *#%d* réactivée.", id)
	case "/addgb":
		if len(parts) < 3 {
			return "⚠️ Usage : `/addgb <id> <gb>`"
		}
		id, _ := strconv.ParseInt(parts[1], 10, 64)
		gb, _ := strconv.ParseFloat(parts[2], 64)
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.configs SET gb=gb+$2, state='actif', revoked=false, rev=rev+1 WHERE id=$1`, id, gb)
		return fmt.Sprintf("✅ *+%g Go* ajoutés à *#%d*.", gb, id)
	case "/extend":
		if len(parts) < 3 {
			return "⚠️ Usage : `/extend <id> <jours>`"
		}
		id, _ := strconv.ParseInt(parts[1], 10, 64)
		days, _ := strconv.Atoi(parts[2])
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.configs SET expires=to_char(GREATEST(now(), COALESCE(NULLIF(expires,'')::timestamp, now())) + ($2 || ' days')::interval,'YYYY-MM-DD HH24:MI:SS'), state='actif', revoked=false, rev=rev+1 WHERE id=$1`, id, strconv.Itoa(days))
		return fmt.Sprintf("⏳ *+%dj* ajoutés à *#%d*.", days, id)
	case "/resetused":
		if len(parts) < 2 {
			return "⚠️ Usage : `/resetused <id>`"
		}
		id, _ := strconv.ParseInt(parts[1], 10, 64)
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.configs SET used=0, state='actif', revoked=false, rev=rev+1 WHERE id=$1`, id)
		return fmt.Sprintf("🔄 Trafic remis à 0 pour *#%d*.", id)
	case "/del":
		if len(parts) < 2 {
			return "⚠️ Usage : `/del <id>`"
		}
		id, _ := strconv.ParseInt(parts[1], 10, 64)
		_, _ = b.db.Exec(ctx, `DELETE FROM devs_vpn.configs WHERE id=$1`, id)
		return fmt.Sprintf("🗑️ Config *#%d* supprimée.", id)
	case "/resadd":
		if len(parts) < 3 {
			return "⚠️ Usage : `/resadd <id> <gb>`"
		}
		id, _ := strconv.ParseInt(parts[1], 10, 64)
		gb, _ := strconv.ParseFloat(parts[2], 64)
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.resellers SET credit_gb=credit_gb+$2 WHERE id=$1`, id, gb)
		return fmt.Sprintf("💰 *+%g Go* ajoutés au revendeur *#%d*.", gb, id)
	case "/kick":
		if len(parts) < 2 {
			return "⚠️ Usage : `/kick <hwid>`"
		}
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.devices SET force_kick=true WHERE hwid=$1`, parts[1])
		return "👢 Kick envoyé à `" + parts[1] + "`"
	case "/ban":
		if len(parts) < 2 {
			return "⚠️ Usage : `/ban <hwid>`"
		}
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.devices SET banned=true, force_kick=true WHERE hwid=$1`, parts[1])
		return "⛔ Appareil banni : `" + parts[1] + "`"
	case "/unban":
		if len(parts) < 2 {
			return "⚠️ Usage : `/unban <hwid>`"
		}
		_, _ = b.db.Exec(ctx, `UPDATE devs_vpn.devices SET banned=false WHERE hwid=$1`, parts[1])
		return "✅ Appareil débanni : `" + parts[1] + "`"
	default:
		if out, ok := b.handleExtendedCmd(ctx, cmd, parts, text); ok {
			return out
		}
		if strings.HasPrefix(text, "/") {
			return "⚠️ Commande inconnue. Envoie *0* (`menu`) ou `/all` pour toutes les commandes."
		}
		return ""
	}
}

func main() {
	dbURL := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	if dbURL == "" {
		log.Fatal("Missing DATABASE_URL")
	}
	admins := map[string]bool{}
	for _, s := range strings.Split(os.Getenv("WA_ADMIN_NUMBERS"), ",") {
		s = strings.TrimSpace(strings.TrimPrefix(s, "+"))
		if s != "" {
			admins[s] = true
		}
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dbURL)
	if err != nil {
		log.Fatalf("pgxpool: %v", err)
	}
	defer pool.Close()
	if err := pool.Ping(ctx); err != nil {
		log.Fatalf("db ping: %v", err)
	}

	container, err := sqlstore.New(ctx, "pgx", dbURL, waLog.Stdout("WA-DB", "WARN", true))
	if err != nil {
		log.Fatalf("sqlstore: %v", err)
	}
	deviceStore, err := container.GetFirstDevice(ctx)
	if err != nil {
		log.Fatalf("get device: %v", err)
	}
	client := whatsmeow.NewClient(deviceStore, waLog.Stdout("WA", "INFO", true))
	bot := &WABot{
		client:  client,
		db:      pool,
		admins:  admins,
		tgToken: strings.TrimSpace(os.Getenv("TG_BOT_TOKEN")),
		tgAdmin: strings.TrimSpace(os.Getenv("TG_ADMIN_IDS")),
	}
	if i := strings.Index(bot.tgAdmin, ","); i > 0 {
		bot.tgAdmin = strings.TrimSpace(bot.tgAdmin[:i])
	}

	client.AddEventHandler(func(evt any) {
		switch v := evt.(type) {
		case *events.Message:
			txt := extractText(v.Message)
			if txt == "" {
				return
			}
			sender := strings.TrimSpace(v.Info.Sender.User)
			// Allow admin (IsFromMe / WA_ADMIN_NUMBERS) OR reseller /login & authenticated resellers
			if bot.isAllowed(v) {
				go func() {
					cctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
					defer cancel()
					if out := bot.handleCmd(cctx, txt); out != "" {
						bot.reply(v.Info.Chat, out)
					}
				}()
				return
			}
			if v.Info.IsFromMe || v.Info.IsGroup {
				return
			}
			go func() {
				cctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				parts := strings.Fields(txt)
				if len(parts) == 0 {
					return
				}
				if strings.ToLower(parts[0]) == "/login" {
					if len(parts) < 3 {
						bot.reply(v.Info.Chat, "Usage : `/login identifiant motdepasse`")
						return
					}
					var rid int64
					var hash string
					var en bool
					if bot.db.QueryRow(cctx, `SELECT id, COALESCE(password_hash,''), COALESCE(enabled,true) FROM devs_vpn.resellers WHERE username=$1`, parts[1]).Scan(&rid, &hash, &en) != nil || !en || !verifyPBKDF2WA(parts[2], hash) {
						bot.reply(v.Info.Chat, "❌ Identifiants invalides ou compte désactivé.")
						return
					}
					bot.setWAResellerSession(cctx, sender, rid)
					bot.reply(v.Info.Chat, bot.waResellerMenu(cctx, rid))
					return
				}
				if rid := bot.getWAResellerSession(cctx, sender); rid > 0 {
					if out := bot.handleWAResellerCmd(cctx, sender, rid, txt); out != "" {
						bot.reply(v.Info.Chat, out)
					}
				}
			}()
		}
	})

	if client.Store.ID == nil {
		qrChan, _ := client.GetQRChannel(ctx)
		if err := client.Connect(); err != nil {
			log.Fatalf("wa connect: %v", err)
		}
		qrSent := false
		for evt := range qrChan {
			if evt.Event == "code" {
				log.Printf("[WA QR] New pairing code generated (%d chars)", len(evt.Code))
				if err := qrcode.WriteFile(evt.Code, qrcode.Medium, 360, "/opt/devsvpn-wabot/qr.png"); err == nil && !qrSent {
					qrSent = true
					bot.sendQRToTelegram("/opt/devsvpn-wabot/qr.png")
				}
			} else {
				log.Printf("[WA QR] event=%s", evt.Event)
			}
		}
	} else {
		if err := client.Connect(); err != nil {
			log.Fatalf("wa connect: %v", err)
		}
		log.Printf("Devs-Panel WhatsApp Bot v2.0 connected as %s", client.Store.ID.String())
	}
	go bot.startGroupScheduler()

	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt, syscall.SIGTERM)
	<-c
	client.Disconnect()
}
