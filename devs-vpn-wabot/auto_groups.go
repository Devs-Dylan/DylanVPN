package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"go.mau.fi/whatsmeow/proto/waE2E"
	"go.mau.fi/whatsmeow/types"
	"google.golang.org/protobuf/proto"
)

type waGroupInfo struct {
	JID  string `json:"jid"`
	Name string `json:"name"`
	Size int    `json:"size"`
}

var defaultPromoMessages = []string{
	"🚀 *DEVS-VPN · CONNEXION RAPIDE & STABLE*\n\nProfite d'une connexion fluide pour le streaming, les téléchargements et tes apps quotidiennes.\n\n📱 Android (32 & 64 bits) · 💻 Windows · 🐧 Linux · 🍓 Raspberry Pi\n\n> _Besoin d'un forfait privé ou d'un compte revendeur ? Contacte l'admin !_ ",
	"🔥 *ASTUCE DEVS-VPN*\n\nPense à appuyer sur *Synchroniser* dans l'application pour recevoir tes nouvelles configs et profiter des dernières routes de secours automatiques.\n\n⚡ Basculement multi-SNI intelligent · Protection anti-coupure.",
	"💼 *DEVENIR REVENDEUR DEVS-VPN*\n\nTu veux générer tes propres codes et liens NPV avec ton crédit dédié ?\n\n✅ Portail revendeur en ligne\n✅ Solde Go temps réel\n✅ Support rapide\n\n> _Écris en privé à l'admin pour ouvrir ton accès !_ ",
	"🎁 *RESTE ACTIF DANS LE GROUPE !*\n\nChaque jour, un code *Devs-Vpn* à quota partagé est offert ici (nombre de places limité — premier arrivé, premier servi !).\n\n⏱️ Active les notifications du groupe pour ne rien rater !",
	"🛡️ *POURQUOI CHOISIR DEVS-VPN ?*\n\n• Serveurs multi-VPS équilibrés\n• Application légère avec moteur Go haute vitesse\n• Partage local Wi-Fi / port dédié sur PC\n• Mises à jour régulières\n\n> _Bonne navigation à tous !_ ",
}

func (b *WABot) syncJoinedGroups(ctx context.Context) ([]waGroupInfo, error) {
	groups, err := b.client.GetJoinedGroups(ctx)
	if err != nil {
		return nil, err
	}
	list := make([]waGroupInfo, 0, len(groups))
	for _, g := range groups {
		nm := strings.TrimSpace(g.Name)
		if nm == "" {
			nm = g.JID.User
		}
		list = append(list, waGroupInfo{
			JID:  g.JID.String(),
			Name: nm,
			Size: len(g.Participants),
		})
	}
	raw, _ := json.Marshal(list)
	b.setSetting(ctx, "wa_groups_cache", string(raw))
	b.setSetting(ctx, "wa_groups_sync_ts", strconv.FormatInt(time.Now().Unix(), 10))
	return list, nil
}

func (b *WABot) targetGroupJIDs(ctx context.Context) []types.JID {
	raw := b.getSetting(ctx, "wa_target_groups")
	if raw == "" {
		return nil
	}
	var out []types.JID
	for _, s := range strings.Split(raw, ",") {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if j, err := types.ParseJID(s); err == nil {
			out = append(out, j)
		}
	}
	return out
}

func (b *WABot) createDailySharedCode(ctx context.Context) (string, string, error) {
	// Réutiliser le code promo actif tant qu'il n'est ni expiré, ni épuisé, ni révoqué
	var existingID int64
	var existingSrv, existingCode, existingExp string
	var existingGB float64
	var existingUsed int64
	var existingMax int
	err := b.db.QueryRow(ctx, `
		SELECT id, COALESCE(server_name,''), COALESCE(code9,''), COALESCE(gb,0), COALESCE(used,0), COALESCE(max_users,0), COALESCE(expires,'')
		FROM devs_vpn.configs
		WHERE plan_name = 'Promo Quotidienne'
		  AND state = 'actif'
		  AND NOT COALESCE(revoked, false)
		  AND COALESCE(code9, '') <> ''
		  AND (COALESCE(gb,0) <= 0 OR COALESCE(used,0) < gb * 1073741824)
		  AND (COALESCE(expires,'') = '' OR expires > to_char(now() AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS'))
		ORDER BY id DESC
		LIMIT 1
	`).Scan(&existingID, &existingSrv, &existingCode, &existingGB, &existingUsed, &existingMax, &existingExp)
	if err == nil && existingCode != "" {
		usedGB := float64(existingUsed) / 1073741824.0
		remGB := existingGB - usedGB
		if remGB < 0 {
			remGB = 0
		}
		expTxt := "Illimité"
		if existingExp != "" {
			expTxt = existingExp + " UTC"
		}
		quotaLine := fmt.Sprintf("*%.2f Go restants* / %g Go", remGB, existingGB)
		if existingGB <= 0 {
			quotaLine = "*Illimité*"
		}
		msg := cardHeader("🎁 CODE GRATUIT ACTIF") + "\n" +
			"Voici le code *Devs-Vpn* actuellement actif pour le groupe :\n\n" +
			fmt.Sprintf("• Quota partagé : %s\n", quotaLine) +
			fmt.Sprintf("• Expire : *%s*\n", expTxt) +
			fmt.Sprintf("• Places max : *%d appareils*\n", existingMax) +
			fmt.Sprintf("• Serveur : *%s*\n\n", existingSrv) +
			"```" + existingCode + "```\n\n" +
			"> _♻️ Même code actif tant qu'il n'est pas expiré ou épuisé ! Ouvre Devs-Vpn → Importer un code 🔥_"
		b.logAudit(ctx, "wa_daily_code_reuse", fmt.Sprintf("#%d", existingID), fmt.Sprintf("%.2f/%gGo max=%d", remGB, existingGB, existingMax))
		return existingCode, msg, nil
	}

	gb, err := strconv.ParseFloat(strings.ReplaceAll(b.getSetting(ctx, "wa_daily_gb"), ",", "."), 64)
	if err != nil || gb <= 0 {
		gb = 5.0
	}
	hrs, err := strconv.Atoi(b.getSetting(ctx, "wa_daily_hours"))
	if err != nil || hrs <= 0 {
		hrs = 24
	}
	maxU, err := strconv.Atoi(b.getSetting(ctx, "wa_daily_max_users"))
	if err != nil || maxU <= 0 {
		maxU = 20
	}

	var srvID, vpsID int64
	var srvName string
	err = b.db.QueryRow(ctx, `
		SELECT s.id, s.name, COALESCE(s.vps_id,2)
		FROM devs_vpn.servers s
		LEFT JOIN (
			SELECT server_id, count(*) AS cnt FROM devs_vpn.configs
			WHERE state='actif' AND NOT COALESCE(revoked,false)
			GROUP BY server_id
		) c ON c.server_id = s.id
		WHERE s.enabled=true AND lower(s.protocol)='vless' AND lower(COALESCE(s.carrier,''))<>'mtn'
		ORDER BY COALESCE(c.cnt,0) ASC, s.last_ok DESC, s.id ASC
		LIMIT 1
	`).Scan(&srvID, &srvName, &vpsID)
	if err != nil {
		return "", "", fmt.Errorf("aucun serveur actif")
	}

	code := randCode()
	exp := time.Now().UTC().Add(time.Duration(hrs) * time.Hour).Format("2006-01-02 15:04:05")
	lbl := "Promo Groupe " + time.Now().Format("02/01")
	var newID int64
	err = b.db.QueryRow(ctx, `
		INSERT INTO devs_vpn.configs (
			hwid, server_id, server_name, created, expires, revoked, code, gb,
			down_mbps, up_mbps, plan_name, client, code9, state, used, max_users,
			online_ts, rev, carrier, admin_id, client_uuid, quota_mode
		) VALUES (
			'', $1, $2, to_char(now(),'YYYY-MM-DD HH24:MI:SS'), $3, false, '', $4,
			0, 0, 'Promo Quotidienne', $5, $6, 'actif', 0, $7,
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
	msg := cardHeader("🎁 CODE GRATUIT DU JOUR") + "\n" +
		"Voici le code *Devs-Vpn* offert au groupe aujourd'hui !\n\n" +
		fmt.Sprintf("• Quota partagé : *%g Go*\n", gb) +
		fmt.Sprintf("• Validité : *%s*\n", durTxt) +
		fmt.Sprintf("• Places max : *%d appareils*\n", maxU) +
		fmt.Sprintf("• Serveur : *%s*\n\n", srvName) +
		"```" + code + "```\n\n" +
		"> _Ouvre Devs-Vpn → Importer un code et colle le code ci-dessus ! Premier arrivé, premier servi 🔥_"
	b.logAudit(ctx, "wa_daily_code", fmt.Sprintf("#%d", newID), fmt.Sprintf("%gGo %s max=%d", gb, durTxt, maxU))
	return code, msg, nil
}

func (b *WABot) broadcastToTargetGroups(ctx context.Context, text string) int {
	jids := b.targetGroupJIDs(ctx)
	sent := 0
	for _, j := range jids {
		sctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		_, err := b.client.SendMessage(sctx, j, &waE2E.Message{
			Conversation: proto.String(text),
		})
		cancel()
		if err != nil {
			log.Printf("[wa group send err] %s: %v", j.String(), err)
			continue
		}
		sent++
		time.Sleep(1500 * time.Millisecond)
	}
	return sent
}

func (b *WABot) nextPromoMessage(ctx context.Context) string {
	custom := strings.TrimSpace(b.getSetting(ctx, "wa_promo_custom"))
	if custom != "" {
		return custom
	}
	idx, _ := strconv.Atoi(b.getSetting(ctx, "wa_promo_idx"))
	msg := defaultPromoMessages[idx%len(defaultPromoMessages)]
	b.setSetting(ctx, "wa_promo_idx", strconv.Itoa((idx+1)%len(defaultPromoMessages)))
	return msg
}

func (b *WABot) startGroupScheduler() {
	// Wait briefly for WhatsApp connection to settle
	time.Sleep(12 * time.Second)
	{
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		if _, err := b.syncJoinedGroups(ctx); err != nil {
			log.Printf("[wa groups initial sync err] %v", err)
		}
		cancel()
	}

	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()
	lastSync := time.Now()
	for range ticker.C {
		if !b.client.IsConnected() {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)

		// Refresh joined groups every 10 minutes
		if time.Since(lastSync) > 10*time.Minute {
			lastSync = time.Now()
			_, _ = b.syncJoinedGroups(ctx)
		}

		// Handle instant triggers from Telegram (@paneldevs_bot)
		if b.getSetting(ctx, "wa_trigger_sync") == "1" {
			b.setSetting(ctx, "wa_trigger_sync", "0")
			_, _ = b.syncJoinedGroups(ctx)
		}
		if b.getSetting(ctx, "wa_trigger_code") == "1" {
			b.setSetting(ctx, "wa_trigger_code", "0")
			if len(b.targetGroupJIDs(ctx)) > 0 {
				if _, msg, err := b.createDailySharedCode(ctx); err == nil {
					n := b.broadcastToTargetGroups(ctx, msg)
					log.Printf("[wa trigger code] sent to %d group(s)", n)
				}
			}
		}
		if b.getSetting(ctx, "wa_trigger_promo") == "1" {
			b.setSetting(ctx, "wa_trigger_promo", "0")
			if len(b.targetGroupJIDs(ctx)) > 0 {
				n := b.broadcastToTargetGroups(ctx, b.nextPromoMessage(ctx))
				log.Printf("[wa trigger promo] sent to %d group(s)", n)
			}
		}

		// Scheduled daily code drop
		now := time.Now()
		today := now.Format("2006-01-02")
		if b.getSetting(ctx, "wa_daily_enabled") == "1" && len(b.targetGroupJIDs(ctx)) > 0 {
			hourStr := b.getSetting(ctx, "wa_daily_hour")
			if hourStr == "" {
				hourStr = "09:00"
			}
			curHHMM := now.Format("15:04")
			if curHHMM >= hourStr && b.getSetting(ctx, "wa_daily_last_day") != today {
				b.setSetting(ctx, "wa_daily_last_day", today)
				if _, msg, err := b.createDailySharedCode(ctx); err == nil {
					n := b.broadcastToTargetGroups(ctx, msg)
					log.Printf("[wa daily code] sent to %d group(s)", n)
				}
			}
		}

		// Scheduled community promo posts (every N hours, default 6h)
		if b.getSetting(ctx, "wa_promo_enabled") == "1" && len(b.targetGroupJIDs(ctx)) > 0 {
			ivH, err := strconv.Atoi(b.getSetting(ctx, "wa_promo_interval_h"))
			if err != nil || ivH <= 0 {
				ivH = 6
			}
			lastTs, _ := strconv.ParseInt(b.getSetting(ctx, "wa_promo_last_ts"), 10, 64)
			if now.Unix()-lastTs >= int64(ivH)*3600 {
				b.setSetting(ctx, "wa_promo_last_ts", strconv.FormatInt(now.Unix(), 10))
				n := b.broadcastToTargetGroups(ctx, b.nextPromoMessage(ctx))
				log.Printf("[wa scheduled promo] sent to %d group(s)", n)
			}
		}

		cancel()
	}
}
