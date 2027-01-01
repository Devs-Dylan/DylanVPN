package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math/rand"
	"mime/multipart"
	"net/http"
	"os"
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
	"<b>🚀 DEVS-VPN · VITESSE &amp; STABILITÉ</b>\n<code>" + divider + "</code>\n\nStreaming HD, téléchargements rapides, jeux en ligne et réseaux sociaux sans coupure.\n\n📱 Android (32 &amp; 64 bits) · 💻 Windows · 🐧 Linux · 🍓 Raspberry Pi\n\n<i>Besoin d'un forfait privé ? Contacte l'admin !</i>",
	"<b>🔥 ASTUCE DU JOUR · DEVS-VPN</b>\n<code>" + divider + "</code>\n\nAppuie sur <b>Synchroniser</b> dans l'application pour récupérer tes dernières configs et activer le basculement multi-SNI automatique.\n\n⚡ Si une route ralentit, l'app change toute seule !",
	"<b>💼 DEVIENS REVENDEUR DEVS-VPN</b>\n<code>" + divider + "</code>\n\nCrée tes propres codes et liens NPV en toute autonomie :\n✅ Portail revendeur 24/7\n✅ Solde Go temps réel\n✅ Support rapide &amp; fiable\n\n<i>Écris en privé à l'admin pour ouvrir ton accès !</i>",
	"<b>🎁 CODE GRATUIT CHAQUE JOUR !</b>\n<code>" + divider + "</code>\n\nReste actif dans le canal : un code <b>Devs-Vpn à quota partagé</b> tombe tous les jours !\n\n⏱️ Premier arrivé, premier servi — active les notifications !",
	"<b>🛡️ POURQUOI DEVS-VPN ?</b>\n<code>" + divider + "</code>\n\n• Serveurs multi-VPS équilibrés\n• Moteur Go haute performance\n• Partage local Wi-Fi / port dédié sur PC\n• Mises à jour régulières\n\n<i>Bonne navigation à la team !</i>",
	"<b>⚡ CHALLENGE VITESSE</b>\n<code>" + divider + "</code>\n\nBalance ta capture de Speedtest Devs-Vpn dans le groupe / commentaires ! Qui a le meilleur débit aujourd'hui ? 🏆",
	"<b>💻 ASTUCE PC &amp; PARTAGE</b>\n<code>" + divider + "</code>\n\nSur Devs-Vpn Windows &amp; Linux, active le <b>partage local</b> pour ouvrir un port dédié : tous tes appareils connectés passent directement par le tunnel VPN !",
	"<b>👑 OFFRE SPÉCIALE TEAM</b>\n<code>" + divider + "</code>\n\nPlus on est nombreux, plus les codes gratuits quotidiens sont gros ! Partage le canal avec tes amis pour débloquer des drops de <b>10 Go+</b> 🔥",
}

type tgPollSpec struct {
	Question string
	Options  []string
}

var tgPolls = []tgPollSpec{
	{"📶 Quel opérateur utilises-tu le plus ?", []string{"🟠 Orange", "🟡 MTN", "🔵 Les deux"}},
	{"🎁 Quel code gratuit veux-tu demain ?", []string{"🟠 Orange 5 Go", "🟡 MTN 1 Go", "⚡ Partagé 10 Go (team)"}},
	{"⚡ Comment trouves-tu la vitesse Devs-Vpn ?", []string{"🔥 Ultra rapide", "👍 Très stable", "🙂 Correcte"}},
	{"📱 Tu utilises Devs-Vpn sur quel appareil ?", []string{"Android", "Windows PC", "Linux / Raspberry", "Plusieurs"}},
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
	for i := range list {
		if list[i].ID == chatID {
			if list[i].Title == title && list[i].Type == chatType {
				return
			}
			list[i].Title = title
			list[i].Type = chatType
			raw, _ := json.Marshal(list)
			_ = b.setSetting(ctx, "tg_groups_cache", string(raw))
			return
		}
	}
	list = append(list, tgGroupCached{ID: chatID, Title: title, Type: chatType})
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

func (b *Bot) saveStickerID(ctx context.Context, fileID string) int {
	fileID = strings.TrimSpace(fileID)
	if fileID == "" {
		return 0
	}
	var list []string
	_ = json.Unmarshal([]byte(b.getSetting(ctx, "tg_sticker_ids")), &list)
	for _, id := range list {
		if id == fileID {
			return len(list)
		}
	}
	list = append(list, fileID)
	if len(list) > 50 {
		list = list[len(list)-50:]
	}
	raw, _ := json.Marshal(list)
	_ = b.setSetting(ctx, "tg_sticker_ids", string(raw))
	return len(list)
}

func (b *Bot) getStickerIDs(ctx context.Context) []string {
	var list []string
	_ = json.Unmarshal([]byte(b.getSetting(ctx, "tg_sticker_ids")), &list)
	return list
}

func (b *Bot) sendSticker(chatID int64, fileID string) {
	_ = b.call("sendSticker", map[string]any{
		"chat_id": chatID,
		"sticker": fileID,
	}, nil)
}

func (b *Bot) pickBannerPath() string {
	candidates := []string{}
	if entries, err := os.ReadDir("/opt/devsvpn-tgbot/banners"); err == nil {
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			nm := strings.ToLower(e.Name())
			if strings.HasSuffix(nm, ".jpg") || strings.HasSuffix(nm, ".jpeg") || strings.HasSuffix(nm, ".png") {
				candidates = append(candidates, "/opt/devsvpn-tgbot/banners/"+e.Name())
			}
		}
	}
	if len(candidates) > 0 {
		return candidates[rand.Intn(len(candidates))]
	}
	return "/opt/devsvpn-tgbot/bot-logo.jpg"
}

func (b *Bot) sendBannerPhoto(chatID int64, caption string, kb *tgMarkup) bool {
	logoPath := b.pickBannerPath()
	f, err := os.Open(logoPath)
	if err != nil {
		b.send(chatID, caption, kb)
		return false
	}
	defer f.Close()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("chat_id", strconv.FormatInt(chatID, 10))
	_ = mw.WriteField("caption", caption)
	_ = mw.WriteField("parse_mode", "HTML")
	if kb != nil {
		kbRaw, _ := json.Marshal(kb)
		_ = mw.WriteField("reply_markup", string(kbRaw))
	}
	part, err := mw.CreateFormFile("photo", "devsvpn.jpg")
	if err != nil {
		b.send(chatID, caption, kb)
		return false
	}
	_, _ = io.Copy(part, f)
	_ = mw.Close()

	req, err := http.NewRequest("POST", b.apiBase+"/sendPhoto", &buf)
	if err != nil {
		b.send(chatID, caption, kb)
		return false
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	resp, err := b.client.Do(req)
	if err != nil {
		b.send(chatID, caption, kb)
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode < 300
}

func (b *Bot) sendPoll(chatID int64, p tgPollSpec) {
	_ = b.call("sendPoll", map[string]any{
		"chat_id":      chatID,
		"question":     p.Question,
		"options":      p.Options,
		"is_anonymous": true,
	}, nil)
}

func (b *Bot) promoKB() *tgMarkup {
	return &tgMarkup{InlineKeyboard: [][]tgButton{
		{{Text: "📥 Télécharger Devs-Vpn", URL: "https://vpn.devs-dylan.site:8443/"}},
	}}
}

func (b *Bot) createTGDailySharedCode(ctx context.Context) (string, string, error) {
	// Réutiliser le code promo actif tant qu'il n'est ni expiré, ni épuisé, ni révoqué
	var existingID int64
	var existingSrv, existingCode, existingExp string
	var existingGB float64
	var existingUsed int64
	var existingMax int
	err := b.db.QueryRow(ctx, `
		SELECT id, COALESCE(server_name,''), COALESCE(code9,''), COALESCE(gb,0), COALESCE(used,0), COALESCE(max_users,0), COALESCE(expires,'')
		FROM devs_vpn.configs
		WHERE plan_name = 'Promo Quotidienne TG'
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
		quotaLine := fmt.Sprintf("<b>%.2f Go restants</b> / %g Go", remGB, existingGB)
		if existingGB <= 0 {
			quotaLine = "<b>Illimité</b>"
		}
		msg := fmt.Sprintf(
			"<b>🎁 CODE GRATUIT ACTIF · DEVS-VPN</b>\n<code>%s</code>\n\n"+
				"• Quota partagé : %s\n"+
				"• Expire : <b>%s</b>\n"+
				"• Places max : <b>%d appareils</b>\n"+
				"• Serveur : <b>%s</b>\n\n"+
				"<code>%s</code>\n\n"+
				"<i>♻️ Même code actif tant qu'il n'est pas expiré ou épuisé ! Ouvre Devs-Vpn → Importer un code 🔥</i>",
			divider, quotaLine, htmlEsc(expTxt), existingMax, htmlEsc(existingSrv), existingCode,
		)
		b.logAudit(ctx, "tg_daily_code_reuse", fmt.Sprintf("#%d", existingID), fmt.Sprintf("%.2f/%gGo max=%d", remGB, existingGB, existingMax))
		return existingCode, msg, nil
	}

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

func (b *Bot) getCustomPromos(ctx context.Context) []string {
	var list []string
	_ = json.Unmarshal([]byte(b.getSetting(ctx, "tg_custom_promos")), &list)
	return list
}

func (b *Bot) addCustomPromo(ctx context.Context, msg string) int {
	list := b.getCustomPromos(ctx)
	list = append(list, strings.TrimSpace(msg))
	if len(list) > 30 {
		list = list[len(list)-30:]
	}
	raw, _ := json.Marshal(list)
	_ = b.setSetting(ctx, "tg_custom_promos", string(raw))
	return len(list)
}

func (b *Bot) nextTGPromoMessage(ctx context.Context) string {
	customs := b.getCustomPromos(ctx)
	if len(customs) > 0 {
		idx, _ := strconv.Atoi(b.getSetting(ctx, "tg_promo_idx"))
		msg := customs[idx%len(customs)]
		_ = b.setSetting(ctx, "tg_promo_idx", strconv.Itoa((idx+1)%len(customs)))
		return msg
	}
	idx, _ := strconv.Atoi(b.getSetting(ctx, "tg_promo_idx"))
	msg := tgPromoMessages[idx%len(tgPromoMessages)]
	_ = b.setSetting(ctx, "tg_promo_idx", strconv.Itoa((idx+1)%len(tgPromoMessages)))
	return msg
}

func (b *Bot) sendToTGGroup(ctx context.Context, chatID int64, text string) {
	kb := b.promoKB()
	stickers := b.getStickerIDs(ctx)
	if len(stickers) > 0 {
		b.sendSticker(chatID, stickers[rand.Intn(len(stickers))])
		time.Sleep(250 * time.Millisecond)
	}
	b.sendBannerPhoto(chatID, text, kb)
}

func (b *Bot) broadcastTGGroups(ctx context.Context, text string) int {
	ids := b.tgTargetGroupIDs(ctx)
	sent := 0
	for _, id := range ids {
		b.sendToTGGroup(ctx, id, text)
		sent++
		time.Sleep(300 * time.Millisecond)
	}
	return sent
}

func (b *Bot) broadcastTGPoll(ctx context.Context) int {
	ids := b.tgTargetGroupIDs(ctx)
	p := tgPolls[rand.Intn(len(tgPolls))]
	sent := 0
	for _, id := range ids {
		b.sendPoll(id, p)
		sent++
		time.Sleep(300 * time.Millisecond)
	}
	return sent
}

func (b *Bot) broadcastTGSticker(ctx context.Context) int {
	stickers := b.getStickerIDs(ctx)
	if len(stickers) == 0 {
		return 0
	}
	ids := b.tgTargetGroupIDs(ctx)
	s := stickers[rand.Intn(len(stickers))]
	sent := 0
	for _, id := range ids {
		b.sendSticker(id, s)
		sent++
		time.Sleep(250 * time.Millisecond)
	}
	return sent
}

func (b *Bot) getTGMemberCount(chatID int64) (int, error) {
	var resp struct {
		Ok     bool `json:"ok"`
		Result int  `json:"result"`
	}
	err := b.call("getChatMemberCount", map[string]any{"chat_id": chatID}, &resp)
	if err != nil {
		return 0, err
	}
	if !resp.Ok {
		return 0, fmt.Errorf("réponse Telegram invalide")
	}
	return resp.Result, nil
}

func (b *Bot) tgGoalChatID(ctx context.Context) int64 {
	if s := strings.TrimSpace(b.getSetting(ctx, "tg_goal_chat_id")); s != "" {
		if id, err := strconv.ParseInt(s, 10, 64); err == nil && id < 0 {
			return id
		}
	}
	ids := b.tgTargetGroupIDs(ctx)
	if len(ids) > 0 {
		return ids[0]
	}
	return 0
}

type tgGoalRule struct {
	Enabled   bool `json:"enabled"`
	Base      int  `json:"base"`
	Target    int  `json:"target"`
	Triggered bool `json:"triggered"`
}

func (b *Bot) getTGGoalsMap(ctx context.Context) map[string]tgGoalRule {
	out := map[string]tgGoalRule{}
	_ = json.Unmarshal([]byte(b.getSetting(ctx, "tg_goals_map")), &out)
	// Migration douce depuis l'ancienne règle unique si présente
	if len(out) == 0 && b.getSetting(ctx, "tg_goal_enabled") == "1" {
		cid := b.tgGoalChatID(ctx)
		if cid != 0 {
			out[strconv.FormatInt(cid, 10)] = tgGoalRule{
				Enabled:   true,
				Base:      atoiSafe(b.getSetting(ctx, "tg_goal_base"), 0),
				Target:    atoiSafe(b.getSetting(ctx, "tg_goal_target"), 0),
				Triggered: b.getSetting(ctx, "tg_goal_triggered") == "1",
			}
			b.saveTGGoalsMap(ctx, out)
			_ = b.setSetting(ctx, "tg_goal_enabled", "0")
		}
	}
	return out
}

func (b *Bot) saveTGGoalsMap(ctx context.Context, m map[string]tgGoalRule) {
	raw, _ := json.Marshal(m)
	_ = b.setSetting(ctx, "tg_goals_map", string(raw))
}

func (b *Bot) tgGroupTitle(ctx context.Context, chatID int64) string {
	var groups []tgGroupCached
	_ = json.Unmarshal([]byte(b.getSetting(ctx, "tg_groups_cache")), &groups)
	for _, g := range groups {
		if g.ID == chatID && strings.TrimSpace(g.Title) != "" {
			return g.Title
		}
	}
	return fmt.Sprintf("%d", chatID)
}

func (b *Bot) applyTGGoalRuleFor(ctx context.Context, chatID int64, arg string) (string, error) {
	arg = strings.TrimSpace(strings.ToLower(arg))
	key := strconv.FormatInt(chatID, 10)
	title := b.tgGroupTitle(ctx, chatID)
	goals := b.getTGGoalsMap(ctx)

	if arg == "off" || arg == "stop" || arg == "0" || arg == "non" {
		delete(goals, key)
		b.saveTGGoalsMap(ctx, goals)
		b.logAudit(ctx, "tg_goal_off", key, "règle membres désactivée")
		return fmt.Sprintf("🔴 <b>%s</b> : objectif désactivé.", htmlEsc(title)), nil
	}
	cur, err := b.getTGMemberCount(chatID)
	if err != nil {
		return "", fmt.Errorf("%s : impossible de lire les membres (%v)", title, err)
	}
	var target int
	if strings.HasPrefix(arg, "+") {
		delta, err := strconv.Atoi(strings.TrimPrefix(arg, "+"))
		if err != nil || delta <= 0 {
			return "", fmt.Errorf("format invalide : utilise <code>+10</code>, <code>50</code> ou <code>off</code>")
		}
		target = cur + delta
	} else {
		n, err := strconv.Atoi(arg)
		if err != nil || n <= 0 {
			return "", fmt.Errorf("format invalide : utilise <code>+10</code>, <code>50</code> ou <code>off</code>")
		}
		target = n
	}
	goals[key] = tgGoalRule{
		Enabled:   true,
		Base:      cur,
		Target:    target,
		Triggered: false,
	}
	b.saveTGGoalsMap(ctx, goals)
	rem := target - cur
	if rem < 0 {
		rem = 0
	}
	b.logAudit(ctx, "tg_goal_set", key, fmt.Sprintf("cur=%d target=%d", cur, target))
	return fmt.Sprintf("🎯 <b>%s</b> : <b>%d / %d</b> (+%d restant(s))", htmlEsc(title), cur, target, rem), nil
}

func (b *Bot) applyTGGoalRule(ctx context.Context, arg string) (string, error) {
	ids := b.tgTargetGroupIDs(ctx)
	if len(ids) == 0 {
		return "", fmt.Errorf("aucun groupe/canal TG sélectionné (va dans /tgauto → Choisir les groupes TG)")
	}
	var lines []string
	var errs []string
	for _, id := range ids {
		line, err := b.applyTGGoalRuleFor(ctx, id, arg)
		if err != nil {
			errs = append(errs, err.Error())
		} else {
			lines = append(lines, "• "+line)
		}
	}
	if len(lines) == 0 {
		return "", fmt.Errorf("%s", strings.Join(errs, " | "))
	}
	out := "<b>🎯 RÈGLE OBJECTIF MEMBRES MISE À JOUR</b>\n<code>" + divider + "</code>\n\n" + strings.Join(lines, "\n")
	if len(errs) > 0 {
		out += "\n\n<i>⚠️ Ignoré(s) : " + htmlEsc(strings.Join(errs, " · ")) + "</i>"
	}
	return out, nil
}

func (b *Bot) tgGoalsOverviewText(ctx context.Context) string {
	ids := b.tgTargetGroupIDs(ctx)
	if len(ids) == 0 {
		return "🎯 <b>OBJECTIFS MEMBRES</b>\n\n<i>Aucun groupe/canal TG sélectionné.</i>"
	}
	goals := b.getTGGoalsMap(ctx)
	var lines []string
	for _, id := range ids {
		key := strconv.FormatInt(id, 10)
		title := htmlEsc(b.tgGroupTitle(ctx, id))
		g, exists := goals[key]
		cur, err := b.getTGMemberCount(id)
		curTxt := "?"
		if err == nil {
			curTxt = strconv.Itoa(cur)
		}
		if exists && g.Enabled {
			rem := g.Target - cur
			if rem < 0 {
				rem = 0
			}
			lines = append(lines, fmt.Sprintf("• 🟢 <b>%s</b> (<code>%d</code>) : %s / <b>%d</b> (+%d)", title, id, curTxt, g.Target, rem))
		} else {
			lines = append(lines, fmt.Sprintf("• 🔴 <b>%s</b> (<code>%d</code>) : %s membre(s) · <i>libre</i>", title, id, curTxt))
		}
	}
	return "<b>🎯 OBJECTIFS MEMBRES PAR GROUPE</b>\n<code>" + divider + "</code>\n\n" +
		strings.Join(lines, "\n") +
		"\n\n<b>Exemples :</b>\n" +
		"• Tous les groupes : <code>/tggoal +10</code> · <code>/tggoal 50</code> · <code>/tggoal off</code>\n" +
		"• Un seul groupe : <code>/tggoal -100XXXX +10</code> · <code>/tggoal -100XXXX off</code>"
}

func (b *Bot) tgGoalAnnouncementFor(cur, target int) string {
	rem := target - cur
	if rem < 0 {
		rem = 0
	}
	pct := 0
	if target > 0 {
		pct = cur * 100 / target
		if pct > 100 {
			pct = 100
		}
	}
	filled := pct / 10
	if filled > 10 {
		filled = 10
	}
	bar := strings.Repeat("█", filled) + strings.Repeat("░", 10-filled)
	return fmt.Sprintf(
		"<b>🎯 DÉFI DE LA COMMUNAUTÉ · DEVS-VPN</b>\n<code>%s</code>\n\n"+
			"Pour débloquer le prochain <b>code gratuit Devs-Vpn</b> ici :\n\n"+
			"👥 Membres actuels : <b>%d / %d</b>\n"+
			"📊 Progression : <code>%s</code> <b>%d%%</b>\n"+
			"🔥 Il manque seulement : <b>+%d membre(s)</b> !\n\n"+
			"<i>Partage le lien du canal / groupe à tes amis — dès qu'on atteint <b>%d</b>, le bot balance le code automatiquement !</i>",
		divider, cur, target, bar, pct, rem, target,
	)
}

func (b *Bot) broadcastTGGoalAnnouncements(ctx context.Context) int {
	goals := b.getTGGoalsMap(ctx)
	sent := 0
	for _, id := range b.tgTargetGroupIDs(ctx) {
		g, ok := goals[strconv.FormatInt(id, 10)]
		if !ok || !g.Enabled || g.Target <= 0 {
			continue
		}
		cur, err := b.getTGMemberCount(id)
		if err != nil {
			continue
		}
		b.sendToTGGroup(ctx, id, b.tgGoalAnnouncementFor(cur, g.Target))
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
	ivM := orDefault(b.getSetting(ctx, "tg_promo_interval_m"), "45")
	customs := b.getCustomPromos(ctx)
	stickers := b.getStickerIDs(ctx)

	goals := b.getTGGoalsMap(ctx)
	activeGoals := 0
	var goalPreviews []string
	for _, id := range b.tgTargetGroupIDs(ctx) {
		g, ok := goals[strconv.FormatInt(id, 10)]
		if !ok || !g.Enabled || g.Target <= 0 {
			continue
		}
		activeGoals++
		if cur, err := b.getTGMemberCount(id); err == nil {
			rem := g.Target - cur
			if rem < 0 {
				rem = 0
			}
			goalPreviews = append(goalPreviews, fmt.Sprintf("%s: %d/%d (+%d)", shortStr(b.tgGroupTitle(ctx, id), 16), cur, g.Target, rem))
		} else {
			goalPreviews = append(goalPreviews, fmt.Sprintf("%s: cible %d", shortStr(b.tgGroupTitle(ctx, id), 16), g.Target))
		}
	}
	goalLine := "🔴 OFF"
	if activeGoals > 0 {
		goalLine = fmt.Sprintf("🟢 <b>%d groupe(s)</b> · <i>%s</i>", activeGoals, htmlEsc(strings.Join(goalPreviews, " | ")))
	}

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
	promoMode := fmt.Sprintf("Rotation auto (%d posts + bannières + sondages)", len(tgPromoMessages))
	if len(customs) > 0 {
		promoMode = fmt.Sprintf("%d message(s) perso en rotation", len(customs))
	}

	txt := fmt.Sprintf(
		"<b>📣 AUTO-GROUPES TELEGRAM</b>\n"+
			"<code>%s</code>\n\n"+
			"• Groupes/canaux sélectionnés : <b>%d / %d</b>\n"+
			"• Objectif membres : %s\n"+
			"• Stickers enregistrés : <b>%d</b> <i>(envoie un sticker en privé ici)</i>\n"+
			"• Messages perso programmés : <b>%d</b>\n"+
			"• Code gratuit quotidien : <b>%s</b>\n"+
			"  └ <b>%s Go</b> · <b>%sh</b> · <b>%d places</b> · à <code>%s</code>\n"+
			"• Animation (bannière / sticker / sondage) : <b>%s</b>\n"+
			"  └ Toutes les <b>%s min</b> · <i>%s</i>",
		divider, len(sel), len(groups), goalLine, len(stickers), len(customs),
		onTxt(dailyOn), gb, hrs, atoiSafe(maxU, 20), hour,
		onTxt(promoOn), ivM, promoMode,
	)

	dBtn := tgButton{Text: "🟢 Activer Code/jour", CallbackData: "tga:daily:1"}
	if dailyOn {
		dBtn = tgButton{Text: "🔴 Couper Code/jour", CallbackData: "tga:daily:0"}
	}
	pBtn := tgButton{Text: "🟢 Activer Animation", CallbackData: "tga:promo:1"}
	if promoOn {
		pBtn = tgButton{Text: "🔴 Couper Animation", CallbackData: "tga:promo:0"}
	}

	kb := &tgMarkup{InlineKeyboard: [][]tgButton{
		{dBtn, pBtn},
		{
			{Text: "🎁 Code maintenant", CallbackData: "tga:send:code"},
			{Text: "🖼️ Bannière + Pub", CallbackData: "tga:send:promo"},
		},
		{
			{Text: "🎯 Objectif membres", CallbackData: "tga:edit:goal"},
			{Text: "📣 Annoncer objectif", CallbackData: "tga:send:goal"},
		},
		{
			{Text: "📊 Envoyer sondage", CallbackData: "tga:send:poll"},
			{Text: "🎭 Envoyer sticker", CallbackData: "tga:send:sticker"},
		},
		{
			{Text: "👥 Choisir les groupes TG", CallbackData: "tga:groups"},
			{Text: "🗑️ Vider stickers", CallbackData: "tga:stickers:clear"},
		},
		{
			{Text: "⚙️ Régler code (Go/h/max)", CallbackData: "tga:edit:code"},
			{Text: "⏰ Heure / Intervalle", CallbackData: "tga:edit:time"},
		},
		{
			{Text: "✏️ Pub personnalisée", CallbackData: "tga:edit:promo"},
			{Text: "🔁 Reset rotation", CallbackData: "tga:promo:reset"},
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

		// Vérification automatique des objectifs membres (indépendants par groupe/canal)
		targetIDs := b.tgTargetGroupIDs(ctx)
		goals := b.getTGGoalsMap(ctx)
		goalsDirty := false
		for _, gid := range targetIDs {
			key := strconv.FormatInt(gid, 10)
			g, ok := goals[key]
			if !ok || !g.Enabled || g.Target <= 0 || g.Triggered {
				continue
			}
			cur, err := b.getTGMemberCount(gid)
			if err != nil || cur < g.Target {
				continue
			}
			g.Triggered = true
			g.Enabled = false
			goals[key] = g
			goalsDirty = true
			title := b.tgGroupTitle(ctx, gid)
			b.logAudit(ctx, "tg_goal_reached", key, fmt.Sprintf("%s %d/%d", title, cur, g.Target))
			if _, codeMsg, err := b.createTGDailySharedCode(ctx); err == nil {
				header := fmt.Sprintf("<b>🎉 OBJECTIF ATTEINT ! (%d / %d MEMBRES)</b>\n<i>Merci à la team ! Le code est débloqué :</i>\n\n", cur, g.Target)
				b.sendToTGGroup(ctx, gid, header+codeMsg)
				log.Printf("[tg goal reached] %s (%d/%d) -> sent code", title, cur, g.Target)
			}
			for _, aid := range b.adminID {
				b.send(aid, fmt.Sprintf("🎉 <b>Objectif atteint sur %s !</b> (%d / %d)\nLe code a été débloqué et envoyé automatiquement dans ce groupe.", htmlEsc(title), cur, g.Target), backHomeKB("menu:tgauto"))
			}
		}
		if goalsDirty {
			b.saveTGGoalsMap(ctx, goals)
		}

		// Code quotidien : envoyé uniquement aux groupes sans objectif bloquant
		if b.getSetting(ctx, "tg_daily_enabled") == "1" && len(targetIDs) > 0 {
			hourStr := orDefault(b.getSetting(ctx, "tg_daily_hour"), "09:00")
			if now.Format("15:04") >= hourStr && b.getSetting(ctx, "tg_daily_last_day") != today {
				var unlocked []int64
				for _, gid := range targetIDs {
					g, ok := goals[strconv.FormatInt(gid, 10)]
					if !ok || !g.Enabled {
						unlocked = append(unlocked, gid)
					}
				}
				if len(unlocked) > 0 {
					_ = b.setSetting(ctx, "tg_daily_last_day", today)
					if _, msg, err := b.createTGDailySharedCode(ctx); err == nil {
						for _, gid := range unlocked {
							b.sendToTGGroup(ctx, gid, msg)
							time.Sleep(300 * time.Millisecond)
						}
						log.Printf("[tg daily code] sent to %d unlocked group(s)", len(unlocked))
					}
				}
			}
		}

		if b.getSetting(ctx, "tg_promo_enabled") == "1" && len(b.tgTargetGroupIDs(ctx)) > 0 {
			ivM := atoiSafe(b.getSetting(ctx, "tg_promo_interval_m"), 45)
			lastTs, _ := strconv.ParseInt(b.getSetting(ctx, "tg_promo_last_ts"), 10, 64)
			if now.Unix()-lastTs >= int64(ivM)*60 {
				_ = b.setSetting(ctx, "tg_promo_last_ts", strconv.FormatInt(now.Unix(), 10))
				// Alternate between banner promo posts and interactive polls!
				step, _ := strconv.Atoi(b.getSetting(ctx, "tg_anim_step"))
				_ = b.setSetting(ctx, "tg_anim_step", strconv.Itoa(step+1))
				if step%3 == 2 {
					n := b.broadcastTGPoll(ctx)
					log.Printf("[tg scheduled poll] sent to %d group(s)", n)
				} else {
					n := b.broadcastTGGroups(ctx, b.nextTGPromoMessage(ctx))
					log.Printf("[tg scheduled banner promo] sent to %d group(s)", n)
				}
			}
		}
		cancel()
	}
}
