package main

import (
	"bytes"
	"context"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	botTitle   = "⚡ DEVS-PANEL v3 · FULL CONTROL"
	divider    = "━━━━━━━━━━━━━━━━━━━━"
	subDivider = "┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈"
)

type WizardState struct {
	Flow      string            // e.g. "cfg", "new_group", "new_res", "new_adm", "new_plan", "new_code", "edit_cfg", "edit_srv", "edit_res", "edit_adm", "edit_dev", "edit_upd", "grp_add_hwid", "set_sni"
	Step      string            // current step waiting for input
	Data      map[string]string // arbitrary state fields
	MsgID     int64             // message to edit when possible
	UpdatedAt time.Time
}

type Bot struct {
	token   string
	admins  map[int64]bool
	adminID []int64
	db      *pgxpool.Pool
	client  *http.Client
	apiBase string

	wizMu   sync.Mutex
	wizards map[int64]*WizardState

	alertMu       sync.Mutex
	vpsDownState  map[string]time.Time
	lastOrderID   int64
	lastSupportID int64
	lastResReqID  int64
}

type tgUpdate struct {
	UpdateID      int64            `json:"update_id"`
	Message       *tgMessage       `json:"message"`
	ChannelPost   *tgMessage       `json:"channel_post"`
	CallbackQuery *tgCallbackQuery `json:"callback_query"`
	MyChatMember  *tgChatMemberUpd `json:"my_chat_member"`
}

type tgChatMemberUpd struct {
	Chat tgChat `json:"chat"`
}

type tgMessage struct {
	MessageID int64      `json:"message_id"`
	From      tgUser     `json:"from"`
	Chat      tgChat     `json:"chat"`
	Text      string     `json:"text"`
	Sticker   *tgSticker `json:"sticker"`
}

type tgSticker struct {
	FileID string `json:"file_id"`
	Emoji  string `json:"emoji"`
}

type tgCallbackQuery struct {
	ID      string     `json:"id"`
	From    tgUser     `json:"from"`
	Message *tgMessage `json:"message"`
	Data    string     `json:"data"`
}

type tgUser struct {
	ID        int64  `json:"id"`
	FirstName string `json:"first_name"`
}

type tgChat struct {
	ID    int64  `json:"id"`
	Title string `json:"title"`
	Type  string `json:"type"`
}

type tgCopyText struct {
	Text string `json:"text"`
}

type tgButton struct {
	Text         string      `json:"text"`
	CallbackData string      `json:"callback_data,omitempty"`
	URL          string      `json:"url,omitempty"`
	CopyText     *tgCopyText `json:"copy_text,omitempty"`
}

type tgMarkup struct {
	InlineKeyboard [][]tgButton `json:"inline_keyboard"`
}

// ---------- Telegram API helpers ----------

func (b *Bot) call(method string, payload any, out any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	resp, err := b.client.Post(b.apiBase+"/"+method, "application/json", bytes.NewReader(raw))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return fmt.Errorf("telegram %s http %d: %s", method, resp.StatusCode, string(body))
	}
	if out != nil {
		return json.Unmarshal(body, out)
	}
	return nil
}

func (b *Bot) send(chatID int64, text string, kb *tgMarkup) int64 {
	p := map[string]any{
		"chat_id":                  chatID,
		"text":                     text,
		"parse_mode":               "HTML",
		"disable_web_page_preview": true,
	}
	if kb != nil {
		p["reply_markup"] = kb
	}
	var out struct {
		OK     bool `json:"ok"`
		Result struct {
			MessageID int64 `json:"message_id"`
		} `json:"result"`
	}
	if err := b.call("sendMessage", p, &out); err != nil {
		log.Printf("[tg send err] %v", err)
		return 0
	}
	return out.Result.MessageID
}

func (b *Bot) edit(chatID, msgID int64, text string, kb *tgMarkup) {
	if msgID <= 0 {
		b.send(chatID, text, kb)
		return
	}
	p := map[string]any{
		"chat_id":                  chatID,
		"message_id":               msgID,
		"text":                     text,
		"parse_mode":               "HTML",
		"disable_web_page_preview": true,
	}
	if kb != nil {
		p["reply_markup"] = kb
	}
	if err := b.call("editMessageText", p, nil); err != nil {
		if strings.Contains(err.Error(), "message is not modified") {
			return
		}
		b.send(chatID, text, kb)
	}
}

func (b *Bot) answerCB(id, text string, alert bool) {
	_ = b.call("answerCallbackQuery", map[string]any{
		"callback_query_id": id,
		"text":              text,
		"show_alert":        alert,
	}, nil)
}

func (b *Bot) notifyAdmins(text string, kb *tgMarkup) {
	for _, id := range b.adminID {
		b.send(id, text, kb)
	}
}

// ---------- Wizard state helpers ----------

func (b *Bot) setWizard(userID int64, w *WizardState) {
	b.wizMu.Lock()
	defer b.wizMu.Unlock()
	w.UpdatedAt = time.Now()
	if w.Data == nil {
		w.Data = map[string]string{}
	}
	b.wizards[userID] = w
}

func (b *Bot) getWizard(userID int64) *WizardState {
	b.wizMu.Lock()
	defer b.wizMu.Unlock()
	w, ok := b.wizards[userID]
	if !ok {
		return nil
	}
	if time.Since(w.UpdatedAt) > 30*time.Minute {
		delete(b.wizards, userID)
		return nil
	}
	return w
}

func (b *Bot) clearWizard(userID int64) {
	b.wizMu.Lock()
	defer b.wizMu.Unlock()
	delete(b.wizards, userID)
}

// ---------- Crypto & ID helpers ----------

func hashPW(pw string) string {
	saltBytes := make([]byte, 16)
	_, _ = rand.Read(saltBytes)
	salt := hex.EncodeToString(saltBytes)
	dk, err := pbkdf2.Key(sha256.New, pw, []byte(salt), 120000, 32)
	if err != nil {
		log.Printf("[hashPW err] %v", err)
		return ""
	}
	return "pbkdf2:" + salt + ":" + hex.EncodeToString(dk)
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
		b := make([]byte, n)
		for i := range b {
			k, _ := rand.Int(rand.Reader, big.NewInt(int64(len(alpha))))
			b[i] = alpha[k.Int64()]
		}
		return string(b)
	}
	return fmt.Sprintf("BLK-USER-%s-%s-%s", seg(4), seg(4), seg(4))
}

func randPromoCode() string {
	const alpha = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	b := make([]byte, 8)
	for i := range b {
		k, _ := rand.Int(rand.Reader, big.NewInt(int64(len(alpha))))
		b[i] = alpha[k.Int64()]
	}
	return "DEVS-" + string(b)
}

// ---------- Settings & Audit ----------

func (b *Bot) getSetting(ctx context.Context, key string) string {
	var v string
	_ = b.db.QueryRow(ctx, `SELECT COALESCE(value,'') FROM devs_vpn.app_settings WHERE key=$1`, key).Scan(&v)
	return strings.TrimSpace(v)
}

func (b *Bot) setSetting(ctx context.Context, key, val string) error {
	_, err := b.db.Exec(ctx, `
		INSERT INTO devs_vpn.app_settings (key, value) VALUES ($1, $2)
		ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value
	`, key, val)
	return err
}

func (b *Bot) alertsEnabled(ctx context.Context) bool {
	v := strings.ToLower(b.getSetting(ctx, "tg_alerts_enabled"))
	if v == "" {
		return true
	}
	return v == "1" || v == "true" || v == "on"
}

func (b *Bot) logAudit(ctx context.Context, action, target, detail string) {
	_, _ = b.db.Exec(ctx, `
		INSERT INTO devs_vpn.audit_logs (action, target, detail, created, admin_id)
		VALUES ($1, $2, $3, to_char(now(),'YYYY-MM-DD HH24:MI:SS'), 0)
	`, action, target, detail)
}

// ---------- Profile & Commands ----------

func (b *Bot) registerBotProfile() {
	cmds := []map[string]string{
		{"command": "start", "description": "Centre de contrôle complet"},
		{"command": "create", "description": "Assistant de création de config complet"},
		{"command": "configs", "description": "Lister les dernières configs"},
		{"command": "find", "description": "Chercher config (ID/nom/code/HWID)"},
		{"command": "groups", "description": "Gérer les groupes & membres"},
		{"command": "device", "description": "Inspecter / gérer un appareil (HWID)"},
		{"command": "plans", "description": "Gérer les forfaits"},
		{"command": "codes", "description": "Codes promo / recharge MB"},
		{"command": "resellers", "description": "CRUD complet revendeurs"},
		{"command": "admins", "description": "CRUD complet admins classe B"},
		{"command": "servers", "description": "Gérer les 12 serveurs VPN"},
		{"command": "pending", "description": "Commandes, tickets, demandes"},
		{"command": "ads", "description": "Gérer les publicités"},
		{"command": "status", "description": "Statut live des 3 VPS & trafic"},
		{"command": "stats", "description": "Graphique trafic 7 jours"},
		{"command": "sni", "description": "SNI & Host Super Admin"},
		{"command": "versions", "description": "Gérer les mises à jour apps"},
		{"command": "audit", "description": "Journal d'audit"},
		{"command": "urgence", "description": "Mode maintenance / couper ou ouvrir services"},
		{"command": "cancel", "description": "Annuler l'assistant en cours"},
		{"command": "help", "description": "Aide complète"},
	}
	_ = b.call("setMyCommands", map[string]any{"commands": cmds}, nil)
	_ = b.call("setMyShortDescription", map[string]any{
		"short_description": "Panel Devs-Vpn complet sur Telegram : configs, groupes, revendeurs, admins, serveurs, forfaits et alertes.",
	}, nil)
	_ = b.call("setMyDescription", map[string]any{
		"description": "⚡ Devs-Panel v3 · Full Control\n\nParité totale avec le panel web directement depuis Telegram :\n• Assistant config complet (client/HWID, code, groupe, broadcast, quota & durée custom, max imports, débits)\n• CRUD complet : groupes, forfaits, codes, revendeurs, admins B, serveurs, mises à jour apps\n• Supervision live, graphiques 7j, commandes/tickets/pubs et alertes automatiques.",
	}, nil)
}

// ---------- Background alert monitor ----------

func (b *Bot) startAlertLoop(baseCtx context.Context) {
	_ = b.db.QueryRow(baseCtx, `SELECT COALESCE(MAX(id),0) FROM devs_vpn.orders`).Scan(&b.lastOrderID)
	_ = b.db.QueryRow(baseCtx, `SELECT COALESCE(MAX(id),0) FROM devs_vpn.support_requests`).Scan(&b.lastSupportID)
	_ = b.db.QueryRow(baseCtx, `SELECT COALESCE(MAX(id),0) FROM devs_vpn.reseller_requests`).Scan(&b.lastResReqID)

	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		ctx, cancel := context.WithTimeout(baseCtx, 10*time.Second)
		if !b.alertsEnabled(ctx) {
			cancel()
			continue
		}
		b.checkVPSSyncAlerts(ctx)
		b.checkNewRequestsAlerts(ctx)
		cancel()
	}
}

func (b *Bot) checkVPSSyncAlerts(ctx context.Context) {
	now := time.Now().Unix()
	checks := []struct{ key, name string }{
		{"vps_last_sync_ts", "VPS #1"},
		{"vps_last_sync_ts_2", "VPS #2"},
		{"vps_last_sync_ts_3", "VPS #3"},
	}
	b.alertMu.Lock()
	defer b.alertMu.Unlock()
	for _, c := range checks {
		ts, _ := strconv.ParseInt(b.getSetting(ctx, c.key), 10, 64)
		if ts <= 0 {
			continue
		}
		age := now - ts
		lastAlert, isDown := b.vpsDownState[c.key]
		if age > 600 {
			if !isDown || time.Since(lastAlert) > 30*time.Minute {
				b.vpsDownState[c.key] = time.Now()
				b.notifyAdmins(fmt.Sprintf("🚨 <b>ALERTE SYNC %s</b>\nAucune synchronisation depuis <b>%s</b> !", c.name, ageStr(ts)), backHomeKB("menu:status"))
			}
		} else if isDown {
			delete(b.vpsDownState, c.key)
			b.notifyAdmins(fmt.Sprintf("✅ <b>RÉTABLI · %s</b>\nLa synchronisation fonctionne de nouveau (il y a %s).", c.name, ageStr(ts)), nil)
		}
	}
}

func (b *Bot) checkNewRequestsAlerts(ctx context.Context) {
	var maxOrd, maxSup, maxRes int64
	_ = b.db.QueryRow(ctx, `SELECT COALESCE(MAX(id),0) FROM devs_vpn.orders`).Scan(&maxOrd)
	if maxOrd > b.lastOrderID {
		b.lastOrderID = maxOrd
		b.notifyAdmins(fmt.Sprintf("💳 <b>NOUVELLE COMMANDE #%d</b>", maxOrd), backHomeKB("menu:pending"))
	}
	_ = b.db.QueryRow(ctx, `SELECT COALESCE(MAX(id),0) FROM devs_vpn.support_requests`).Scan(&maxSup)
	if maxSup > b.lastSupportID {
		b.lastSupportID = maxSup
		b.notifyAdmins(fmt.Sprintf("🎫 <b>NOUVEAU TICKET SUPPORT #%d</b>", maxSup), backHomeKB("menu:pending"))
	}
	_ = b.db.QueryRow(ctx, `SELECT COALESCE(MAX(id),0) FROM devs_vpn.reseller_requests`).Scan(&maxRes)
	if maxRes > b.lastResReqID {
		b.lastResReqID = maxRes
		b.notifyAdmins(fmt.Sprintf("🤝 <b>NOUVELLE DEMANDE REVENDEUR #%d</b>", maxRes), backHomeKB("menu:pending"))
	}
}

func main() {
	token := strings.TrimSpace(os.Getenv("TG_BOT_TOKEN"))
	dbURL := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	adminRaw := strings.TrimSpace(os.Getenv("TG_ADMIN_IDS"))
	if token == "" || dbURL == "" || adminRaw == "" {
		log.Fatal("Missing TG_BOT_TOKEN, DATABASE_URL or TG_ADMIN_IDS")
	}
	admins := map[int64]bool{}
	var adminIDs []int64
	for _, s := range strings.Split(adminRaw, ",") {
		if id, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64); err == nil && id > 0 {
			admins[id] = true
			adminIDs = append(adminIDs, id)
		}
	}
	ctx := context.Background()
	db, err := pgxpool.New(ctx, dbURL)
	if err != nil {
		log.Fatalf("pgxpool: %v", err)
	}
	defer db.Close()
	if err := db.Ping(ctx); err != nil {
		log.Fatalf("db ping: %v", err)
	}
	bot := &Bot{
		token:        token,
		admins:       admins,
		adminID:      adminIDs,
		db:           db,
		client:       &http.Client{Timeout: 35 * time.Second},
		apiBase:      "https://api.telegram.org/bot" + token,
		wizards:      map[int64]*WizardState{},
		vpsDownState: map[string]time.Time{},
	}
	var me struct {
		OK     bool `json:"ok"`
		Result struct {
			Username string `json:"username"`
		} `json:"result"`
	}
	if err := bot.call("getMe", map[string]any{}, &me); err != nil || !me.OK {
		log.Fatalf("telegram getMe failed: %v", err)
	}
	bot.registerBotProfile()
	go bot.startAlertLoop(ctx)
	go bot.startTGGroupScheduler(ctx)
	log.Printf("Devs-Panel v3.0 FULL Telegram Bot @%s started (admins=%v)", me.Result.Username, adminRaw)

	offset := int64(0)
	for {
		var resp struct {
			OK     bool       `json:"ok"`
			Result []tgUpdate `json:"result"`
		}
		err := bot.call("getUpdates", map[string]any{
			"offset":          offset,
			"timeout":         25,
			"allowed_updates": []string{"message", "channel_post", "callback_query", "my_chat_member"},
		}, &resp)
		if err != nil {
			log.Printf("[getUpdates err] %v", err)
			time.Sleep(3 * time.Second)
			continue
		}
		for _, upd := range resp.Result {
			if upd.UpdateID >= offset {
				offset = upd.UpdateID + 1
			}
			if upd.MyChatMember != nil && upd.MyChatMember.Chat.ID < 0 {
				cctx, ccancel := context.WithTimeout(ctx, 5*time.Second)
				bot.registerTGGroup(cctx, upd.MyChatMember.Chat.ID, upd.MyChatMember.Chat.Title, upd.MyChatMember.Chat.Type)
				ccancel()
				log.Printf("[tg group detected] id=%d title=%q type=%s", upd.MyChatMember.Chat.ID, upd.MyChatMember.Chat.Title, upd.MyChatMember.Chat.Type)
			}
			if upd.ChannelPost != nil && upd.ChannelPost.Chat.ID < 0 {
				cctx, ccancel := context.WithTimeout(ctx, 5*time.Second)
				bot.registerTGGroup(cctx, upd.ChannelPost.Chat.ID, upd.ChannelPost.Chat.Title, upd.ChannelPost.Chat.Type)
				ccancel()
			}
			if upd.Message != nil {
				go bot.handleMessage(ctx, upd.Message)
			} else if upd.CallbackQuery != nil {
				go bot.handleCallback(ctx, upd.CallbackQuery)
			}
		}
	}
}
