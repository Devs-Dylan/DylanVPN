package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"
)

type Session struct {
	AdminID  int64
	Username string
	Role     string
	Expires  time.Time
}

type AuthStore struct {
	mu       sync.RWMutex
	sessions map[string]Session
}

func newAuthStore() *AuthStore {
	return &AuthStore{sessions: map[string]Session{}}
}

func (a *AuthStore) create(adminID int64, username, role string) string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	tok := hex.EncodeToString(b)
	a.mu.Lock()
	a.sessions[tok] = Session{
		AdminID:  adminID,
		Username: username,
		Role:     role,
		Expires:  time.Now().Add(24 * time.Hour),
	}
	a.mu.Unlock()
	return tok
}

func (a *AuthStore) get(r *http.Request) (Session, bool) {
	c, err := r.Cookie("dvp_sess")
	if err != nil || c.Value == "" {
		return Session{}, false
	}
	a.mu.RLock()
	s, ok := a.sessions[c.Value]
	a.mu.RUnlock()
	if !ok || time.Now().After(s.Expires) {
		return Session{}, false
	}
	return s, true
}

func (a *AuthStore) delete(r *http.Request) {
	c, err := r.Cookie("dvp_sess")
	if err != nil || c.Value == "" {
		return
	}
	a.mu.Lock()
	delete(a.sessions, c.Value)
	a.mu.Unlock()
}

func (a *AuthStore) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := a.get(r); !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "Authentification requise"})
			return
		}
		next(w, r)
	}
}

func seedDefaultAdmin(ctx context.Context, db *pgxpool.Pool) {
	var cnt int64
	if err := db.QueryRow(ctx, `SELECT COUNT(*) FROM admins`).Scan(&cnt); err != nil || cnt > 0 {
		return
	}
	user := strings.TrimSpace(os.Getenv("ADMIN_USER"))
	pass := strings.TrimSpace(os.Getenv("ADMIN_PASS"))
	if user == "" {
		user = "Devs-Dylan"
	}
	if pass == "" {
		log.Println("WARN: ADMIN_PASS non défini, aucun superadmin créé automatiquement")
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(pass), bcrypt.DefaultCost)
	if err != nil {
		log.Printf("Erreur bcrypt: %v", err)
		return
	}
	_, err = db.Exec(ctx, `INSERT INTO admins (username, password_hash, role, enabled) VALUES ($1,$2,'superadmin',true) ON CONFLICT (username) DO NOTHING`, user, string(hash))
	if err == nil {
		log.Printf("Superadmin initial créé: %s", user)
	}
}

func logAudit(ctx context.Context, db *pgxpool.Pool, actor, action, detail string) {
	_, _ = db.Exec(ctx, `INSERT INTO audit_logs (actor, action, detail) VALUES ($1,$2,$3)`, actor, action, detail)
}
