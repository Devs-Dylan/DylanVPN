package main

import (
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
)

//go:embed web/*
var webFS embed.FS

type Hub struct {
	mu      sync.Mutex
	clients map[chan string]struct{}
}

func newHub() *Hub {
	return &Hub{clients: map[chan string]struct{}{}}
}

func (h *Hub) broadcast(ev string, data any) {
	b, _ := json.Marshal(map[string]any{"event": ev, "data": data})
	msg := "data: " + string(b) + "\n\n"
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch := range h.clients {
		select {
		case ch <- msg:
		default:
		}
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func openWindow(url string) {
	// Prefer Chromium app mode (standalone frameless desktop window).
	// Do NOT pass --user-data-dir inside ~/.config (blocked by Snap AppArmor).
	for _, bin := range []string{"/snap/bin/chromium", "chromium", "chromium-browser", "google-chrome"} {
		if p, err := exec.LookPath(bin); err == nil {
			cmd := exec.Command(p, "--app="+url, "--new-window", "--window-size=1020,820")
			if err := cmd.Start(); err == nil {
				done := make(chan error, 1)
				go func() { done <- cmd.Wait() }()
				select {
				case err := <-done:
					if err != nil {
						continue
					}
					return
				case <-time.After(1200 * time.Millisecond):
					return
				}
			}
		}
	}
	_ = exec.Command("xdg-open", url).Start()
}

func main() {
	hwid := getHWID()
	hub := newHub()
	eng := NewEngine(hwid, func(ev string, data any) {
		hub.broadcast(ev, data)
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fmt.Fprintln(os.Stderr, "Erreur démarrage serveur local:", err)
		os.Exit(1)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	url := fmt.Sprintf("http://127.0.0.1:%d/", port)

	mux := http.NewServeMux()
	sub, _ := fs.Sub(webFS, "web")
	mux.Handle("/", http.FileServer(http.FS(sub)))

	mux.HandleFunc("/api/events", func(w http.ResponseWriter, r *http.Request) {
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "SSE non supporté", 500)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")
		ch := make(chan string, 32)
		hub.mu.Lock()
		hub.clients[ch] = struct{}{}
		hub.mu.Unlock()
		defer func() {
			hub.mu.Lock()
			delete(hub.clients, ch)
			hub.mu.Unlock()
		}()
		b, _ := json.Marshal(map[string]any{"event": "state", "data": eng.StateMap()})
		_, _ = fmt.Fprintf(w, "data: %s\n\n", string(b))
		flusher.Flush()
		for {
			select {
			case msg := <-ch:
				_, _ = w.Write([]byte(msg))
				flusher.Flush()
			case <-r.Context().Done():
				return
			}
		}
	})

	mux.HandleFunc("/api/state", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, eng.StateMap())
	})

	mux.HandleFunc("/api/sync", func(w http.ResponseWriter, r *http.Request) {
		eng.log("Synchronisation avec le serveur…", "info")
		cnt, err := panelSync(hwid)
		if err != nil {
			eng.log("Sync impossible : "+err.Error(), "err")
			writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		eng.log(fmt.Sprintf("Sync OK (%d config(s))", cnt), "ok")
		eng.emitState()
		writeJSON(w, 200, map[string]any{"ok": true, "count": cnt})
	})

	mux.HandleFunc("/api/connect", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			CID int64 `json:"cid"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.CID <= 0 {
			writeJSON(w, 400, map[string]any{"ok": false, "error": "CID invalide"})
			return
		}
		s := loadStore()
		s.ActiveCID = body.CID
		_ = saveStore(s)
		eng.Connect(body.CID)
		writeJSON(w, 200, map[string]any{"ok": true})
	})

	mux.HandleFunc("/api/disconnect", func(w http.ResponseWriter, r *http.Request) {
		eng.Disconnect()
		writeJSON(w, 200, map[string]any{"ok": true})
	})

	mux.HandleFunc("/api/select", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			CID int64 `json:"cid"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		s := loadStore()
		s.ActiveCID = body.CID
		_ = saveStore(s)
		eng.emitState()
		writeJSON(w, 200, map[string]any{"ok": true})
	})

	mux.HandleFunc("/api/benchmark", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			CID int64 `json:"cid"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		res, err := eng.Benchmark(body.CID)
		if err != nil {
			writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, 200, res)
	})

	mux.HandleFunc("/api/setting", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Key   string `json:"key"`
			Value string `json:"value"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		s := loadStore()
		switch body.Key {
		case "auto_reconnect":
			s.AutoReconnect = body.Value == "true" || body.Value == "1"
		case "engine_mode":
			if body.Value == "xray" || body.Value == "auto" {
				s.EngineMode = body.Value
			}
		case "speed_unit":
			if body.Value == "mbps" {
				s.SpeedUnit = "mbps"
			} else {
				s.SpeedUnit = "auto"
			}
		case "tun_mode":
			s.TunMode = body.Value == "true" || body.Value == "1"
		}
		_ = saveStore(s)
		eng.emitState()
		writeJSON(w, 200, map[string]any{"ok": true})
	})

	mux.HandleFunc("/api/redeem", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Code string `json:"code"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		res, err := panelRedeem(hwid, strings.TrimSpace(body.Code))
		if err != nil {
			msg := err.Error()
			if res != nil && toStr(res["error"]) != "" {
				msg = toStr(res["error"])
			}
			eng.log("Activation échouée : "+msg, "err")
			writeJSON(w, 200, map[string]any{"ok": false, "error": msg})
			return
		}
		eng.log("Config activée : "+toStr(res["name"]), "ok")
		eng.emitState()
		writeJSON(w, 200, map[string]any{"ok": true, "name": toStr(res["name"])})
	})

	mux.HandleFunc("/api/referral", func(w http.ResponseWriter, r *http.Request) {
		res, err := panelReferral(hwid)
		if err != nil {
			writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, 200, res)
	})

	mux.HandleFunc("/api/open", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			URL string `json:"url"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if strings.HasPrefix(body.URL, "https://") || strings.HasPrefix(body.URL, "http://") {
			_ = exec.Command("xdg-open", body.URL).Start()
		}
		writeJSON(w, 200, map[string]any{"ok": true})
	})

	srv := &http.Server{Handler: mux}
	go func() {
		fmt.Printf("Devs-Vpn Go Test (%s) — %s\n", appVersion, url)
		_ = srv.Serve(ln)
	}()

	time.AfterFunc(250*time.Millisecond, func() {
		if os.Getenv("DEVS_NO_WINDOW") != "1" {
			openWindow(url)
		}
	})

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	eng.Disconnect()
	_ = srv.Close()
}
