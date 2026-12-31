package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var googleEdgeFallbacks = []string{
	"172.217.116.4",
	"172.217.112.4",
	"172.217.115.4",
	"172.217.118.4",
}

const (
	tunBinSys = "/usr/local/bin/devs-vpn-tun"
	tunDirSys = "/tmp/devs-vpn-tun-go"
)

type Engine struct {
	mu           sync.Mutex
	gen          atomic.Int64
	manualStop   atomic.Bool
	connected    bool
	connecting   bool
	tunActive    bool
	activeCID    int64
	activeName   string
	activeEngine string
	activeRoute  string
	socksPort    int
	connectedAt  int64
	rxBytes      int64
	txBytes      int64
	downBps      int64
	upBps        int64
	xrayCmd      *exec.Cmd
	tunCmd       *exec.Cmd
	lastCID      int64
	reconnectTry int
	hwid         string
	onEvent      func(ev string, data any)
}

func NewEngine(hwid string, onEvent func(ev string, data any)) *Engine {
	return &Engine{hwid: hwid, onEvent: onEvent}
}

func (e *Engine) log(msg, level string) {
	if e.onEvent != nil {
		e.onEvent("log", map[string]any{"msg": msg, "level": level})
	}
}

func (e *Engine) emitState() {
	if e.onEvent != nil {
		e.onEvent("state", e.StateMap())
	}
}

func (e *Engine) StateMap() map[string]any {
	s := loadStore()
	e.mu.Lock()
	defer e.mu.Unlock()
	activeCID := e.activeCID
	if activeCID <= 0 {
		activeCID = s.ActiveCID
	}
	return map[string]any{
		"hwid":          e.hwid,
		"version":       appVersion,
		"connected":     e.connected,
		"connecting":    e.connecting,
		"tunActive":     e.tunActive,
		"activeCid":     activeCID,
		"activeName":    e.activeName,
		"activeEngine":  e.activeEngine,
		"activeRoute":   e.activeRoute,
		"socksPort":     e.socksPort,
		"connectedAt":   e.connectedAt,
		"engineMode":    s.EngineMode,
		"autoReconnect": s.AutoReconnect,
		"speedUnit":     s.SpeedUnit,
		"tunMode":       s.TunMode,
		"configs":       s.Configs,
		"socials":       s.Socials,
		"xrayReady":     findBinary("xray") != "",
	}
}

func findBinary(name string) string {
	exe, _ := os.Executable()
	dir := filepath.Dir(exe)
	cands := []string{
		filepath.Join(dir, name),
		filepath.Join(dir, "..", "bin", name),
		filepath.Join(dir, "bin", name),
		filepath.Join(dir, "..", "share", "devsvpn", name),
	}
	for _, c := range cands {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c
		}
	}
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	return ""
}

func pickFreePort(preferred int) int {
	if ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", preferred)); err == nil {
		_ = ln.Close()
		return preferred
	}
	if ln, err := net.Listen("tcp", "127.0.0.1:0"); err == nil {
		p := ln.Addr().(*net.TCPAddr).Port
		_ = ln.Close()
		return p
	}
	return preferred
}

func isPublicIPv4(ip net.IP) bool {
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	a, b := v4[0], v4[1]
	if a == 0 || a == 10 || a == 127 || a >= 224 {
		return false
	}
	if a == 192 && b == 168 {
		return false
	}
	if a == 172 && b >= 16 && b <= 31 {
		return false
	}
	if a == 169 && b == 254 {
		return false
	}
	if a == 100 && b >= 64 && b <= 127 {
		return false
	}
	if a == 198 && (b == 18 || b == 19) {
		return false
	}
	return true
}

func resolveCandidates(host string) []string {
	clean := strings.TrimSpace(host)
	if clean == "" {
		return nil
	}
	if parsed := net.ParseIP(clean); parsed != nil {
		return []string{clean}
	}
	seen := map[string]bool{}
	var out []string
	add := func(ip string) {
		if !seen[ip] {
			seen[ip] = true
			out = append(out, ip)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 900*time.Millisecond)
	defer cancel()
	if ips, err := net.DefaultResolver.LookupIPAddr(ctx, clean); err == nil {
		for _, r := range ips {
			if isPublicIPv4(r.IP) {
				add(r.IP.String())
			}
		}
	}
	lc := strings.ToLower(clean)
	if lc == "firebaseremoteconfig.googleapis.com" || strings.HasSuffix(lc, ".googleapis.com") {
		for _, f := range googleEdgeFallbacks {
			add(f)
		}
	}
	if len(out) == 0 {
		out = append(out, clean)
	}
	return out
}

func isXrayProto(p string) bool {
	switch strings.ToLower(p) {
	case "vless", "vmess", "trojan", "shadowsocks", "socks", "http":
		return true
	}
	return false
}

type RankedRoute struct {
	EP map[string]any
	IP string
	Ms int64
}

func probeOne(ep map[string]any, ip string, timeout time.Duration) (int64, bool) {
	port := int(toInt64(ep["port"]))
	if port <= 0 {
		port = 443
	}
	vc, _ := ep["vless"].(map[string]any)
	host := strings.TrimSpace(toStr(ep["host"]))
	sni := strings.TrimSpace(toStr(ep["sni"]))
	if sni == "" {
		sni = host
	}
	hh := strings.TrimSpace(toStr(vc["host_hdr"]))
	if hh == "" {
		hh = sni
	}
	wsPath := strings.TrimSpace(toStr(vc["path"]))
	if wsPath == "" {
		wsPath = "/"
	}
	sec := strings.ToLower(toStr(vc["security"]))
	if sec == "" {
		if port == 443 {
			sec = "tls"
		} else {
			sec = "none"
		}
	}

	start := time.Now()
	d := net.Dialer{Timeout: timeout}
	raw, err := d.Dial("tcp", fmt.Sprintf("%s:%d", ip, port))
	if err != nil {
		return 0, false
	}
	if tc, ok := raw.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	_ = raw.SetDeadline(time.Now().Add(timeout))

	var conn net.Conn = raw
	if sec != "none" {
		tlsConn := tls.Client(raw, &tls.Config{
			ServerName:         sni,
			InsecureSkipVerify: true,
			NextProtos:         []string{"http/1.1"},
		})
		if err := tlsConn.Handshake(); err != nil {
			_ = raw.Close()
			return 0, false
		}
		conn = tlsConn
	}
	defer conn.Close()

	keyBytes := make([]byte, 16)
	_, _ = rand.Read(keyBytes)
	wsKey := base64.StdEncoding.EncodeToString(keyBytes)
	req := fmt.Sprintf(
		"GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
		wsPath, hh, wsKey,
	)
	if _, err := conn.Write([]byte(req)); err != nil {
		return 0, false
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil || !strings.Contains(line, " 101 ") {
		return 0, false
	}
	return time.Since(start).Milliseconds(), true
}

func (e *Engine) RankRoutes(eps []map[string]any) ([]RankedRoute, int64) {
	t0 := time.Now()
	type job struct {
		ep map[string]any
		ip string
	}
	var jobs []job
	for _, ep := range eps {
		if !isXrayProto(toStr(ep["protocol"])) {
			continue
		}
		ips := resolveCandidates(toStr(ep["host"]))
		if len(ips) > 2 {
			ips = ips[:2]
		}
		for _, ip := range ips {
			jobs = append(jobs, job{ep: ep, ip: ip})
		}
	}

	var mu sync.Mutex
	var passed []RankedRoute
	var wg sync.WaitGroup
	sem := make(chan struct{}, 10)
	for _, j := range jobs {
		wg.Add(1)
		go func(j job) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if ms, ok := probeOne(j.ep, j.ip, 3800*time.Millisecond); ok {
				mu.Lock()
				passed = append(passed, RankedRoute{EP: j.ep, IP: j.ip, Ms: ms})
				mu.Unlock()
			}
		}(j)
	}
	wg.Wait()
	sort.Slice(passed, func(i, j int) bool { return passed[i].Ms < passed[j].Ms })
	return passed, time.Since(t0).Milliseconds()
}

func verifySocksHTTP(socksPort int, timeout time.Duration) bool {
	addr := fmt.Sprintf("127.0.0.1:%d", socksPort)
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return false
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil || resp[0] != 0x05 || resp[1] != 0x00 {
		return false
	}
	host := "connectivitycheck.gstatic.com"
	req := make([]byte, 0, 7+len(host))
	req = append(req, 0x05, 0x01, 0x00, 0x03, byte(len(host)))
	req = append(req, []byte(host)...)
	pb := make([]byte, 2)
	binary.BigEndian.PutUint16(pb, 80)
	req = append(req, pb...)
	if _, err := conn.Write(req); err != nil {
		return false
	}
	crep := make([]byte, 4)
	if _, err := io.ReadFull(conn, crep); err != nil || crep[1] != 0x00 {
		return false
	}
	switch crep[3] {
	case 1:
		_, _ = io.ReadFull(conn, make([]byte, 6))
	case 3:
		l := make([]byte, 1)
		_, _ = io.ReadFull(conn, l)
		_, _ = io.ReadFull(conn, make([]byte, int(l[0])+2))
	case 4:
		_, _ = io.ReadFull(conn, make([]byte, 18))
	}
	httpReq := "GET /generate_204 HTTP/1.1\r\nHost: connectivitycheck.gstatic.com\r\nConnection: close\r\n\r\n"
	if _, err := conn.Write([]byte(httpReq)); err != nil {
		return false
	}
	buf := make([]byte, 32)
	n, err := conn.Read(buf)
	if err != nil && n <= 0 {
		return false
	}
	return strings.HasPrefix(string(buf[:n]), "HTTP/")
}

func buildXrayConfig(ep map[string]any, dialHost string, socksPort int) ([]byte, error) {
	proto := strings.ToLower(toStr(ep["protocol"]))
	if proto == "" {
		proto = "vless"
	}
	vc, _ := ep["vless"].(map[string]any)
	uuid := strings.TrimSpace(toStr(vc["uuid"]))
	if uuid == "" {
		uuid = strings.TrimSpace(toStr(ep["user"]))
	}
	port := int(toInt64(ep["port"]))
	if port <= 0 {
		port = 443
	}
	sec := strings.ToLower(toStr(vc["security"]))
	if sec == "" {
		if port == 443 {
			sec = "tls"
		} else {
			sec = "none"
		}
	}
	tr := strings.ToLower(toStr(vc["transport"]))
	if tr == "" || tr == "raw" {
		tr = "tcp"
	}
	origHost := strings.TrimSpace(toStr(ep["host"]))
	sni := strings.TrimSpace(toStr(ep["sni"]))
	if sni == "" {
		sni = origHost
	}
	fp := strings.TrimSpace(toStr(vc["fp"]))
	if sec == "reality" && fp == "" {
		fp = "chrome"
	}

	stream := map[string]any{
		"network":  tr,
		"security": sec,
		"sockopt": map[string]any{
			"tcpNoDelay":           true,
			"tcpKeepAliveInterval": 15,
		},
	}
	if sec == "tls" {
		ts := map[string]any{
			"serverName": sni,
		}
		if fp != "" {
			ts["fingerprint"] = fp
		}
		alpn := strings.TrimSpace(toStr(vc["alpn"]))
		if alpn != "" {
			parts := strings.Split(alpn, ",")
			var clean []string
			for _, p := range parts {
				if p = strings.TrimSpace(p); p != "" {
					clean = append(clean, p)
				}
			}
			if len(clean) > 0 {
				ts["alpn"] = clean
			}
		} else if tr == "ws" || tr == "httpupgrade" {
			ts["alpn"] = []string{"http/1.1"}
		}
		if origHost != "" && net.ParseIP(origHost) == nil && !strings.EqualFold(sni, origHost) {
			ts["verifyPeerCertByName"] = origHost
		}
		stream["tlsSettings"] = ts
	} else if sec == "reality" {
		stream["realitySettings"] = map[string]any{
			"serverName":  sni,
			"fingerprint": fp,
			"publicKey":   strings.TrimSpace(toStr(vc["pbk"])),
			"shortId":     strings.TrimSpace(toStr(vc["sid"])),
			"spiderX":     strings.TrimSpace(toStr(vc["spx"])),
		}
	}
	hh := strings.TrimSpace(toStr(vc["host_hdr"]))
	if hh == "" {
		hh = sni
	}
	wsPath := strings.TrimSpace(toStr(vc["path"]))
	if wsPath == "" {
		wsPath = "/"
	}
	switch tr {
	case "ws":
		stream["wsSettings"] = map[string]any{"path": wsPath, "host": hh}
	case "httpupgrade":
		stream["httpupgradeSettings"] = map[string]any{"path": wsPath, "host": hh}
	case "grpc":
		stream["grpcSettings"] = map[string]any{"serviceName": toStr(vc["path"])}
	case "xhttp":
		stream["xhttpSettings"] = map[string]any{"path": wsPath, "host": hh, "mode": "auto"}
	}

	var outbound map[string]any
	switch proto {
	case "vmess":
		enc := toStr(vc["encryption"])
		if enc == "" {
			enc = "auto"
		}
		outbound = map[string]any{
			"tag":            "proxy",
			"protocol":       "vmess",
			"streamSettings": stream,
			"settings": map[string]any{
				"vnext": []any{map[string]any{
					"address": dialHost,
					"port":    port,
					"users": []any{map[string]any{
						"id":       uuid,
						"alterId":  toInt64(vc["alterId"]),
						"security": enc,
					}},
				}},
			},
		}
	case "trojan":
		pass := toStr(vc["password"])
		if pass == "" {
			pass = toStr(ep["pass"])
		}
		if pass == "" {
			pass = uuid
		}
		outbound = map[string]any{
			"tag":            "proxy",
			"protocol":       "trojan",
			"streamSettings": stream,
			"settings": map[string]any{
				"servers": []any{map[string]any{
					"address":  dialHost,
					"port":     port,
					"password": pass,
				}},
			},
		}
	default:
		enc := toStr(vc["encryption"])
		if enc == "" {
			enc = "none"
		}
		user := map[string]any{"id": uuid, "encryption": enc}
		if fl := strings.TrimSpace(toStr(vc["flow"])); fl != "" {
			user["flow"] = fl
		}
		outbound = map[string]any{
			"tag":            "proxy",
			"protocol":       "vless",
			"streamSettings": stream,
			"settings": map[string]any{
				"vnext": []any{map[string]any{
					"address": dialHost,
					"port":    port,
					"users":   []any{user},
				}},
			},
		}
	}

	cfg := map[string]any{
		"log": map[string]any{"access": "none", "loglevel": "warning"},
		"policy": map[string]any{
			"levels": map[string]any{
				"0": map[string]any{
					"handshake":    8,
					"connIdle":     180,
					"uplinkOnly":   2,
					"downlinkOnly": 5,
					"bufferSize":   2048,
				},
			},
		},
		"inbounds": []any{map[string]any{
			"listen":   "127.0.0.1",
			"port":     socksPort,
			"protocol": "socks",
			"settings": map[string]any{"udp": true},
			"sniffing": map[string]any{
				"enabled":      true,
				"destOverride": []string{"http", "tls", "quic"},
			},
		}},
		"outbounds": []any{
			outbound,
			map[string]any{"tag": "block", "protocol": "blackhole"},
		},
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"rules": []any{
				map[string]any{"type": "field", "network": "udp", "port": "443", "outboundTag": "block"},
			},
		},
	}
	return json.Marshal(cfg)
}

func (e *Engine) extractEndpoints(cid int64) (string, []map[string]any, error) {
	s := loadStore()
	var entry map[string]any
	for _, c := range s.Configs {
		if toInt64(c["cid"]) == cid {
			entry = c
			break
		}
	}
	if entry == nil {
		return "", nil, errors.New("configuration introuvable")
	}
	st := toStr(entry["state"])
	if st == "revoque" || st == "srvdel" || st == "deleted" {
		return "", nil, errors.New("configuration révoquée")
	}
	if st == "quota" {
		return "", nil, errors.New("quota épuisé")
	}
	cfg, err := decryptBlob(toStr(entry["blob"]), e.hwid)
	if err != nil {
		return "", nil, err
	}
	if exp := toInt64(cfg["exp"]); exp > 0 && time.Now().Unix() > exp {
		return "", nil, errors.New("configuration expirée")
	}
	name := toStr(cfg["name"])
	var eps []map[string]any
	if arr, ok := cfg["servers"].([]any); ok {
		for _, item := range arr {
			if m, ok := item.(map[string]any); ok && toStr(m["host"]) != "" {
				eps = append(eps, m)
			}
		}
	}
	if len(eps) == 0 {
		eps = append(eps, cfg)
	}
	return name, eps, nil
}

func (e *Engine) Benchmark(cid int64) (map[string]any, error) {
	name, eps, err := e.extractEndpoints(cid)
	if err != nil {
		return nil, err
	}
	ranked, totalMs := e.RankRoutes(eps)
	type row struct {
		Host string `json:"host"`
		IP   string `json:"ip"`
		Ms   int64  `json:"ms"`
	}
	var rows []row
	for _, r := range ranked {
		vc, _ := r.EP["vless"].(map[string]any)
		h := toStr(vc["host_hdr"])
		if h == "" {
			h = toStr(r.EP["host"])
		}
		rows = append(rows, row{Host: h, IP: r.IP, Ms: r.Ms})
	}
	e.log(fmt.Sprintf("⚡ Benchmark Go (%s) : %d route(s) active(s) en %d ms", name, len(rows), totalMs), "ok")
	return map[string]any{
		"ok":       true,
		"name":     name,
		"totalMs":  totalMs,
		"routes":   rows,
		"tested":   len(eps),
	}, nil
}

func (e *Engine) Connect(cid int64) {
	e.manualStop.Store(false)
	e.mu.Lock()
	e.lastCID = cid
	e.reconnectTry = 0
	e.mu.Unlock()
	myGen := e.gen.Add(1)
	go e.connectFlow(cid, myGen, false)
}

func (e *Engine) Disconnect() {
	e.manualStop.Store(true)
	e.mu.Lock()
	e.lastCID = 0
	e.reconnectTry = 0
	e.mu.Unlock()
	e.gen.Add(1)
	e.teardown()
}

func readNetStat(name string) int64 {
	b, err := os.ReadFile("/sys/class/net/devsvpn0/statistics/" + name)
	if err != nil {
		return 0
	}
	v, _ := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	return v
}

func (e *Engine) stopTunGlobal() {
	_ = os.WriteFile(filepath.Join(tunDirSys, "stop"), []byte("1\n"), 0o644)
	e.mu.Lock()
	cmd := e.tunCmd
	e.tunCmd = nil
	e.tunActive = false
	e.mu.Unlock()
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}
}

func (e *Engine) startTunGlobal(socksPort int, bypassIPs []string) bool {
	e.stopTunGlobal()
	if _, err := os.Stat(tunBinSys); err != nil {
		e.log("Assistant TUN absent (/usr/local/bin/devs-vpn-tun) — mode SOCKS5 seul", "warn")
		return false
	}
	_ = os.MkdirAll(tunDirSys, 0o755)
	_ = os.Remove(filepath.Join(tunDirSys, "stop"))

	yml := fmt.Sprintf(`tunnel:
  name: devsvpn0
  mtu: 8500
  ipv4: 198.18.0.1
  ipv6: 'fd00:10:8::2'
socks5:
  port: %d
  address: 127.0.0.1
  udp: 'udp'
  pipeline: true
mapdns:
  address: 198.18.0.2
  port: 53
  network: 198.19.0.0
  netmask: 255.255.0.0
  cache-size: 10000
misc:
  task-stack-size: 81920
  tcp-buffer-size: 524288
  connect-timeout: 6000
  read-write-timeout: 180000
  log-level: error
`, socksPort)
	if err := os.WriteFile(filepath.Join(tunDirSys, "hev.yml"), []byte(yml), 0o644); err != nil {
		return false
	}
	seen := map[string]bool{}
	var clean []string
	for _, ip := range bypassIPs {
		if parsed := net.ParseIP(ip); parsed != nil && parsed.To4() != nil && !seen[ip] {
			seen[ip] = true
			clean = append(clean, ip)
		}
	}
	_ = os.WriteFile(filepath.Join(tunDirSys, "bypass.ips"), []byte(strings.Join(clean, "\n")+"\n"), 0o644)

	cmd := exec.Command("pkexec", tunBinSys, tunDirSys)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return false
	}
	if err := cmd.Start(); err != nil {
		e.log("Erreur lancement pkexec TUN : "+err.Error(), "warn")
		return false
	}
	e.mu.Lock()
	e.tunCmd = cmd
	e.mu.Unlock()

	ready := make(chan bool, 1)
	go func() {
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			if strings.Contains(sc.Text(), "TUN_READY") {
				select {
				case ready <- true:
				default:
				}
				return
			}
		}
		select {
		case ready <- false:
		default:
		}
	}()

	select {
	case ok := <-ready:
		e.mu.Lock()
		e.tunActive = ok
		e.mu.Unlock()
		return ok
	case <-time.After(22 * time.Second):
		e.stopTunGlobal()
		return false
	}
}

func (e *Engine) teardown() {
	e.stopTunGlobal()
	e.mu.Lock()
	if e.xrayCmd != nil && e.xrayCmd.Process != nil {
		_ = e.xrayCmd.Process.Kill()
		_, _ = e.xrayCmd.Process.Wait()
	}
	e.xrayCmd = nil
	e.connected = false
	e.connecting = false
	e.tunActive = false
	e.activeEngine = ""
	e.activeRoute = ""
	e.connectedAt = 0
	e.downBps = 0
	e.upBps = 0
	e.mu.Unlock()
	e.emitState()
}

func (e *Engine) connectFlow(cid int64, myGen int64, isReconnect bool) {
	e.teardown()
	if e.gen.Load() != myGen || e.manualStop.Load() {
		return
	}
	e.mu.Lock()
	e.connecting = true
	e.activeCID = cid
	e.mu.Unlock()
	e.emitState()

	name, eps, err := e.extractEndpoints(cid)
	if err != nil {
		e.log("Erreur : "+err.Error(), "err")
		e.teardown()
		return
	}
	xrayBin := findBinary("xray")
	if xrayBin == "" {
		e.log("Erreur : binaire xray introuvable", "err")
		e.teardown()
		return
	}

	e.log(fmt.Sprintf("⚡ Moteur Go : scan parallèle de %d serveur(s)…", len(eps)), "info")
	ranked, totalMs := e.RankRoutes(eps)
	if e.gen.Load() != myGen || e.manualStop.Load() {
		return
	}
	if len(ranked) == 0 {
		e.log("Aucune route WebSocket/TLS joignable", "err")
		e.scheduleReconnect(cid, myGen, false)
		return
	}
	e.log(fmt.Sprintf("⚡ %d route(s) prête(s) en %d ms (meilleure : %d ms)", len(ranked), totalMs, ranked[0].Ms), "ok")

	port := pickFreePort(10818)
	cfgPath := filepath.Join(configDir(), "xray-test.json")

	var connectedRoute RankedRoute
	ok := false
	lastErr := "Aucun serveur joignable"
	for i, r := range ranked {
		if e.gen.Load() != myGen || e.manualStop.Load() {
			return
		}
		vc, _ := r.EP["vless"].(map[string]any)
		label := toStr(vc["host_hdr"])
		if label == "" {
			label = r.IP
		}
		e.log(fmt.Sprintf("Essai %d/%d : %s → %s (%d ms)", i+1, len(ranked), strings.ToUpper(toStr(r.EP["protocol"])), label, r.Ms), "info")

		b, err := buildXrayConfig(r.EP, r.IP, port)
		if err != nil {
			lastErr = err.Error()
			continue
		}
		if err := os.WriteFile(cfgPath, b, 0o600); err != nil {
			lastErr = err.Error()
			continue
		}
		cmd := exec.Command(xrayBin, "run", "-c", cfgPath)
		cmd.Env = append(os.Environ(), "GOGC=80", "GOMEMLIMIT=96MiB", "GODEBUG=tlsmlkem=0")
		if err := cmd.Start(); err != nil {
			lastErr = err.Error()
			continue
		}
		e.mu.Lock()
		e.xrayCmd = cmd
		e.mu.Unlock()

		deadline := time.Now().Add(8 * time.Second)
		up := false
		for time.Now().Before(deadline) && e.gen.Load() == myGen {
			if c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 200*time.Millisecond); err == nil {
				_ = c.Close()
				up = true
				break
			}
			time.Sleep(120 * time.Millisecond)
		}
		if !up || !verifySocksHTTP(port, 7*time.Second) {
			lastErr = "Tunnel SOCKS5 sans réponse"
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
			e.mu.Lock()
			e.xrayCmd = nil
			e.mu.Unlock()
			e.log("Échec route : "+lastErr, "warn")
			continue
		}
		connectedRoute = r
		ok = true
		break
	}

	if !ok {
		e.log("Échec connexion : "+lastErr, "err")
		e.scheduleReconnect(cid, myGen, false)
		return
	}

	vc, _ := connectedRoute.EP["vless"].(map[string]any)
	label := toStr(vc["host_hdr"])
	if label == "" {
		label = connectedRoute.IP
	}

	s := loadStore()
	tunOk := false
	if s.TunMode {
		var bypass []string
		for _, r := range ranked {
			bypass = append(bypass, r.IP)
		}
		e.log("Activation du VPN Global (TUN devsvpn0)…", "info")
		tunOk = e.startTunGlobal(port, bypass)
		if tunOk {
			e.log("VPN Global (TUN devsvpn0) actif ✓", "ok")
		} else {
			e.log("TUN non activé — connecté en mode SOCKS5 local", "warn")
		}
	}

	e.mu.Lock()
	e.connecting = false
	e.connected = true
	e.tunActive = tunOk
	e.activeName = name
	engLabel := "Go + Xray-core (" + strings.ToUpper(toStr(connectedRoute.EP["protocol"])) + ")"
	if tunOk {
		engLabel += " + TUN"
	}
	e.activeEngine = engLabel
	e.activeRoute = fmt.Sprintf("%s (%d ms)", label, connectedRoute.Ms)
	e.socksPort = port
	e.connectedAt = time.Now().UnixMilli()
	e.reconnectTry = 0
	e.mu.Unlock()

	if isReconnect {
		e.log(fmt.Sprintf("Reconnecté (Go natif) à %s · SOCKS5 127.0.0.1:%d", name, port), "ok")
	} else {
		e.log(fmt.Sprintf("Connecté à %s · SOCKS5 127.0.0.1:%d", name, port), "ok")
	}
	e.emitState()

	go e.watchdogLoop(cid, myGen)
}

func (e *Engine) scheduleReconnect(cid int64, myGen int64, fromWatchdog bool) {
	e.teardown()
	s := loadStore()
	if !s.AutoReconnect || e.manualStop.Load() || e.gen.Load() != myGen {
		return
	}
	e.mu.Lock()
	if e.reconnectTry >= 5 {
		e.mu.Unlock()
		e.log("Auto-reconnexion Go : nombre max d'essais atteint", "err")
		return
	}
	e.reconnectTry++
	try := e.reconnectTry
	e.mu.Unlock()
	delay := time.Duration(1500*(1<<(try-1))) * time.Millisecond
	if fromWatchdog {
		delay = 800 * time.Millisecond
	}
	e.log(fmt.Sprintf("🔄 Auto-reconnexion Go (%d/5) dans %v…", try, delay), "warn")
	time.Sleep(delay)
	if e.manualStop.Load() || e.gen.Load() != myGen {
		return
	}
	e.connectFlow(cid, myGen, true)
}

func (e *Engine) watchdogLoop(cid int64, myGen int64) {
	t := time.NewTicker(1 * time.Second)
	defer t.Stop()
	ticks := 0
	baseRx := readNetStat("rx_bytes")
	baseTx := readNetStat("tx_bytes")
	lastRx := int64(0)
	lastTx := int64(0)
	idleTicks := 0
	failedProbes := 0
	for range t.C {
		if e.gen.Load() != myGen || e.manualStop.Load() {
			return
		}
		ticks++
		e.mu.Lock()
		cmd := e.xrayCmd
		port := e.socksPort
		connAt := e.connectedAt
		tunOn := e.tunActive
		e.mu.Unlock()

		// Native Go process watchdog + periodic health check
		alive := cmd != nil && cmd.ProcessState == nil
		if alive && ticks%8 == 0 {
			if c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 350*time.Millisecond); err != nil {
				alive = false
			} else {
				_ = c.Close()
			}
		}
		if !alive {
			e.log("Tunnel Xray arrêté — déclenchement auto-reconnexion Go…", "warn")
			e.scheduleReconnect(cid, myGen, true)
			return
		}

		var rx, tx, down, up int64
		if tunOn {
			curRx := readNetStat("rx_bytes")
			curTx := readNetStat("tx_bytes")
			if curRx >= baseRx {
				rx = curRx - baseRx
			}
			if curTx >= baseTx {
				tx = curTx - baseTx
			}
			down = rx - lastRx
			up = tx - lastTx
			if down < 0 {
				down = 0
			}
			if up < 0 {
				up = 0
			}
			lastRx = rx
			lastTx = tx
			if down == 0 && up == 0 {
				idleTicks++
			} else {
				idleTicks = 0
				failedProbes = 0
			}
		} else {
			idleTicks++
		}

		// Real end-to-end Go SOCKS5 health check when idle (catches dead sockets after Wi-Fi/4G drop or switch)
		if idleTicks >= 12 && ticks%12 == 0 {
			s := loadStore()
			if s.AutoReconnect {
				if verifySocksHTTP(port, 4500*time.Millisecond) {
					failedProbes = 0
				} else {
					failedProbes++
					if failedProbes >= 2 {
						e.log("Tunnel muet après perte réseau — reconnexion automatique (Go)…", "warn")
						e.scheduleReconnect(cid, myGen, true)
						return
					}
				}
			}
		}

		if e.onEvent != nil {
			e.onEvent("stats", map[string]any{
				"connectedAt": connAt,
				"socksPort":   port,
				"tunActive":   tunOn,
				"rx":          rx,
				"tx":          tx,
				"down":        down,
				"up":          up,
			})
		}
	}
}
