package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

var googleEdgeFallbacks = []string{
	"172.217.116.4",
	"172.217.112.4",
	"172.217.115.4",
	"172.217.118.4",
}

type ProbeTarget struct {
	ID      int    `json:"id"`
	Host    string `json:"host"`
	Port    int    `json:"port"`
	SNI     string `json:"sni"`
	HostHdr string `json:"host_hdr"`
	Path    string `json:"path"`
	Sec     string `json:"sec"`
}

type ProbeResult struct {
	ID int    `json:"id"`
	IP string `json:"ip"`
	Ms int64  `json:"ms"`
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

func probeOne(t ProbeTarget, ip string, timeout time.Duration) (int64, bool) {
	if t.Port <= 0 {
		t.Port = 443
	}
	sni := strings.TrimSpace(t.SNI)
	if sni == "" {
		sni = t.Host
	}
	hh := strings.TrimSpace(t.HostHdr)
	if hh == "" {
		hh = sni
	}
	wsPath := strings.TrimSpace(t.Path)
	if wsPath == "" {
		wsPath = "/"
	}

	start := time.Now()
	d := net.Dialer{Timeout: timeout}
	raw, err := d.Dial("tcp", fmt.Sprintf("%s:%d", ip, t.Port))
	if err != nil {
		return 0, false
	}
	if tc, ok := raw.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	_ = raw.SetDeadline(time.Now().Add(timeout))

	var conn net.Conn = raw
	if strings.ToLower(t.Sec) != "none" {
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
	br := bufio.NewReader(conn)
	line, err := br.ReadString('\n')
	if err != nil || !strings.Contains(line, " 101 ") {
		return 0, false
	}
	return time.Since(start).Milliseconds(), true
}

func cmdProbe() int {
	raw, err := io.ReadAll(os.Stdin)
	if err != nil {
		fmt.Println("[]")
		return 1
	}
	var targets []ProbeTarget
	if err := json.Unmarshal(raw, &targets); err != nil {
		fmt.Println("[]")
		return 1
	}

	type work struct {
		t  ProbeTarget
		ip string
	}
	var jobs []work
	for _, t := range targets {
		ips := resolveCandidates(t.Host)
		limit := len(ips)
		if limit > 2 {
			limit = 2
		}
		for i := 0; i < limit; i++ {
			jobs = append(jobs, work{t: t, ip: ips[i]})
		}
	}

	var mu sync.Mutex
	var results []ProbeResult
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)

	for _, j := range jobs {
		wg.Add(1)
		go func(j work) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if ms, ok := probeOne(j.t, j.ip, 3800*time.Millisecond); ok {
				mu.Lock()
				results = append(results, ProbeResult{ID: j.t.ID, IP: j.ip, Ms: ms})
				mu.Unlock()
			}
		}(j)
	}
	wg.Wait()

	sort.Slice(results, func(i, j int) bool { return results[i].Ms < results[j].Ms })
	if results == nil {
		results = []ProbeResult{}
	}
	out, _ := json.Marshal(results)
	fmt.Println(string(out))
	return 0
}

func cmdVerify(addr string) int {
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		return 1
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(7 * time.Second))

	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return 1
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil || resp[0] != 0x05 || resp[1] != 0x00 {
		return 1
	}
	host := "connectivitycheck.gstatic.com"
	req := make([]byte, 0, 7+len(host))
	req = append(req, 0x05, 0x01, 0x00, 0x03, byte(len(host)))
	req = append(req, []byte(host)...)
	portBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(portBuf, 80)
	req = append(req, portBuf...)
	if _, err := conn.Write(req); err != nil {
		return 1
	}
	crep := make([]byte, 4)
	if _, err := io.ReadFull(conn, crep); err != nil || crep[1] != 0x00 {
		return 1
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
		return 1
	}
	buf := make([]byte, 32)
	n, err := conn.Read(buf)
	if err != nil && n <= 0 {
		return 1
	}
	if strings.HasPrefix(string(buf[:n]), "HTTP/") {
		return 0
	}
	return 1
}

func main() {
	if len(os.Args) < 2 {
		os.Exit(2)
	}
	switch os.Args[1] {
	case "probe":
		os.Exit(cmdProbe())
	case "verify":
		addr := "127.0.0.1:10808"
		if len(os.Args) >= 3 {
			addr = os.Args[2]
		}
		os.Exit(cmdVerify(addr))
	default:
		os.Exit(2)
	}
}
