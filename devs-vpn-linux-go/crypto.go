package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
)

const (
	panelURL    = "https://devs-vpn-panel.vercel.app"
	codePepper  = "DevsVpn_2026_Pepper_9xK4mQ2z"
	appVersion  = "0.1.0-go"
	maxConfigs  = 50
)

type Store struct {
	Configs       []map[string]any `json:"configs"`
	ActiveCID     int64            `json:"activeCid"`
	EngineMode    string           `json:"engineMode"`
	AutoReconnect bool             `json:"autoReconnect"`
	TunMode       bool             `json:"tunMode"`
	SpeedUnit     string           `json:"speedUnit"`
	Socials       map[string]any   `json:"socials,omitempty"`
}

var storeMu sync.Mutex

func getHWID() string {
	raw := ""
	if b, err := os.ReadFile("/etc/machine-id"); err == nil {
		raw = strings.TrimSpace(string(b))
	}
	if raw == "" {
		host, _ := os.Hostname()
		u := "user"
		if cu, err := user.Current(); err == nil {
			u = cu.Username
		}
		raw = host + "-" + u
	}
	sum := sha256.Sum256([]byte("devsvpn:" + raw))
	h := strings.ToUpper(hex.EncodeToString(sum[:]))
	return fmt.Sprintf("%s-%s-%s-%s", h[0:4], h[4:8], h[8:12], h[12:16])
}

func configDir() string {
	base, err := os.UserConfigDir()
	if err != nil {
		base = filepath.Join(os.Getenv("HOME"), ".config")
	}
	d := filepath.Join(base, "devs-vpn-go-test")
	_ = os.MkdirAll(d, 0o700)
	return d
}

func storePath() string {
	return filepath.Join(configDir(), "configs.json")
}

func loadStore() *Store {
	storeMu.Lock()
	defer storeMu.Unlock()

	sp := storePath()
	// Seed from existing production devs-vpn configs once so user can test immediately without re-importing
	if _, err := os.Stat(sp); os.IsNotExist(err) {
		base, _ := os.UserConfigDir()
		prod := filepath.Join(base, "devs-vpn", "configs.json")
		if b, err := os.ReadFile(prod); err == nil && len(b) > 2 {
			_ = os.WriteFile(sp, b, 0o600)
		}
	}

	s := &Store{
		Configs:       []map[string]any{},
		EngineMode:    "auto",
		AutoReconnect: true,
		TunMode:       true,
		SpeedUnit:     "auto",
	}
	if b, err := os.ReadFile(sp); err == nil {
		_ = json.Unmarshal(b, s)
		if !strings.Contains(string(b), `"tunMode"`) {
			s.TunMode = true
		}
	}
	if s.Configs == nil {
		s.Configs = []map[string]any{}
	}
	if s.EngineMode == "" {
		s.EngineMode = "auto"
	}
	if s.SpeedUnit == "" {
		s.SpeedUnit = "auto"
	}
	return s
}

func saveStore(s *Store) error {
	storeMu.Lock()
	defer storeMu.Unlock()
	if len(s.Configs) > maxConfigs {
		s.Configs = s.Configs[:maxConfigs]
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	sp := storePath()
	tmp := sp + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, sp)
}

func decryptBlob(blob string, hwid string) (map[string]any, error) {
	if !strings.HasPrefix(blob, "BLKX1.") || len(blob) > 65536 {
		return nil, errors.New("format de configuration invalide")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(blob[6:], "="))
	if err != nil {
		return nil, errors.New("blob base64 invalide")
	}
	if len(raw) < 29 {
		return nil, errors.New("blob corrompu")
	}
	nonce := raw[:12]
	ctAndTag := raw[12:]

	key := sha256.Sum256([]byte(codePepper + ":" + hwid))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, nonce, ctAndTag, nil)
	if err != nil {
		return nil, errors.New("échec du déchiffrement (HWID différent ?)")
	}
	var out map[string]any
	if err := json.Unmarshal(plain, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func toInt64(v any) int64 {
	switch x := v.(type) {
	case float64:
		return int64(x)
	case int64:
		return x
	case int:
		return int64(x)
	case json.Number:
		n, _ := x.Int64()
		return n
	default:
		return 0
	}
}

func toFloat64(v any) float64 {
	switch x := v.(type) {
	case float64:
		return x
	case int64:
		return float64(x)
	case int:
		return float64(x)
	case json.Number:
		f, _ := x.Float64()
		return f
	default:
		return 0
	}
}

func toStr(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func upsertConfig(s *Store, blob string, hwid string, meta map[string]any) (map[string]any, error) {
	cfg, err := decryptBlob(blob, hwid)
	if err != nil {
		return nil, err
	}
	cid := toInt64(cfg["cid"])
	if meta != nil && toInt64(meta["cid"]) > 0 {
		cid = toInt64(meta["cid"])
	}
	if cid == 0 {
		cid = 1
	}
	entry := map[string]any{
		"cid":     cid,
		"name":    toStr(cfg["name"]),
		"carrier": toStr(cfg["carrier"]),
		"plan":    toStr(cfg["plan"]),
		"gb":      toFloat64(cfg["gb"]),
		"exp":     toInt64(cfg["exp"]),
		"used":    int64(0),
		"state":   "actif",
		"blob":    blob,
	}
	if meta != nil {
		for _, k := range []string{"name", "carrier", "plan", "state"} {
			if sv := toStr(meta[k]); sv != "" {
				entry[k] = sv
			}
		}
		if toFloat64(meta["gb"]) > 0 {
			entry["gb"] = toFloat64(meta["gb"])
		}
		if toInt64(meta["exp"]) > 0 {
			entry["exp"] = toInt64(meta["exp"])
		}
		if toInt64(meta["used"]) > 0 {
			entry["used"] = toInt64(meta["used"])
		}
	}
	found := false
	for i, c := range s.Configs {
		if toInt64(c["cid"]) == cid {
			if toInt64(entry["used"]) == 0 && toInt64(c["used"]) > 0 {
				entry["used"] = toInt64(c["used"])
			}
			s.Configs[i] = entry
			found = true
			break
		}
	}
	if !found {
		s.Configs = append([]map[string]any{entry}, s.Configs...)
	}
	if s.ActiveCID <= 0 {
		s.ActiveCID = cid
	}
	return entry, nil
}
