package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

var httpClient = &http.Client{Timeout: 15 * time.Second}

func apiGet(path string) (map[string]any, error) {
	resp, err := httpClient.Get(panelURL + path)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("réponse invalide (%d)", resp.StatusCode)
	}
	return out, nil
}

func apiPost(path string, payload map[string]any) (map[string]any, error) {
	b, _ := json.Marshal(payload)
	req, err := http.NewRequest("POST", panelURL+path, bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("réponse invalide (%d)", resp.StatusCode)
	}
	return out, nil
}

func panelSync(hwid string) (int, error) {
	data, err := apiPost("/api/hello", map[string]any{
		"hwid":     hwid,
		"platform": "ubuntu",
		"version":  appVersion,
	})
	if err != nil {
		return 0, err
	}
	if ok, _ := data["ok"].(bool); !ok {
		return 0, fmt.Errorf("%s", toStr(data["error"]))
	}
	s := loadStore()
	if soc, ok := data["socials"].(map[string]any); ok {
		s.Socials = soc
	}
	count := 0
	validCids := map[int64]bool{}
	if arr, ok := data["assigned_configs"].([]any); ok {
		for _, item := range arr {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			blob := toStr(m["blob"])
			if blob != "" {
				if saved, err := upsertConfig(s, blob, hwid, m); err == nil {
					if cid := toInt64(saved["cid"]); cid > 0 {
						validCids[cid] = true
					}
					count++
				}
			}
		}
		// Purge automatique des configs panel expirées, épuisées ou révoquées
		kept := make([]map[string]any, 0, len(s.Configs))
		for _, c := range s.Configs {
			cid := toInt64(c["cid"])
			if cid > 0 && !validCids[cid] {
				if s.ActiveCID == cid {
					s.ActiveCID = 0
				}
				continue
			}
			kept = append(kept, c)
		}
		s.Configs = kept
		if s.ActiveCID == 0 && len(s.Configs) > 0 {
			s.ActiveCID = toInt64(s.Configs[0]["cid"])
		}
	}
	_ = saveStore(s)
	return count, nil
}

func panelRedeem(hwid, code string) (map[string]any, error) {
	data, err := apiPost("/api/redeem", map[string]any{
		"hwid":     hwid,
		"platform": "ubuntu",
		"code":     code,
	})
	if err != nil {
		return nil, err
	}
	if ok, _ := data["ok"].(bool); !ok {
		return data, fmt.Errorf("%s", toStr(data["error"]))
	}
	if blob := toStr(data["blob"]); blob != "" {
		s := loadStore()
		entry, err := upsertConfig(s, blob, hwid, data)
		if err != nil {
			return nil, err
		}
		s.ActiveCID = toInt64(entry["cid"])
		_ = saveStore(s)
		data["name"] = entry["name"]
	}
	return data, nil
}

func panelReferral(hwid string) (map[string]any, error) {
	return apiGet("/api/referral/status?hwid=" + url.QueryEscape(hwid))
}

func panelApplyReferral(hwid, promo string) (map[string]any, error) {
	return apiPost("/api/referral/apply", map[string]any{"hwid": hwid, "promo": promo})
}

func panelClaimBonus(hwid string) (map[string]any, error) {
	return apiPost("/api/referral/claim-bonus", map[string]any{"hwid": hwid})
}

func panelAccount(hwid string) (map[string]any, error) {
	return apiGet("/api/account/me?hwid=" + url.QueryEscape(hwid))
}
