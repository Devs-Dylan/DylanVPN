package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"strings"
)

func encryptBlob(payload map[string]any, hwid, pepper string) (string, error) {
	plain, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	key := sha256.Sum256([]byte(pepper + ":" + strings.ToUpper(strings.TrimSpace(hwid))))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	ct := gcm.Seal(nil, nonce, plain, nil)
	raw := append(nonce, ct...)
	return "BLKX1." + base64.RawURLEncoding.EncodeToString(raw), nil
}

func decryptBlob(blob, hwid, pepper string) (map[string]any, error) {
	if !strings.HasPrefix(blob, "BLKX1.") || len(blob) > 65536 {
		return nil, errors.New("format BLKX1 invalide")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(blob[6:], "="))
	if err != nil || len(raw) < 29 {
		return nil, errors.New("blob corrompu")
	}
	key := sha256.Sum256([]byte(pepper + ":" + strings.ToUpper(strings.TrimSpace(hwid))))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, raw[:12], raw[12:], nil)
	if err != nil {
		return nil, errors.New("échec déchiffrement")
	}
	var out map[string]any
	if err := json.Unmarshal(plain, &out); err != nil {
		return nil, err
	}
	return out, nil
}
