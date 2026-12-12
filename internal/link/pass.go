// Package link implements Reacher Link: agents inside private networks that
// carry Reacher CM connections, a hub that pairs clients with agents, and the
// short-lived connect passes the Sync server signs for each connection.
package link

import (
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// PassLifetime bounds how long a signed pass can start a connection.
const PassLifetime = 2 * time.Minute

const passVersion = 1

var (
	ErrPass        = errors.New("invalid connect pass")
	ErrPassExpired = errors.New("connect pass expired")
)

// Pass authorizes one connection from one device through one agent to one target.
type Pass struct {
	Version      int    `json:"v"`
	ID           string `json:"id"`
	Agent        string `json:"agent"`
	Organization string `json:"org"`
	Account      int64  `json:"acct"`
	Username     string `json:"user"`
	Device       string `json:"dev"`
	Host         string `json:"host"`
	Port         int    `json:"port"`
	Expires      int64  `json:"exp"`
}

// DerivePassKey derives the pass signing key from the server's settings key,
// so the hub and the server agree on it without storing another secret.
func DerivePassKey(settingsKey []byte) (ed25519.PrivateKey, error) {
	if len(settingsKey) != 32 {
		return nil, errors.New("settings key must be 32 bytes")
	}
	seed, err := hkdf.Key(sha256.New, settingsKey, nil, "reacher-link pass signing key v1", ed25519.SeedSize)
	if err != nil {
		return nil, err
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// NewPass fills the identifier and expiry of a pass.
func NewPass(now time.Time) Pass {
	var id [16]byte
	rand.Read(id[:])
	return Pass{Version: passVersion, ID: base64.RawURLEncoding.EncodeToString(id[:]), Expires: now.Add(PassLifetime).Unix()}
}

// SignPass encodes a pass as base64url(JSON) "." base64url(signature).
func SignPass(key ed25519.PrivateKey, pass Pass) (string, error) {
	payload, err := json.Marshal(pass)
	if err != nil {
		return "", err
	}
	encoded := base64.RawURLEncoding.EncodeToString(payload)
	signature := ed25519.Sign(key, []byte(encoded))
	return encoded + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

// VerifyPass checks the signature, version and expiry of a pass.
func VerifyPass(key ed25519.PublicKey, token string, now time.Time) (Pass, error) {
	var pass Pass
	if len(key) != ed25519.PublicKeySize || len(token) > 4096 {
		return pass, ErrPass
	}
	encoded, sig, found := strings.Cut(token, ".")
	if !found {
		return pass, ErrPass
	}
	signature, err := base64.RawURLEncoding.Strict().DecodeString(sig)
	if err != nil || !ed25519.Verify(key, []byte(encoded), signature) {
		return pass, ErrPass
	}
	payload, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil || json.Unmarshal(payload, &pass) != nil {
		return Pass{}, ErrPass
	}
	if pass.Version != passVersion || pass.ID == "" || pass.Agent == "" || pass.Port < 1 || pass.Port > 65535 {
		return Pass{}, ErrPass
	}
	if now.Unix() >= pass.Expires {
		return Pass{}, ErrPassExpired
	}
	return pass, nil
}

// EncodeKey and DecodeKey move public keys through JSON as base64url.
func EncodeKey(key []byte) string { return base64.RawURLEncoding.EncodeToString(key) }

func DecodeKey(value string, size int) ([]byte, error) {
	key, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil || len(key) != size {
		return nil, errors.New("invalid key")
	}
	return key, nil
}
