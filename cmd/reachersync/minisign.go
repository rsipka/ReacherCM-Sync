package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"strings"

	"golang.org/x/crypto/blake2b"
)

// minisignKey is a minisign public key, the format the Reacher CM app's
// release signing key (the Tauri updater key) uses.
type minisignKey struct {
	id  [8]byte
	key ed25519.PublicKey
}

// parseMinisignKey reads a public key as minisign prints it: the bare
// base64 line, the two-line file, or that file base64-encoded as Tauri
// keeps it.
func parseMinisignKey(text string) (minisignKey, error) {
	text = strings.TrimSpace(text)
	if !strings.Contains(text, "\n") && !strings.HasPrefix(text, "RW") {
		if decoded, err := base64.StdEncoding.DecodeString(text); err == nil {
			text = strings.TrimSpace(string(decoded))
		}
	}
	lines := strings.Split(text, "\n")
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(lines[len(lines)-1]))
	if err != nil || len(raw) != 42 || string(raw[:2]) != "Ed" {
		return minisignKey{}, errors.New("not a minisign Ed25519 public key")
	}
	var key minisignKey
	copy(key.id[:], raw[2:10])
	key.key = ed25519.PublicKey(raw[10:])
	return key, nil
}

// verifyMinisign checks a minisign signature file (or Tauri's base64 of
// one) over message, including the signed trusted comment.
func verifyMinisign(key minisignKey, message, signature []byte) error {
	text := strings.TrimSpace(string(signature))
	if !strings.HasPrefix(text, "untrusted comment:") {
		decoded, err := base64.StdEncoding.DecodeString(text)
		if err != nil {
			return errors.New("signature is not a minisign file")
		}
		text = strings.TrimSpace(string(decoded))
	}
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	if len(lines) != 4 || !strings.HasPrefix(lines[2], "trusted comment: ") {
		return errors.New("signature is not a minisign file")
	}
	blob, err := base64.StdEncoding.DecodeString(lines[1])
	if err != nil || len(blob) != 74 {
		return errors.New("signature is not a minisign file")
	}
	if !bytes.Equal(blob[2:10], key.id[:]) {
		return errors.New("signed with another key")
	}
	signed := message
	switch string(blob[:2]) {
	case "Ed":
	case "ED":
		sum := blake2b.Sum512(message)
		signed = sum[:]
	default:
		return errors.New("unknown signature algorithm")
	}
	sig := blob[10:]
	if !ed25519.Verify(key.key, signed, sig) {
		return errors.New("signature does not match")
	}
	global, err := base64.StdEncoding.DecodeString(lines[3])
	trusted := strings.TrimPrefix(lines[2], "trusted comment: ")
	if err != nil || !ed25519.Verify(key.key, append(append([]byte{}, sig...), trusted...), global) {
		return errors.New("trusted comment signature does not match")
	}
	return nil
}
