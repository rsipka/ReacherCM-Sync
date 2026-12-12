package link

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"time"
)

// ServerName is the name clients send in the agent TLS handshake. The agent
// is identified by its pinned public key, not by a certificate authority.
const ServerName = "reacher-link-agent"

// AgentCertificate makes a self-signed certificate for the agent's key.
func AgentCertificate(key ed25519.PrivateKey) (tls.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return tls.Certificate{}, err
	}
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: ServerName}, DNSNames: []string{ServerName},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// AgentTLSConfig is the agent's TLS 1.3 server configuration.
func AgentTLSConfig(key ed25519.PrivateKey) (*tls.Config, error) {
	cert, err := AgentCertificate(key)
	if err != nil {
		return nil, err
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, NextProtos: []string{"reacher-link/1"}}, nil
}

// PinnedTLSConfig accepts only an agent presenting the given Ed25519 key.
func PinnedTLSConfig(agentKey ed25519.PublicKey) *tls.Config {
	pinned := bytes.Clone(agentKey)
	return &tls.Config{
		ServerName: ServerName, MinVersion: tls.VersionTLS13, NextProtos: []string{"reacher-link/1"},
		// The certificate is checked against the pinned key below instead of a CA.
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return errors.New("agent sent no certificate")
			}
			cert, err := x509.ParseCertificate(raw[0])
			if err != nil {
				return err
			}
			key, ok := cert.PublicKey.(ed25519.PublicKey)
			if !ok || !bytes.Equal(key, pinned) {
				return errors.New("agent key does not match")
			}
			return nil
		},
	}
}
