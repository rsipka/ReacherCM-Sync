package portal

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	googleOIDCIssuer = "https://accounts.google.com"
	appleOIDCIssuer  = "https://appleid.apple.com"
)

type GoogleOIDCConfig struct {
	ClientID     string
	ClientSecret string
}

type AppleOIDCConfig struct {
	ClientID       string
	TeamID         string
	KeyID          string
	PrivateKeyFile string
}

func loadGoogleOIDC(ctx context.Context, config GoogleOIDCConfig, origin *url.URL, transport http.RoundTripper) (*OIDCProvider, error) {
	provider := OIDCConfig{Issuer: googleOIDCIssuer, Name: "Google", ClientID: config.ClientID, ClientSecret: config.ClientSecret}
	return loadOIDCProvider(ctx, provider, origin, transport, oidcGoogle, nil)
}

func loadAppleOIDC(ctx context.Context, config AppleOIDCConfig, origin *url.URL, transport http.RoundTripper) (*OIDCProvider, error) {
	host := origin.Hostname()
	if origin.Scheme != "https" || !strings.Contains(host, ".") || net.ParseIP(host) != nil {
		return nil, errors.New("Apple sign-in requires an HTTPS PUBLIC_URL with a registered domain name")
	}
	if config.ClientID == "" || config.TeamID == "" || config.KeyID == "" || config.PrivateKeyFile == "" {
		return nil, errors.New("Apple sign-in needs a Services ID, Team ID, Key ID, and private key file")
	}
	key, err := os.ReadFile(config.PrivateKeyFile)
	if err != nil {
		return nil, errors.New("could not read the Apple sign-in private key file")
	}
	secret, err := appleClientSecret(config, key)
	if err != nil {
		return nil, err
	}
	provider := OIDCConfig{Issuer: appleOIDCIssuer, Name: "Apple", ClientID: config.ClientID}
	return loadOIDCProvider(ctx, provider, origin, transport, oidcApple, secret)
}

// Create a new short-lived secret for each code exchange, so the operator
// only needs to replace the signing key when rotating the Apple credential.
func appleClientSecret(config AppleOIDCConfig, privateKey []byte) (func(time.Time) (string, error), error) {
	invalidKey := errors.New("the Apple sign-in key must be a PKCS#8 P-256 private key")
	block, remainder := pem.Decode(privateKey)
	if block == nil || block.Type != "PRIVATE KEY" || len(bytes.TrimSpace(remainder)) != 0 {
		return nil, invalidKey
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	private, ok := key.(*ecdsa.PrivateKey)
	if err != nil || !ok || private.Curve != elliptic.P256() {
		return nil, invalidKey
	}
	options := (&jose.SignerOptions{}).WithHeader("kid", config.KeyID)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: private}, options)
	if err != nil {
		return nil, invalidKey
	}
	return func(now time.Time) (string, error) {
		return jwt.Signed(signer).Claims(jwt.Claims{
			Issuer: config.TeamID, Subject: config.ClientID, Audience: jwt.Audience{appleOIDCIssuer},
			IssuedAt: jwt.NewNumericDate(now), Expiry: jwt.NewNumericDate(now.Add(5 * time.Minute)),
		}).Serialize()
	}, nil
}

func (settings *runtimeSettings) oidcProviders() []*OIDCProvider {
	var active []*OIDCProvider
	if settings.provider != nil {
		active = append(active, settings.provider)
	}
	for _, provider := range settings.namedOIDC {
		// A custom configuration takes precedence for its issuer so the
		// existing client ID and callback continue to work.
		if provider != nil && (settings.provider == nil || settings.provider.issuer != provider.issuer) {
			active = append(active, provider)
		}
	}
	return active
}

func (settings *runtimeSettings) oidcProvider(kind oidcKind) *OIDCProvider {
	for _, provider := range settings.oidcProviders() {
		if provider.kind == kind {
			return provider
		}
	}
	return nil
}

type oidcProviderPage struct {
	Kind   oidcKind
	Name   string
	Linked bool
}

func (view oidcProviderPage) SignInPath() string {
	return view.Kind.path("/oidc", "sign-in")
}

func (view oidcProviderPage) ManagePath() string {
	if view.Linked {
		return view.Kind.path("/account/oidc", "unlink")
	}
	return view.Kind.path("/account/oidc", "link")
}
