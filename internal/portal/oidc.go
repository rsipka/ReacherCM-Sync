package portal

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/rsipka/ReacherCM-Sync/internal/store"
	"golang.org/x/oauth2"
)

const oidcFlowLifetime = 10 * time.Minute

type OIDCConfig struct {
	Issuer       string
	Name         string
	ClientID     string
	ClientSecret string
}

type OIDCProvider struct {
	authorizationOrigin string
	issuer              string
	name                string
	oauth               oauth2.Config
	verifier            *oidc.IDTokenVerifier
	client              *http.Client
}

func LoadOIDC(ctx context.Context, config OIDCConfig, publicURL *url.URL) (*OIDCProvider, error) {
	return loadOIDC(ctx, config, publicURL, nil)
}

func loadOIDC(ctx context.Context, config OIDCConfig, publicURL *url.URL, transport http.RoundTripper) (*OIDCProvider, error) {
	issuer, err := secureOIDCURL(config.Issuer)
	if err != nil || issuer.RawQuery != "" || issuer.ForceQuery {
		return nil, errors.New("OIDC_ISSUER must be an HTTPS issuer URL without a query or fragment")
	}
	if !validLabel(config.Name) || config.ClientID == "" || config.ClientSecret == "" {
		return nil, errors.New("OIDC requires a valid provider name, client ID, and client secret")
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   12 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	provider, err := oidc.NewProvider(oidc.ClientContext(ctx, client), config.Issuer)
	if err != nil {
		return nil, errors.New("could not discover the configured OIDC provider")
	}
	endpoint := provider.Endpoint()
	authorization, err := secureOIDCURL(endpoint.AuthURL)
	if err != nil {
		return nil, errors.New("OIDC authorization endpoint must use HTTPS")
	}
	var discovery struct {
		JWKSURL string `json:"jwks_uri"`
	}
	if err := provider.Claims(&discovery); err != nil {
		return nil, errors.New("invalid OIDC provider metadata")
	}
	for _, endpointURL := range []string{endpoint.TokenURL, discovery.JWKSURL} {
		if _, err := secureOIDCURL(endpointURL); err != nil {
			return nil, errors.New("OIDC token and signing-key endpoints must use HTTPS")
		}
	}
	callback := *publicURL
	callback.Path = "/oidc/callback"
	return &OIDCProvider{
		authorizationOrigin: authorization.Scheme + "://" + authorization.Host,
		issuer:              config.Issuer, name: config.Name, client: client,
		oauth: oauth2.Config{
			ClientID: config.ClientID, ClientSecret: config.ClientSecret,
			RedirectURL: callback.String(), Endpoint: endpoint, Scopes: []string{oidc.ScopeOpenID},
		},
		verifier: provider.VerifierContext(oidc.ClientContext(context.Background(), client), &oidc.Config{ClientID: config.ClientID}),
	}, nil
}

func secureOIDCURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return nil, errors.New("invalid HTTPS URL")
	}
	// The authorization endpoint host is also used as a literal CSP source.
	if strings.ContainsAny(u.Host, "*;") {
		return nil, errors.New("invalid HTTPS URL")
	}
	return u, nil
}

func (provider *OIDCProvider) identity(ctx context.Context, code string, flow store.OIDCFlow) (string, error) {
	ctx = oidc.ClientContext(ctx, provider.client)
	tokens, err := provider.oauth.Exchange(ctx, code, oauth2.VerifierOption(flow.Verifier))
	if err != nil {
		return "", fmt.Errorf("OIDC code exchange failed: %w", err)
	}
	raw, ok := tokens.Extra("id_token").(string)
	if !ok || len(raw) > 64<<10 {
		return "", errors.New("invalid OIDC ID token")
	}
	token, err := provider.verifier.Verify(ctx, raw)
	if err != nil {
		return "", err
	}
	if subtle.ConstantTimeCompare([]byte(token.Nonce), []byte(flow.Nonce)) != 1 {
		return "", errors.New("OIDC nonce did not match")
	}
	var claims struct {
		AuthorizedParty string `json:"azp"`
	}
	if err := token.Claims(&claims); err != nil {
		return "", err
	}
	if (len(token.Audience) > 1 || claims.AuthorizedParty != "") && claims.AuthorizedParty != provider.oauth.ClientID {
		return "", errors.New("OIDC authorized party did not match")
	}
	if token.IssuedAt.IsZero() || token.IssuedAt.After(time.Now().Add(time.Minute)) || !validOIDCSubject(token.Subject) {
		return "", errors.New("invalid OIDC subject or issuance time")
	}
	return token.Subject, nil
}

func validOIDCSubject(subject string) bool {
	if len(subject) == 0 || len(subject) > 255 {
		return false
	}
	for _, b := range []byte(subject) {
		if b < 0x20 || b > 0x7e {
			return false
		}
	}
	return true
}

func (p *Portal) beginOIDCSignIn(w http.ResponseWriter, r *http.Request) {
	if !p.parseForm(w, r) {
		return
	}
	p.beginOIDC(w, r, store.OIDCFlow{ApprovalRequest: requestID(r.PostForm.Get("request"))})
}

func (p *Portal) beginOIDCLink(w http.ResponseWriter, r *http.Request, account store.Account) {
	if _, ok := p.verifyOIDCPassword(w, r, account); !ok {
		return
	}
	p.beginOIDC(w, r, store.OIDCFlow{LinkAccountID: &account.ID})
}

func (p *Portal) beginOIDC(w http.ResponseWriter, r *http.Request, flow store.OIDCFlow) {
	provider := requestSettings(r).provider
	if !p.allowAttempt(r, "") {
		http.Error(w, "Too many requests. Try again shortly.", http.StatusTooManyRequests)
		return
	}
	state, browser := store.NewToken(), store.NewToken()
	flow.Nonce, flow.Verifier = store.NewToken(), oauth2.GenerateVerifier()
	if err := p.store.StartOIDCFlow(r.Context(), provider.issuer, provider.oauth.ClientID,
		state, browser, p.cookie(r, "session"), flow); err != nil {
		fail(w, err)
		return
	}
	p.setCookie(w, "oidc_flow", browser, oidcFlowLifetime)
	redirect(w, r, provider.oauth.AuthCodeURL(state, oidc.Nonce(flow.Nonce), oauth2.S256ChallengeOption(flow.Verifier)))
}

func (p *Portal) oidcCallback(w http.ResponseWriter, r *http.Request) {
	provider := requestSettings(r).provider
	query := r.URL.Query()
	if len(query["state"]) != 1 {
		http.Error(w, "This sign-in request expired or could not be verified. Start again.", http.StatusBadRequest)
		return
	}
	session := p.cookie(r, "session")
	flow, err := p.store.ConsumeOIDCFlow(r.Context(), provider.issuer, provider.oauth.ClientID,
		query.Get("state"), p.cookie(r, "oidc_flow"), session)
	if errors.Is(err, store.ErrGrant) {
		http.Error(w, "This sign-in request expired or could not be verified. Start again.", http.StatusBadRequest)
		return
	}
	if err != nil {
		fail(w, err)
		return
	}
	p.setCookie(w, "oidc_flow", "", -time.Second)
	if len(query["code"]) != 1 || query.Get("code") == "" || query.Has("error") {
		p.oidcFailure(w, r, flow, "The provider did not complete sign-in.")
		return
	}
	subject, err := provider.identity(r.Context(), query.Get("code"), flow)
	if err != nil {
		p.oidcFailure(w, r, flow, "The provider sign-in could not be verified. Try again.")
		return
	}
	if flow.LinkAccountID != nil {
		err = p.store.LinkOIDCIdentity(r.Context(), *flow.LinkAccountID, session, provider.issuer, subject)
		switch {
		case errors.Is(err, store.ErrAccount):
			redirect(w, r, "/sign-in")
		case errors.Is(err, store.ErrOIDCLink):
			p.oidcFailure(w, r, flow, "This provider identity or account is already linked.")
		case err != nil:
			fail(w, err)
		default:
			redirect(w, r, "/account?saved=oidc")
		}
		return
	}
	token, err := p.store.StartOIDCSession(r.Context(), provider.issuer, subject, session, time.Now().Add(sessionLifetime))
	if errors.Is(err, store.ErrAccount) {
		p.oidcFailure(w, r, flow, "Sign in with your username and link the provider in Account first.")
		return
	}
	if err != nil {
		fail(w, err)
		return
	}
	p.completeSignIn(w, r, token, flow.ApprovalRequest)
}

func (p *Portal) oidcFailure(w http.ResponseWriter, r *http.Request, flow store.OIDCFlow, message string) {
	if flow.LinkAccountID != nil {
		account, err := p.currentAccount(r)
		if errors.Is(err, store.ErrAccount) {
			redirect(w, r, "/sign-in")
			return
		}
		if err != nil {
			fail(w, err)
			return
		}
		p.render(w, r.WithContext(context.WithValue(r.Context(), signedInAccountContextKey{}, account)), http.StatusBadRequest, page{
			Title: "Account", View: "account", Session: account.Username, Email: account.Email, Error: message,
		})
		return
	}
	p.render(w, r, http.StatusUnauthorized, page{
		Title: "Sign in", View: "sign-in", AllowRegistration: true, Request: flow.ApprovalRequest, Error: message,
	})
}

func (p *Portal) verifyOIDCPassword(w http.ResponseWriter, r *http.Request, account store.Account) (string, bool) {
	if !p.parseForm(w, r) || !p.allowPasswordWork(w, r, account.Username) {
		return "", false
	}
	defer func() { <-p.passwordSlots }()
	_, hash, err := p.store.Credentials(r.Context(), account.Username)
	if err != nil {
		fail(w, err)
		return "", false
	}
	password := r.PostForm.Get("oidc_password")
	if password == "" || len(password) > 1024 || !verifyPassword(password, hash) {
		p.render(w, r, http.StatusForbidden, page{
			Title: "Account", View: "account", Session: account.Username, Email: account.Email,
			Error: "Enter your current password to change the provider link.",
		})
		return "", false
	}
	return hash, true
}

func (p *Portal) unlinkOIDC(w http.ResponseWriter, r *http.Request, account store.Account) {
	provider := requestSettings(r).provider
	hash, ok := p.verifyOIDCPassword(w, r, account)
	if !ok {
		return
	}
	if err := p.store.UnlinkOIDCIdentity(r.Context(), account.ID, provider.issuer, hash); err != nil {
		fail(w, err)
		return
	}
	redirect(w, r, "/account?saved=oidc-unlinked")
}

func whenOIDC(handler http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if requestSettings(r).provider == nil {
			http.NotFound(w, r)
			return
		}
		handler(w, r)
	}
}
