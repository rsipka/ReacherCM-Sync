package portal

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

const passkeyTimeout = 3 * time.Minute

type passkeyUser struct {
	name        string
	handle      []byte
	credentials []webauthn.Credential
}

func (u passkeyUser) WebAuthnID() []byte                         { return u.handle }
func (u passkeyUser) WebAuthnName() string                       { return u.name }
func (u passkeyUser) WebAuthnDisplayName() string                { return u.name }
func (u passkeyUser) WebAuthnCredentials() []webauthn.Credential { return u.credentials }

type passkeyFlow struct {
	Session webauthn.SessionData
	Request string
	Label   string
}

func passkeyProvider(publicURL *url.URL) *webauthn.WebAuthn {
	host := strings.ToLower(publicURL.Hostname())
	if net.ParseIP(host) != nil || (publicURL.Scheme != "https" && host != "localhost") {
		return nil
	}
	origin := url.URL{Scheme: publicURL.Scheme, Host: host}
	port := publicURL.Port()
	if port != "" && !(origin.Scheme == "https" && port == "443") && !(origin.Scheme == "http" && port == "80") {
		origin.Host = net.JoinHostPort(host, port)
	}
	timeout := webauthn.TimeoutConfig{Enforce: true, Timeout: passkeyTimeout, TimeoutUVD: passkeyTimeout}
	provider, err := webauthn.New(&webauthn.Config{
		RPID: host, RPDisplayName: "Reacher CM Sync", RPOrigins: []string{origin.String()},
		AttestationPreference:  protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{UserVerification: protocol.VerificationRequired},
		Timeouts:               webauthn.TimeoutsConfig{Login: timeout, Registration: timeout},
	})
	if err != nil {
		return nil
	}
	return provider
}

func (p *Portal) requirePasskeys(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if p.passkeys == nil {
			http.NotFound(w, r)
			return
		}
		next(w, r)
	}
}

func (p *Portal) beginPasskeySignIn(w http.ResponseWriter, r *http.Request) {
	if !p.parseForm(w, r) {
		return
	}
	if !p.allowAttempt(r, "") {
		localizedError(w, r, "Too many requests. Try again shortly.", http.StatusTooManyRequests)
		return
	}
	options, session, err := p.passkeys.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		fail(w, err)
		return
	}
	p.savePasskeyFlow(w, r, "sign-in", passkeyFlow{
		Session: *session, Request: requestID(r.PostForm.Get("request")),
	}, options)
}

func (p *Portal) beginPasskeyRegistration(w http.ResponseWriter, r *http.Request, account store.Account) {
	if _, ok := p.confirmCurrentPassword(w, r, account, func() {
		localizedError(w, r, "Enter your current password to add a passkey.", http.StatusForbidden)
	}); !ok {
		return
	}
	label := strings.TrimSpace(r.PostForm.Get("label"))
	if !validLabel(label) {
		localizedError(w, r, "Enter a passkey name from 1 to 64 characters.", http.StatusBadRequest)
		return
	}
	keys, err := p.store.Passkeys(r.Context(), account.ID, p.passkeys.Config.RPID)
	if err != nil {
		fail(w, err)
		return
	}
	if len(keys) >= store.MaxPasskeys {
		localizedError(w, r, "Remove a passkey before adding another.", http.StatusConflict)
		return
	}
	user, err := p.passkeyRegistrationUser(r.Context(), account)
	if err != nil {
		fail(w, err)
		return
	}
	exclude := make([]protocol.CredentialDescriptor, 0, len(keys))
	for _, key := range keys {
		var credential webauthn.Credential
		if err := json.Unmarshal(key.Data, &credential); err != nil {
			fail(w, err)
			return
		}
		exclude = append(exclude, credential.Descriptor())
	}
	options, session, err := p.passkeys.BeginRegistration(user,
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired), webauthn.WithExclusions(exclude))
	if err != nil {
		fail(w, err)
		return
	}
	p.savePasskeyFlow(w, r, "register", passkeyFlow{Session: *session, Label: label}, options)
}

func (p *Portal) passkeyRegistrationUser(ctx context.Context, account store.Account) (passkeyUser, error) {
	handle, err := p.store.PasskeyHandle(ctx, account.ID)
	return passkeyUser{name: account.Username, handle: handle}, err
}

func (p *Portal) savePasskeyFlow(w http.ResponseWriter, r *http.Request, purpose string, flow passkeyFlow, options any) {
	data, err := json.Marshal(flow)
	if err != nil {
		fail(w, err)
		return
	}
	token := store.NewToken()
	if err := p.store.SavePasskeyFlow(r.Context(), token, p.cookie(r, "csrf"), p.cookie(r, "session"),
		purpose, data, flow.Session.Expires); err != nil {
		fail(w, err)
		return
	}
	jsonResponse(w, http.StatusOK, struct {
		Flow    string `json:"flow"`
		Options any    `json:"options"`
	}{Flow: token, Options: options})
}

func (p *Portal) readPasskeyResponse(w http.ResponseWriter, r *http.Request, purpose string) (passkeyFlow, []byte, bool) {
	var flow passkeyFlow
	if !p.validCSRF(r, r.Header.Get("X-CSRF-Token")) {
		localizedError(w, r, "Form expired. Reload the page and try again.", http.StatusForbidden)
		return flow, nil, false
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err != nil {
		localizedError(w, r, "Invalid passkey response.", http.StatusBadRequest)
		return flow, nil, false
	}
	state, err := p.store.TakePasskeyFlow(r.Context(), r.Header.Get("X-Passkey-Flow"), p.cookie(r, "csrf"), p.cookie(r, "session"), purpose)
	switch {
	case errors.Is(err, store.ErrGrant):
		localizedError(w, r, "Passkey request expired. Start again.", http.StatusBadRequest)
		return flow, nil, false
	case err != nil:
		fail(w, err)
		return flow, nil, false
	}
	if err := json.Unmarshal(state, &flow); err != nil {
		fail(w, err)
		return flow, nil, false
	}
	if flow.Session.RelyingPartyID != p.passkeys.Config.RPID {
		localizedError(w, r, "Passkey request expired. Start again.", http.StatusBadRequest)
		return flow, nil, false
	}
	return flow, body, true
}

func (p *Portal) finishPasskeyRegistration(w http.ResponseWriter, r *http.Request, account store.Account) {
	flow, body, ok := p.readPasskeyResponse(w, r, "register")
	if !ok {
		return
	}
	response, err := protocol.ParseCredentialCreationResponseBytes(body)
	if err != nil {
		localizedError(w, r, "The browser returned an invalid passkey.", http.StatusBadRequest)
		return
	}
	user, err := p.passkeyRegistrationUser(r.Context(), account)
	if err != nil {
		fail(w, err)
		return
	}
	credential, err := p.passkeys.CreateCredential(user, flow.Session, response)
	if err != nil {
		localizedError(w, r, "Could not verify the new passkey. Try again.", http.StatusBadRequest)
		return
	}
	data, err := json.Marshal(credential)
	if err != nil {
		fail(w, err)
		return
	}
	err = p.store.AddPasskey(r.Context(), account.ID, p.cookie(r, "session"), p.passkeys.Config.RPID, flow.Label, credential.ID, data)
	switch {
	case errors.Is(err, store.ErrPasskeyLimit):
		localizedError(w, r, "Remove a passkey before adding another.", http.StatusConflict)
	case errors.Is(err, store.ErrPasskeyDuplicate):
		localizedError(w, r, "This passkey is already registered.", http.StatusConflict)
	case errors.Is(err, store.ErrAccount):
		localizedError(w, r, "Your session changed. Sign in and try again.", http.StatusUnauthorized)
	case err != nil:
		fail(w, err)
	default:
		jsonResponse(w, http.StatusOK, map[string]string{"next": accountSignInPath + "?saved=passkey"})
	}
}

func (p *Portal) finishPasskeySignIn(w http.ResponseWriter, r *http.Request) {
	flow, body, ok := p.readPasskeyResponse(w, r, "sign-in")
	if !ok {
		return
	}
	response, err := protocol.ParseCredentialRequestResponseBytes(body)
	if err != nil {
		rejectPasskeySignIn(w, r)
		return
	}
	var owner store.PasskeyOwner
	var lookupErr error
	_, credential, err := p.passkeys.ValidatePasskeyLogin(func(id, handle []byte) (webauthn.User, error) {
		owner, lookupErr = p.store.PasskeyOwner(r.Context(), id, p.passkeys.Config.RPID)
		if lookupErr != nil {
			return nil, lookupErr
		}
		if !bytes.Equal(handle, owner.Handle) {
			return nil, store.ErrAccount
		}
		var saved webauthn.Credential
		if lookupErr = json.Unmarshal(owner.Data, &saved); lookupErr != nil {
			return nil, lookupErr
		}
		return passkeyUser{name: owner.Username, handle: owner.Handle, credentials: []webauthn.Credential{saved}}, nil
	}, flow.Session, response)
	if lookupErr != nil && !errors.Is(lookupErr, store.ErrAccount) {
		fail(w, lookupErr)
		return
	}
	if err != nil || credential.Authenticator.CloneWarning {
		rejectPasskeySignIn(w, r)
		return
	}
	data, err := json.Marshal(credential)
	if err != nil {
		fail(w, err)
		return
	}
	session, err := p.store.StartPasskeySession(r.Context(), owner, credential.ID, data, p.cookie(r, "session"), time.Now().Add(sessionLifetime))
	if errors.Is(err, store.ErrAccount) {
		rejectPasskeySignIn(w, r)
		return
	}
	if err != nil {
		fail(w, err)
		return
	}
	next, err := p.signInDestination(r, session, flow.Request)
	if err != nil {
		fail(w, err)
		return
	}
	p.setSignInCookies(w, session)
	jsonResponse(w, http.StatusOK, map[string]string{"next": next})
}

func rejectPasskeySignIn(w http.ResponseWriter, r *http.Request) {
	localizedError(w, r, "Could not sign in with this passkey. Try again or use your password.", http.StatusUnauthorized)
}

func (p *Portal) removePasskey(w http.ResponseWriter, r *http.Request, account store.Account) {
	hash, ok := p.confirmCurrentPassword(w, r, account, func() {
		data := accountSettingsPage(account, "sign-in")
		data.Error = "Enter your current password to remove a passkey."
		p.render(w, r, http.StatusForbidden, data)
	})
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PostForm.Get("id"), 10, 64)
	if err != nil || id < 1 {
		http.NotFound(w, r)
		return
	}
	err = p.store.RemovePasskey(r.Context(), account.ID, id, hash)
	switch {
	case errors.Is(err, store.ErrAccount):
		http.NotFound(w, r)
	case err != nil:
		fail(w, err)
	default:
		redirect(w, r, accountSignInPath+"?saved=passkey-removed")
	}
}
