package portal

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

const desktopClient = "reachercm-desktop"
const mobileClient = "reachercm-mobile"
const webClient = "reachercm-web"
const flowCookie = "oauth_browser"

var pkceValue = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)
var oauthState = regexp.MustCompile(`^[A-Za-z0-9._~-]{16,128}$`)

func loopbackRedirect(value string) bool {
	u, err := url.Parse(value)
	if err != nil || u.Scheme != "http" || (u.Hostname() != "127.0.0.1" && u.Hostname() != "::1") ||
		u.User != nil || u.EscapedPath() != "/oauth/callback" || u.ForceQuery || u.RawQuery != "" || u.Fragment != "" ||
		u.Opaque != "" || u.Host != net.JoinHostPort(u.Hostname(), u.Port()) {
		return false
	}
	port, err := strconv.ParseUint(u.Port(), 10, 16)
	return err == nil && port > 0
}

func approvalPath(id string) string {
	return "/oauth/authorize?request=" + id
}

func withApproval(path, id string) string {
	if !store.ValidToken(id) {
		return path
	}
	separator := "?"
	if strings.Contains(path, "?") {
		separator = "&"
	}
	return path + separator + "request=" + id
}

func (p *Portal) authorization(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	if id := query.Get("request"); id != "" {
		p.showApproval(w, r, id)
		return
	}
	a := store.Authorization{
		RedirectURI: query.Get("redirect_uri"), State: query.Get("state"), Challenge: query.Get("code_challenge"),
		Label: strings.TrimSpace(query.Get("device_name")), Platform: query.Get("platform"),
	}
	desktop := query.Get("client_id") == desktopClient && loopbackRedirect(a.RedirectURI) && desktopPlatform(a.Platform)
	mobile := query.Get("client_id") == mobileClient && a.RedirectURI == store.MobileAuthorizationTarget &&
		(a.Platform == "iOS" || a.Platform == "Android") && store.ValidToken(a.State)
	web := query.Get("client_id") == webClient && a.RedirectURI == p.webCallback() && a.Platform == store.WebPlatform
	if (!desktop && !mobile && !web) || query.Get("response_type") != "code" ||
		query.Get("code_challenge_method") != "S256" || !store.ValidToken(a.Challenge) || !oauthState.MatchString(a.State) ||
		!validLabel(a.Label) {
		localizedError(w, r, "Invalid Reacher CM authorization request.", http.StatusBadRequest)
		return
	}
	if !p.allowAttempt(r, "") {
		localizedError(w, r, "Too many requests. Try again shortly.", http.StatusTooManyRequests)
		return
	}
	browser := p.cookie(r, flowCookie)
	if !store.ValidToken(browser) {
		browser = store.NewToken()
	}
	id, err := p.store.BeginAuthorization(r.Context(), a, browser)
	if err != nil {
		fail(w, err)
		return
	}
	p.setCookie(w, flowCookie, browser, 10*time.Minute)
	redirect(w, r, approvalPath(id))
}

func desktopPlatform(value string) bool {
	return value == "Linux" || value == "macOS" || value == "Windows"
}

func (p *Portal) showApproval(w http.ResponseWriter, r *http.Request, id string) {
	a, err := p.store.Authorization(r.Context(), id, p.cookie(r, flowCookie))
	if errors.Is(err, store.ErrGrant) {
		p.expiredApproval(w, r)
		return
	}
	if err != nil {
		fail(w, err)
		return
	}
	account, err := p.currentAccount(r)
	if errors.Is(err, store.ErrAccount) {
		redirect(w, r, withApproval("/sign-in", id))
		return
	}
	if err != nil {
		fail(w, err)
		return
	}
	// Some browsers apply form-action to redirects after a form submission.
	// The stored response target was validated as a literal loopback callback.
	if loopbackRedirect(a.RedirectURI) || a.RedirectURI == p.webCallback() {
		allowFormRedirect(w, a.RedirectURI)
	}
	r = r.WithContext(context.WithValue(r.Context(), signedInAccountContextKey{}, account))
	p.render(w, r, http.StatusOK, page{
		Title: "Allow this installation to sync?", View: "approve", Session: account.Username,
		Request: id, DeviceLabel: a.Label, DevicePlatform: a.Platform,
	})
}

func (p *Portal) expiredApproval(w http.ResponseWriter, r *http.Request) {
	p.render(w, r, http.StatusBadRequest, page{
		Title: "Approval expired", View: "expired",
		Error: "Start sign-in again in Reacher CM.",
	})
}

func (p *Portal) decideApproval(w http.ResponseWriter, r *http.Request, account store.Account) {
	if !p.parseForm(w, r) {
		return
	}
	action := r.PostForm.Get("decision")
	if action != "approve" && action != "deny" {
		localizedError(w, r, "Choose whether to approve this installation.", http.StatusBadRequest)
		return
	}
	if action == "approve" {
		if a, err := p.store.Authorization(r.Context(), r.PostForm.Get("request"), p.cookie(r, flowCookie)); err == nil && a.Platform == store.WebPlatform {
			secured, err := p.store.HasSecondFactor(r.Context(), account.ID)
			if err != nil {
				fail(w, err)
				return
			}
			if !secured {
				localizedError(w, r, "The web app needs two-factor sign-in or a passkey on your account. Set one up under Account, then sign in again.", http.StatusForbidden)
				return
			}
		}
	}
	a, code, err := p.store.DecideAuthorization(r.Context(), r.PostForm.Get("request"), p.cookie(r, flowCookie), p.cookie(r, "session"), account.ID, action == "approve")
	if errors.Is(err, store.ErrSession) {
		redirect(w, r, withApproval("/sign-in", r.PostForm.Get("request")))
		return
	}
	if errors.Is(err, store.ErrGrant) {
		p.expiredApproval(w, r)
		return
	}
	if err != nil {
		fail(w, err)
		return
	}
	if a.RedirectURI == store.MobileAuthorizationTarget {
		title := "Sign-in approved"
		if action == "deny" {
			title = "Sign-in denied"
		}
		p.render(w, r, http.StatusOK, page{Title: title, View: "mobile-authorized", Session: account.Username})
		return
	}
	callback, err := url.Parse(a.RedirectURI)
	if err != nil || (!loopbackRedirect(a.RedirectURI) && a.RedirectURI != p.webCallback()) {
		localizedError(w, r, "Invalid Reacher CM callback.", http.StatusBadRequest)
		return
	}
	query := url.Values{"state": {a.State}}
	if action == "approve" {
		query.Set("code", code)
	} else {
		query.Set("error", "access_denied")
	}
	callback.RawQuery = query.Encode()
	redirect(w, r, callback.String())
}

func (p *Portal) token(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := r.ParseForm(); err != nil {
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	form := r.PostForm
	client := form.Get("client_id")
	if (client != desktopClient && client != webClient) || r.Header.Get("Authorization") != "" {
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid_client"})
		return
	}
	grantType := form.Get("grant_type")
	limiter := &p.signInAttempts
	if grantType == "refresh_token" {
		limiter = &p.refreshAttempts
	}
	if !limiter.allow(p.clientAddress(r), "") {
		w.Header().Set("Retry-After", "60")
		jsonResponse(w, http.StatusTooManyRequests, map[string]string{"error": "temporarily_unavailable"})
		return
	}
	var value store.DeviceTokens
	var err error
	switch grantType {
	case "authorization_code":
		verifier, callback := form.Get("code_verifier"), form.Get("redirect_uri")
		validCallback := loopbackRedirect(callback)
		if client == webClient {
			validCallback = callback == p.webCallback()
		}
		if !pkceValue.MatchString(verifier) || !validCallback {
			jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
			return
		}
		sum := sha256.Sum256([]byte(verifier))
		value, err = p.store.ExchangeAuthorization(r.Context(), form.Get("code"), callback, base64.RawURLEncoding.EncodeToString(sum[:]))
	case "refresh_token":
		value, err = p.store.RefreshDeviceWithRetry(r.Context(), form.Get("refresh_token"), form.Get("retry_secret"))
	default:
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "unsupported_grant_type"})
		return
	}
	if errors.Is(err, store.ErrGrant) || errors.Is(err, store.ErrDeviceToken) {
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
		return
	}
	if err != nil {
		fail(w, err)
		return
	}
	w.Header().Set("Pragma", "no-cache")
	jsonResponse(w, http.StatusOK, value)
}

func (p *Portal) revokeToken(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := r.ParseForm(); err != nil {
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	if client := r.PostForm.Get("client_id"); (client != desktopClient && client != webClient) || r.Header.Get("Authorization") != "" {
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid_client"})
		return
	}
	if !p.allowAttempt(r, "") {
		w.Header().Set("Retry-After", "60")
		jsonResponse(w, http.StatusTooManyRequests, map[string]string{"error": "temporarily_unavailable"})
		return
	}
	if err := p.store.RevokeByToken(r.Context(), r.PostForm.Get("token")); err != nil {
		fail(w, err)
		return
	}
	w.WriteHeader(http.StatusOK)
}

// The phone can resume a browser flow after the OS suspends the app. Its
// verifier stays in the app, and the browser never receives a device token.
func (p *Portal) redeemMobileAuthorization(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 2048)
	if r.ParseForm() != nil || r.Header.Get("Authorization") != "" {
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	state, verifier := r.PostForm.Get("state"), r.PostForm.Get("code_verifier")
	if !store.ValidToken(state) || !store.ValidToken(verifier) {
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	if !p.allowMobileRedemption(w, r) {
		return
	}
	defer func() { <-p.mobileRedeemSlots }()
	sum := sha256.Sum256([]byte(verifier))
	value, err := p.store.RedeemMobileAuthorization(r.Context(), state, base64.RawURLEncoding.EncodeToString(sum[:]))
	if errors.Is(err, store.ErrMobileAuthorizationDenied) {
		jsonResponse(w, http.StatusForbidden, map[string]string{"error": "access_denied"})
		return
	}
	if err != nil {
		pairingError(w, err)
		return
	}
	jsonResponse(w, http.StatusOK, value)
}

// webAppURL is where the web app is served: WEB_APP_URL, or /web on the
// server's own origin.
func (p *Portal) webAppURL() string {
	if web := p.settings.defaults.WebAppURL; web != "" {
		return strings.TrimSuffix(web, "/")
	}
	return p.publicURL.String() + "/web"
}

// webCallback is the only redirect the web app's sign-in may use.
func (p *Portal) webCallback() string { return p.webAppURL() + "/oauth/callback" }
