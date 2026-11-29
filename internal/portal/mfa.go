package portal

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/rsipka/ReacherCM-Sync/internal/store"
	"github.com/skip2/go-qrcode"
)

const mfaPath = "/account/security"
const mfaIssuer = "Reacher CM Sync"

var totpEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

type mfaPage struct {
	store.BrowserMFA
	EmailAvailable bool
	TOTPAvailable  bool
	SetupKey       string
	RecoveryCodes  []string
	Next           string
}

func (p *Portal) signInDestination(r *http.Request, session, request string) (string, error) {
	m, err := p.store.BrowserMFA(r.Context(), session)
	if err != nil {
		return "", err
	}
	if m.NeedsVerification() || m.NeedsEnrollment() {
		return withApproval(mfaPath, request), nil
	}
	return signedInPath(request), nil
}

func (p *Portal) mfaSession(w http.ResponseWriter, r *http.Request) (store.BrowserMFA, bool) {
	m, err := p.store.BrowserMFA(r.Context(), p.cookie(r, "session"))
	if errors.Is(err, store.ErrAccount) {
		request := requestID(r.URL.Query().Get("request"))
		if r.Method == http.MethodPost {
			request = requestID(r.PostForm.Get("request"))
		}
		redirect(w, r, withApproval("/sign-in", request))
		return m, false
	}
	if err != nil {
		fail(w, err)
	}
	return m, err == nil
}

func (p *Portal) showMFA(w http.ResponseWriter, r *http.Request) {
	if m, ok := p.mfaSession(w, r); ok {
		message := ""
		if r.URL.Query().Get("sent") == "1" && m.Challenge == "email" {
			message = "Verification code sent."
		}
		p.renderMFA(w, r, m, http.StatusOK, message, "")
	}
}

func (p *Portal) renderMFA(w http.ResponseWriter, r *http.Request, m store.BrowserMFA, status int, message, problem string) {
	request := requestID(r.FormValue("request"))
	smtp := requestSettings(r).smtp
	data := &mfaPage{
		BrowserMFA: m, TOTPAvailable: p.settings.key != nil,
		EmailAvailable: smtp.Enabled && smtp.validate() == nil && smtpMailbox(m.Email),
		Next:           signedInPath(request),
	}
	if !m.NeedsVerification() && m.Challenge == "totp" && p.settings.key != nil {
		secret, err := p.settings.key.Open(nil, nil, m.ChallengeSecret, mfaAAD(m.ID))
		if err != nil {
			fail(w, err)
			return
		}
		data.SetupKey = totpEncoding.EncodeToString(secret)
	}
	view := page{Title: "Two-factor authentication", View: "mfa", PortalLanguage: m.PortalLanguage, MFA: data, Request: request, Message: message, Error: problem}
	if !m.NeedsVerification() && !m.NeedsEnrollment() {
		r = r.WithContext(context.WithValue(r.Context(), signedInAccountContextKey{}, m.Account))
		view.Title, view.View = "Account Settings", "account"
		view.Session = m.Username
		view.AccountSection = "security"
	}
	p.render(w, r, status, view)
}

func (p *Portal) beginMFA(w http.ResponseWriter, r *http.Request) {
	if !p.parseForm(w, r) {
		return
	}
	m, ok := p.mfaSession(w, r)
	if !ok {
		return
	}
	session := p.cookie(r, "session")
	method := r.PostForm.Get("method")
	request := requestID(r.PostForm.Get("request"))
	var secret []byte
	var email, code string
	smtp := requestSettings(r).smtp
	switch method {
	case "totp":
		if p.settings.key == nil {
			p.renderMFA(w, r, m, http.StatusServiceUnavailable, "", "Ask the server operator to configure the settings encryption key.")
			return
		}
		raw := make([]byte, 20)
		rand.Read(raw)
		secret = p.settings.key.Seal(nil, nil, raw, mfaAAD(m.ID))
	case "email":
		if !smtp.Enabled || smtp.validate() != nil || !smtpMailbox(m.Email) {
			p.renderMFA(w, r, m, http.StatusServiceUnavailable, "", "Email codes are unavailable. Use a recovery code if you have one.")
			return
		}
		random, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
		if err != nil {
			fail(w, err)
			return
		}
		email, code = m.Email, fmt.Sprintf("%06d", random.Int64())
		secret = emailCodeDigest(session, code)
	default:
		localizedError(w, r, "Unknown verification method.", http.StatusBadRequest)
		return
	}
	saved, err := p.store.StartMFAChallenge(r.Context(), session, method, email, secret)
	switch {
	case errors.Is(err, store.ErrMFARate):
		p.renderMFA(w, r, m, http.StatusTooManyRequests, "", "Wait a minute before requesting another email code.")
	case errors.Is(err, store.ErrAccount):
		redirect(w, r, withApproval(mfaPath, request))
	case err != nil:
		fail(w, err)
	case method == "email" && saved:
		if err := smtp.deliver(r.Context(), email, "Reacher CM Sync verification code",
			"Your Reacher CM Sync verification code is "+code+". It expires in five minutes."); err != nil {
			p.renderMFA(w, r, m, http.StatusServiceUnavailable, "", "The email could not be sent. Try again in a minute.")
			return
		}
		redirect(w, r, withApproval(mfaPath+"?sent=1", request))
	default:
		redirect(w, r, withApproval(mfaPath, request))
	}
}

func (p *Portal) verifyMFA(w http.ResponseWriter, r *http.Request) {
	if !p.parseForm(w, r) {
		return
	}
	m, ok := p.mfaSession(w, r)
	if !ok {
		return
	}
	session := p.cookie(r, "session")
	method := r.PostForm.Get("method")
	code := strings.TrimSpace(r.PostForm.Get("code"))
	recovery := r.PostForm.Get("recovery") == "1"
	var recoveryCode string
	var recoveryCodes []string
	if recovery {
		if !m.NeedsVerification() {
			localizedError(w, r, "Recovery codes are for sign-in.", http.StatusBadRequest)
			return
		}
		recoveryCode = code
		if !store.ValidToken(recoveryCode) {
			recoveryCode = "invalid"
		}
	} else if !m.NeedsVerification() {
		for range 8 {
			recoveryCodes = append(recoveryCodes, store.NewToken())
		}
	}
	token, err := p.store.FinishBrowserMFA(r.Context(), session, method, recoveryCode, recoveryCodes,
		func(current store.BrowserMFA) (int64, bool, error) {
			if len(code) != 6 || strings.Trim(code, "0123456789") != "" {
				return -1, false, nil
			}
			if method == "email" {
				return -1, current.Challenge == "email" && hmac.Equal(current.ChallengeSecret, emailCodeDigest(session, code)), nil
			}
			if p.settings.key == nil {
				return -1, false, nil
			}
			secret := current.Secret
			if !current.NeedsVerification() {
				secret = current.ChallengeSecret
			}
			raw, err := p.settings.key.Open(nil, nil, secret, mfaAAD(current.ID))
			if err != nil {
				return -1, false, err
			}
			now := time.Now().Unix() / 30
			for _, step := range []int64{now, now - 1, now + 1} {
				if hmac.Equal([]byte(code), []byte(totpCode(raw, step))) {
					return step, true, nil
				}
			}
			return -1, false, nil
		})
	request := requestID(r.PostForm.Get("request"))
	switch {
	case errors.Is(err, store.ErrMFACode):
		p.renderMFA(w, r, m, http.StatusUnauthorized, "", "That code is invalid, expired, or already used. Enter a new code.")
	case errors.Is(err, store.ErrMFARate):
		p.renderMFA(w, r, m, http.StatusTooManyRequests, "", "Too many attempts. Wait five minutes and try again.")
	case errors.Is(err, store.ErrAccount):
		redirect(w, r, withApproval(mfaPath, request))
	case err != nil:
		fail(w, err)
	default:
		p.setSignInCookies(w, token)
		if len(recoveryCodes) != 0 {
			p.render(w, r, http.StatusOK, page{Title: "Save your recovery codes", View: "mfa-recovery", PortalLanguage: m.PortalLanguage,
				MFA: &mfaPage{RecoveryCodes: recoveryCodes, Next: signedInPath(request)}})
			return
		}
		if m.ServerAdmin && method == "email" {
			redirect(w, r, withApproval(mfaPath, request))
			return
		}
		redirect(w, r, signedInPath(request))
	}
}

func (p *Portal) mfaQR(w http.ResponseWriter, r *http.Request) {
	m, err := p.store.BrowserMFA(r.Context(), p.cookie(r, "session"))
	if errors.Is(err, store.ErrAccount) || err == nil && (m.NeedsVerification() || m.Challenge != "totp" || p.settings.key == nil) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		fail(w, err)
		return
	}
	secret, err := p.settings.key.Open(nil, nil, m.ChallengeSecret, mfaAAD(m.ID))
	if err != nil {
		fail(w, err)
		return
	}
	uri := url.URL{Scheme: "otpauth", Host: "totp", Path: "/" + mfaIssuer + ":" + m.Username}
	uri.RawQuery = url.Values{"issuer": {mfaIssuer}, "secret": {totpEncoding.EncodeToString(secret)}}.Encode()
	png, err := qrcode.Encode(uri.String(), qrcode.Medium, 220)
	if err != nil {
		fail(w, err)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	_, _ = w.Write(png)
}

func (p *Portal) removeMFA(w http.ResponseWriter, r *http.Request, account store.Account) {
	if !p.parseForm(w, r) {
		return
	}
	password := r.PostForm.Get("password")
	if len(password) > 1024 {
		localizedError(w, r, "Two-factor authentication could not be reset.", http.StatusForbidden)
		return
	}
	if !p.allowPasswordWork(w, r, account.Username) {
		return
	}
	defer func() { <-p.passwordSlots }()
	_, hash, err := p.store.Credentials(r.Context(), account.Username)
	if err != nil {
		fail(w, err)
		return
	}
	if !verifyPassword(password, hash) {
		if m, ok := p.mfaSession(w, r); ok {
			p.renderMFA(w, r, m, http.StatusForbidden, "", "The current password is incorrect.")
		}
		return
	}
	err = p.store.RemoveBrowserMFA(r.Context(), account.ID, p.cookie(r, "session"), hash)
	if errors.Is(err, store.ErrAccount) || errors.Is(err, store.ErrSession) {
		redirect(w, r, "/sign-in")
		return
	}
	if err != nil {
		fail(w, err)
		return
	}
	p.clearSession(w)
	if account.ServerAdmin {
		redirect(w, r, "/sign-in?from=mfa-reset")
		return
	}
	redirect(w, r, "/sign-in?from=mfa-disabled")
}

func mfaAAD(accountID int64) []byte {
	return []byte("portal-totp:" + strconv.FormatInt(accountID, 10))
}

func emailCodeDigest(session, code string) []byte {
	mac := hmac.New(sha256.New, []byte(session))
	mac.Write([]byte("portal-email-code:" + code))
	return mac.Sum(nil)
}

func totpCode(secret []byte, step int64) string {
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(step))
	mac := hmac.New(sha1.New, secret)
	mac.Write(counter[:])
	hash := mac.Sum(nil)
	offset := hash[len(hash)-1] & 15
	number := binary.BigEndian.Uint32(hash[offset:offset+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", number%1_000_000)
}
