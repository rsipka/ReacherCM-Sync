package portal

import (
	"errors"
	"net/http"
	"strings"

	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

func (p *Portal) changeEmail(w http.ResponseWriter, r *http.Request, account store.Account) {
	if !p.parseForm(w, r) || !p.allowAccountEmailChange(w, r, account) {
		return
	}
	remove := r.PostForm.Get("remove") == "1"
	email := strings.TrimSpace(r.PostForm.Get("email"))
	smtp := requestSettings(r).smtp
	if !remove {
		switch {
		case !smtpMailbox(email):
			p.accountEmailError(w, r, account, http.StatusBadRequest, email, "Enter a valid email address.")
			return
		case email == account.Email:
			redirect(w, r, "/account?saved=email")
			return
		case !smtp.Enabled || smtp.validate() != nil:
			p.accountEmailError(w, r, account, http.StatusServiceUnavailable, email, "Email verification is unavailable until an administrator configures SMTP.")
			return
		}
	}
	if _, ok := p.confirmParsedCurrentPassword(w, r, account, func() {
		p.accountEmailError(w, r, account, http.StatusForbidden, email, "Enter your current password to change or remove your email address.")
	}); !ok {
		return
	}
	session := p.cookie(r, "session")
	if remove {
		err := p.store.RemoveAccountEmail(r.Context(), account.ID, session)
		switch {
		case errors.Is(err, store.ErrSession):
			redirect(w, r, "/sign-in")
		case errors.Is(err, store.ErrMFAEmail):
			p.accountEmailError(w, r, account, http.StatusConflict, "", emailMFAChangeMessage)
		case err != nil:
			fail(w, err)
		default:
			redirect(w, r, "/account?saved=email-removed")
		}
		return
	}

	code := store.NewToken()
	err := p.store.BeginAccountEmailVerification(r.Context(), account.ID, session, email, code)
	if errors.Is(err, store.ErrSession) {
		redirect(w, r, "/sign-in")
		return
	}
	if errors.Is(err, store.ErrEmailVerificationRate) {
		p.accountEmailError(w, r, account, http.StatusTooManyRequests, email, "Wait a minute before requesting another verification email.")
		return
	}
	if err != nil {
		fail(w, err)
		return
	}
	link := *p.publicURL
	link.Path, link.Fragment = "/verify-email", code
	if err := smtp.sendAccountLink(r.Context(), email, accountLinkEmail{
		Subject: "Verify your Reacher CM Sync email address",
		Action:  "Verify email address",
		Intro:   "Confirm your email address for Reacher CM Sync. You can use the link or backup code once within 15 minutes.",
		URL:     link.String(), BackupCode: code,
	}); err != nil {
		p.accountEmailError(w, r, account, http.StatusServiceUnavailable, email, "The verification email could not be sent. Try again in a minute.")
		return
	}
	redirect(w, r, "/account?saved=email-sent")
}

func (p *Portal) verifyEmail(w http.ResponseWriter, r *http.Request, account store.Account) {
	if !p.parseForm(w, r) || !p.allowAccountEmailChange(w, r, account) {
		return
	}
	code := strings.TrimSpace(r.PostForm.Get("code"))
	err := p.store.VerifyAccountEmail(r.Context(), account.ID, code)
	switch {
	case errors.Is(err, store.ErrEmailVerificationCode):
		p.accountEmailError(w, r, account, http.StatusBadRequest, "", "The verification code is invalid or expired. Check the code or request another one.")
	case err != nil:
		fail(w, err)
	default:
		redirect(w, r, "/account?saved=email")
	}
}

func (p *Portal) verifyEmailLinkPage(w http.ResponseWriter, r *http.Request) {
	p.render(w, r, http.StatusOK, page{Title: "Verify email address", View: "verify-email", TokenRequired: true})
}

func (p *Portal) verifyEmailLink(w http.ResponseWriter, r *http.Request) {
	if !p.parseForm(w, r) {
		return
	}
	if !p.emailVerificationAttempts.allow(p.clientAddress(r), "") {
		w.Header().Set("Retry-After", "60")
		localizedError(w, r, "Too many requests. Try again shortly.", http.StatusTooManyRequests)
		return
	}
	data := page{Title: "Verify email address", View: "verify-email"}
	err := p.store.VerifyAccountEmailLink(r.Context(), strings.TrimSpace(r.PostForm.Get("code")))
	switch {
	case errors.Is(err, store.ErrEmailVerificationCode):
		data.TokenRequired = true
		data.Error = "This verification link or code is invalid or expired. Request a new email in Account Settings."
		p.render(w, r, http.StatusBadRequest, data)
	case err != nil:
		fail(w, err)
	default:
		data.Message = "Email address verified."
		p.render(w, r, http.StatusOK, data)
	}
}

const emailMFAChangeMessage = "Disable email two-factor authentication before changing your email address."

func (p *Portal) allowAccountEmailChange(w http.ResponseWriter, r *http.Request, account store.Account) bool {
	if account.MFAMethod == "email" {
		p.accountEmailError(w, r, account, http.StatusConflict, "", emailMFAChangeMessage)
		return false
	}
	return true
}

func (p *Portal) accountEmailError(w http.ResponseWriter, r *http.Request, account store.Account, status int, email, message string) {
	data := accountSettingsPage(account, "profile")
	data.Email, data.Error = email, message
	p.render(w, r, status, data)
}
