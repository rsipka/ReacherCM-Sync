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
	if r.PostForm.Get("remove") == "1" {
		err := p.store.RemoveAccountEmail(r.Context(), account.ID)
		switch {
		case errors.Is(err, store.ErrMFAEmail):
			p.accountEmailError(w, r, account, http.StatusConflict, "", emailMFAChangeMessage)
		case err != nil:
			fail(w, err)
		default:
			redirect(w, r, "/account?saved=email-removed")
		}
		return
	}

	email := strings.TrimSpace(r.PostForm.Get("email"))
	if !smtpMailbox(email) {
		p.accountEmailError(w, r, account, http.StatusBadRequest, email, "Enter a valid email address.")
		return
	}
	if email == account.Email {
		redirect(w, r, "/account?saved=email")
		return
	}
	smtp := requestSettings(r).smtp
	if !smtp.Enabled || smtp.validate() != nil {
		p.accountEmailError(w, r, account, http.StatusServiceUnavailable, email, "Email verification is unavailable until an administrator configures SMTP.")
		return
	}
	code := store.NewToken()
	err := p.store.BeginAccountEmailVerification(r.Context(), account.ID, email, code)
	if errors.Is(err, store.ErrEmailVerificationRate) {
		p.accountEmailError(w, r, account, http.StatusTooManyRequests, email, "Wait a minute before requesting another verification code.")
		return
	}
	if err != nil {
		fail(w, err)
		return
	}
	body := "Enter this code in Account to verify your Reacher CM Sync email address:\r\n\r\n" +
		code + "\r\n\r\nThe code expires in 15 minutes. If you did not request it, you can ignore this message."
	if err := smtp.deliver(r.Context(), email, "Verify your Reacher CM Sync email address", body); err != nil {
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

const emailMFAChangeMessage = "Disable email two-factor authentication before changing your email address."

func (p *Portal) allowAccountEmailChange(w http.ResponseWriter, r *http.Request, account store.Account) bool {
	if account.MFAMethod == "email" {
		p.accountEmailError(w, r, account, http.StatusConflict, "", emailMFAChangeMessage)
		return false
	}
	return true
}

func (p *Portal) accountEmailError(w http.ResponseWriter, r *http.Request, account store.Account, status int, email, message string) {
	p.render(w, r, status, page{Title: "Account", View: "account", Session: account.Username, Email: email, Error: message})
}
