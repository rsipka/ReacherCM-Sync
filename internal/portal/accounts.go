package portal

import (
	"errors"
	"net/http"
	"net/mail"
	"strings"
	"time"

	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

func (p *Portal) signInPage(w http.ResponseWriter, r *http.Request) {
	ready, err := p.store.Initialized(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	data := page{Title: "Sign in", View: "sign-in", AllowRegistration: ready, AllowSetup: !ready, Request: requestID(r.URL.Query().Get("request"))}
	switch r.URL.Query().Get("from") {
	case "mfa-reset":
		data.Message = "Your authenticator was removed. Sign in to set up a new authenticator app."
	case "mfa-disabled":
		data.Message = "Two-factor authentication was disabled. Sign in to continue."
	case "organization":
		data.Message = "You joined the organization. Sign in to continue."
	case "new":
		data.Message = "Your account is ready. Sign in to continue."
	case "password":
		data.Message = "Your password was updated. Sign in with your new password."
	}
	p.render(w, r, http.StatusOK, data)
}

func (p *Portal) signIn(w http.ResponseWriter, r *http.Request) {
	if !p.parseForm(w, r) {
		return
	}
	request := requestID(r.PostForm.Get("request"))
	username := Username(r.PostForm.Get("username"))
	password := r.PostForm.Get("password")
	if !usernamePattern.MatchString(username) || len(password) > 1024 {
		p.rejectSignIn(w, r, "", request)
		return
	}
	if !p.allowPasswordWork(w, r, username) {
		return
	}
	defer func() { <-p.passwordSlots }()
	account, hash, err := p.store.Credentials(r.Context(), username)
	if errors.Is(err, store.ErrAccount) {
		hash = p.dummyHash
	} else if err != nil {
		fail(w, err)
		return
	}
	if valid := verifyPassword(password, hash); !valid || account.ID == 0 {
		p.rejectSignIn(w, r, username, request)
		return
	}
	if old := p.cookie(r, "session"); old != "" {
		if err := p.store.EndSession(r.Context(), old); err != nil {
			fail(w, err)
			return
		}
	}
	session, err := p.store.StartSession(r.Context(), account, hash, time.Now().Add(sessionLifetime))
	if errors.Is(err, store.ErrAccount) {
		p.rejectSignIn(w, r, username, request)
		return
	}
	if err != nil {
		fail(w, err)
		return
	}
	p.completeSignIn(w, r, session, request)
}

func (p *Portal) completeSignIn(w http.ResponseWriter, r *http.Request, session, request string) {
	next, err := p.signInDestination(r, session, request)
	if err != nil {
		fail(w, err)
		return
	}
	p.setSignInCookies(w, session)
	redirect(w, r, next)
}

func (p *Portal) setSignInCookies(w http.ResponseWriter, session string) {
	p.setCookie(w, "session", session, sessionLifetime)
	p.setCookie(w, "csrf", store.NewToken(), sessionLifetime)
}

func signedInPath(request string) string {
	if request != "" {
		return approvalPath(request)
	}
	return "/devices"
}

func (p *Portal) rejectSignIn(w http.ResponseWriter, r *http.Request, username, request string) {
	p.render(w, r, http.StatusUnauthorized, page{
		Title: "Sign in", View: "sign-in", Username: username, AllowRegistration: true, Request: request,
		Error: "The username or password is incorrect.",
	})
}

func (p *Portal) signOut(w http.ResponseWriter, r *http.Request) {
	if !p.parseForm(w, r) {
		return
	}
	if err := p.store.EndSession(r.Context(), p.cookie(r, "session")); err != nil {
		fail(w, err)
		return
	}
	p.clearSession(w)
	redirect(w, r, "/sign-in")
}

func (p *Portal) clearSession(w http.ResponseWriter) {
	p.setCookie(w, "session", "", -time.Second)
	p.setCookie(w, "csrf", "", -time.Second)
	p.setCookie(w, "oidc_flow", "", -time.Second)
}

func (p *Portal) registrationPage(w http.ResponseWriter, r *http.Request, mode string) (page, bool) {
	ready, err := p.store.Initialized(r.Context())
	if err != nil {
		fail(w, err)
		return page{}, false
	}
	if mode == "setup" {
		if ready {
			redirect(w, r, "/sign-in")
			return page{}, false
		}
		return page{Title: "Create the first account", View: mode, TokenRequired: true}, true
	}
	if !ready {
		redirect(w, r, "/setup")
		return page{}, false
	}
	return page{Title: "Create account", View: mode, TokenRequired: requestSettings(r).registration == "invite"}, true
}

func (p *Portal) createAccountPage(mode string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if data, ok := p.registrationPage(w, r, mode); ok {
			data.Request = requestID(r.URL.Query().Get("request"))
			p.render(w, r, http.StatusOK, data)
		}
	}
}

func (p *Portal) createAccount(mode string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !p.parseForm(w, r) {
			return
		}
		data, ok := p.registrationPage(w, r, mode)
		if !ok {
			return
		}
		data.Request = requestID(r.PostForm.Get("request"))
		data.Username = Username(r.PostForm.Get("username"))
		data.Email = strings.TrimSpace(r.PostForm.Get("email"))
		password := r.PostForm.Get("password")
		token := r.PostForm.Get("token")
		purpose := requestSettings(r).registration
		if mode == "setup" {
			purpose = "setup"
		}
		switch {
		case !usernamePattern.MatchString(data.Username):
			data.Error = "Use 3 to 32 letters, numbers, dots, underscores, or hyphens. Start with a letter or number."
		case !validOptionalEmail(data.Email):
			data.Error = invalidEmailMessage
		case data.TokenRequired && !store.ValidToken(token):
			data.Error = "The token is invalid. Enter the token from your server operator."
		default:
			data.Error = passwordError(password)
		}
		if data.Error != "" {
			p.render(w, r, http.StatusBadRequest, data)
			return
		}
		if !p.allowPasswordWork(w, r, "") {
			return
		}
		defer func() { <-p.passwordSlots }()
		err := p.store.CreateAccount(r.Context(), data.Username, data.Email, hashPassword(password), purpose, token)
		switch {
		case err == nil:
			redirect(w, r, withApproval("/sign-in?from=new", data.Request))
		case errors.Is(err, store.ErrSetup):
			redirect(w, r, "/sign-in")
		case errors.Is(err, store.ErrGrant):
			data.Error = "This token is invalid, expired, or already used. Ask your server operator for a new one."
			p.render(w, r, http.StatusBadRequest, data)
		case errors.Is(err, store.ErrUsername):
			data.Error = "That username is unavailable. Choose another."
			p.render(w, r, http.StatusConflict, data)
		default:
			fail(w, err)
		}
	}
}

func (p *Portal) resetPage(w http.ResponseWriter, r *http.Request) {
	p.render(w, r, http.StatusOK, page{Title: "Reset password", View: "reset", TokenRequired: true, Request: requestID(r.URL.Query().Get("request"))})
}

func (p *Portal) resetPassword(w http.ResponseWriter, r *http.Request) {
	if !p.parseForm(w, r) {
		return
	}
	data := page{Title: "Reset password", View: "reset", TokenRequired: true, Request: requestID(r.PostForm.Get("request"))}
	token := r.PostForm.Get("token")
	password := r.PostForm.Get("password")
	data.Error = passwordError(password)
	if !store.ValidToken(token) {
		data.Error = "Enter the reset token from your server operator."
	}
	if data.Error != "" {
		p.render(w, r, http.StatusBadRequest, data)
		return
	}
	if !p.allowPasswordWork(w, r, "") {
		return
	}
	defer func() { <-p.passwordSlots }()
	err := p.store.ResetPassword(r.Context(), token, hashPassword(password))
	if errors.Is(err, store.ErrGrant) {
		data.Error = "This token is invalid, expired, or already used. Ask your server operator for a new one."
		p.render(w, r, http.StatusBadRequest, data)
		return
	}
	if err != nil {
		fail(w, err)
		return
	}
	redirect(w, r, withApproval("/sign-in?from=password", data.Request))
}

func (p *Portal) account(w http.ResponseWriter, r *http.Request, account store.Account) {
	data := page{Title: "Account", View: "account", Session: account.Username, Email: account.Email}
	switch r.URL.Query().Get("saved") {
	case "email":
		data.Message = "Email address updated."
	case "theme":
		data.Message = "Portal theme saved."
	case "oidc":
		data.Message = "Sign-in provider linked."
	case "oidc-unlinked":
		data.Message = "Sign-in provider unlinked."
	case "passkey":
		data.Message = "Passkey added."
	case "passkey-removed":
		data.Message = "Passkey removed."
	}
	p.render(w, r, http.StatusOK, data)
}

const invalidEmailMessage = "Enter a valid email address or leave it blank."

func validOptionalEmail(value string) bool {
	if value == "" {
		return true
	}
	if len(value) > 254 || strings.ContainsAny(value, "\r\n") {
		return false
	}
	address, err := mail.ParseAddress(value)
	return err == nil && address.Name == "" && address.Address == value
}

func (p *Portal) changeEmail(w http.ResponseWriter, r *http.Request, account store.Account) {
	if !p.parseForm(w, r) {
		return
	}
	email := strings.TrimSpace(r.PostForm.Get("email"))
	if !validOptionalEmail(email) {
		p.render(w, r, http.StatusBadRequest, page{
			Title: "Account", View: "account", Session: account.Username, Email: email,
			Error: invalidEmailMessage,
		})
		return
	}
	if err := p.store.UpdateAccountEmail(r.Context(), account.ID, email); err != nil {
		if errors.Is(err, store.ErrMFAEmail) {
			p.render(w, r, http.StatusConflict, page{Title: "Account", View: "account", Session: account.Username,
				Email: account.Email, Error: "Disable email two-factor authentication before changing your email address."})
			return
		}
		fail(w, err)
		return
	}
	redirect(w, r, "/account?saved=email")
}

func (p *Portal) changePassword(w http.ResponseWriter, r *http.Request, account store.Account) {
	if !p.parseForm(w, r) {
		return
	}
	data := page{Title: "Account", View: "account", Session: account.Username, Email: account.Email}
	current := r.PostForm.Get("current_password")
	password := r.PostForm.Get("password")
	data.Error = passwordError(password)
	if len(current) > 1024 || current == "" {
		data.Error = "Enter your current password."
	}
	if data.Error != "" {
		p.render(w, r, http.StatusBadRequest, data)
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
	if !verifyPassword(current, hash) {
		data.Error = "The current password is incorrect."
		p.render(w, r, http.StatusForbidden, data)
		return
	}
	if err := p.store.ChangePassword(r.Context(), account.ID, hash, hashPassword(password)); err != nil {
		if errors.Is(err, store.ErrAccount) {
			redirect(w, r, "/sign-in")
			return
		}
		fail(w, err)
		return
	}
	p.clearSession(w)
	redirect(w, r, "/sign-in?from=password")
}

func (p *Portal) me(w http.ResponseWriter, r *http.Request) {
	var account store.Account
	var device string
	var err error
	if header := r.Header.Get("Authorization"); header != "" {
		scheme, token, found := strings.Cut(header, " ")
		if !found || !strings.EqualFold(scheme, "Bearer") {
			err = store.ErrDeviceToken
		} else {
			account, device, err = p.store.DeviceAccount(r.Context(), token)
		}
		if errors.Is(err, store.ErrDeviceToken) {
			w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		}
	} else {
		account, err = p.currentAccount(r)
	}
	if errors.Is(err, store.ErrAccount) || errors.Is(err, store.ErrDeviceToken) {
		jsonResponse(w, http.StatusUnauthorized, map[string]string{"error": "sign_in_required"})
		return
	}
	if err != nil {
		fail(w, err)
		return
	}
	response := map[string]string{"username": account.Username}
	if device != "" {
		response["device_id"] = device
	}
	jsonResponse(w, http.StatusOK, response)
}

func requestID(value string) string {
	if store.ValidToken(value) {
		return value
	}
	return ""
}
