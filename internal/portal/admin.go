package portal

import (
	"errors"
	"net/http"

	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

func (p *Portal) adminUsers(w http.ResponseWriter, r *http.Request, account store.Account) {
	p.renderAdminUsers(w, r, account, "")
}

func (p *Portal) renderAdminUsers(w http.ResponseWriter, r *http.Request, account store.Account, link string) {
	query, after := Username(r.URL.Query().Get("q")), Username(r.URL.Query().Get("after"))
	if len(query) > 32 || len(after) > 32 {
		http.Error(w, "User search is limited to 32 characters.", http.StatusBadRequest)
		return
	}
	users, err := p.store.AdminUsers(r.Context(), query, after)
	if err != nil {
		fail(w, err)
		return
	}
	data := page{
		Title: "Users", View: "admin-users", Session: account.Username, Users: users,
		UserQuery: query, AdminLink: link, AllowRegistration: requestSettings(r).registration == "open",
	}
	if len(users) > store.AdminUserPageSize {
		data.Users = users[:store.AdminUserPageSize]
		data.UserNext = data.Users[len(data.Users)-1].Username
	}
	p.render(w, r, http.StatusOK, data)
}

func (p *Portal) issueAdminLink(w http.ResponseWriter, r *http.Request, account store.Account) {
	if !p.parseForm(w, r) {
		return
	}
	username := Username(r.PathValue("username"))
	if username == "" && requestSettings(r).registration == "open" {
		redirect(w, r, "/admin/users")
		return
	}
	if username != "" && !usernamePattern.MatchString(username) {
		http.NotFound(w, r)
		return
	}
	if !p.allowAttempt(r, "") {
		http.Error(w, "Too many requests. Try again shortly.", http.StatusTooManyRequests)
		return
	}
	token, err := p.store.IssueAdminGrant(r.Context(), account.ID, username)
	switch {
	case errors.Is(err, store.ErrAccount):
		http.NotFound(w, r)
		return
	case errors.Is(err, store.ErrServerAdmin):
		http.Error(w, "Server administrator access required.", http.StatusForbidden)
		return
	case err != nil:
		fail(w, err)
		return
	}
	link := *p.publicURL
	link.Path = "/register"
	if username != "" {
		link.Path = "/reset-password"
	}
	link.Fragment = token
	p.renderAdminUsers(w, r, account, link.String())
}

func (p *Portal) adminUser(w http.ResponseWriter, r *http.Request, account store.Account) {
	username := Username(r.PathValue("username"))
	if !usernamePattern.MatchString(username) {
		http.NotFound(w, r)
		return
	}
	user, err := p.store.AdminAccount(r.Context(), username)
	if errors.Is(err, store.ErrAccount) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		fail(w, err)
		return
	}
	data := page{Title: user.Username, View: "admin-user", Session: account.Username, ManagedUser: &user}
	switch r.URL.Query().Get("access") {
	case "suspend":
		data.Message = "Account suspended."
	case "reactivate":
		data.Message = "Account reactivated."
	case "revoke":
		data.Message = "Sessions and devices revoked."
	}
	p.render(w, r, http.StatusOK, data)
}

func (p *Portal) changeUserAccess(w http.ResponseWriter, r *http.Request, account store.Account) {
	if !p.parseForm(w, r) {
		return
	}
	username := Username(r.PathValue("username"))
	if !usernamePattern.MatchString(username) {
		http.NotFound(w, r)
		return
	}
	action := r.PostForm.Get("action")
	if (action == "suspend" || action == "revoke") && r.PostForm.Get("confirmed") != "yes" {
		http.Error(w, "Confirm that this action ends the user's sessions and device access.", http.StatusBadRequest)
		return
	}
	switch err := p.store.ChangeAccountAccess(r.Context(), account.ID, p.cookie(r, "session"), username, action); {
	case errors.Is(err, store.ErrSession):
		redirect(w, r, "/sign-in")
	case errors.Is(err, store.ErrAccount):
		http.NotFound(w, r)
	case errors.Is(err, store.ErrServerAdmin), errors.Is(err, store.ErrProtectedAdmin):
		http.Error(w, "This account cannot be managed by this administrator.", http.StatusForbidden)
	case errors.Is(err, store.ErrAccessAction):
		http.Error(w, "Choose an account access action.", http.StatusBadRequest)
	case err != nil:
		fail(w, err)
	default:
		redirect(w, r, "/admin/users/"+username+"?access="+action)
	}
}
