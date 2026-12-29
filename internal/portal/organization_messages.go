package portal

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

const (
	maxMessageTitle = 120
	maxMessageBody  = 4000
	messageDays     = 30
)

type messagesPage struct {
	Messages []store.OrganizationMessage
	// Draft keeps the form's values when posting failed.
	Draft store.OrganizationMessage
}

func (p *Portal) organizationMessages(w http.ResponseWriter, r *http.Request, account store.Account) {
	data := page{Messages: &messagesPage{Draft: store.OrganizationMessage{
		Until: time.Now().UTC().AddDate(0, 0, messageDays).Format(time.DateOnly),
	}}}
	switch r.URL.Query().Get("saved") {
	case "posted":
		data.Message = "Message posted. Members see it the next time they start Reacher CM."
	case "removed":
		data.Message = "Message removed."
	}
	p.renderOrganizationMessages(w, r, account, http.StatusOK, data)
}

func (p *Portal) renderOrganizationMessages(w http.ResponseWriter, r *http.Request, account store.Account, status int, data page) {
	org := r.PathValue("org")
	if !vaultID.MatchString(org) {
		http.NotFound(w, r)
		return
	}
	messages, err := p.store.OrganizationMessages(r.Context(), org, account.ID)
	if err != nil {
		organizationPageError(w, r, err)
		return
	}
	data.Messages.Messages = messages
	data.OrgSection = "messages"
	p.renderOrganization(w, r, account, status, data)
}

// organizationMessage reads and checks the message form.
func organizationMessage(r *http.Request, now time.Time) (store.OrganizationMessage, string) {
	message := store.OrganizationMessage{
		Title:      strings.TrimSpace(r.PostForm.Get("title")),
		Body:       strings.TrimSpace(strings.ReplaceAll(r.PostForm.Get("body"), "\r\n", "\n")),
		Persistent: r.PostForm.Get("persistent") != "",
		Until:      r.PostForm.Get("until"),
	}
	if message.Title == "" || !utf8.ValidString(message.Title) || utf8.RuneCountInString(message.Title) > maxMessageTitle ||
		strings.IndexFunc(message.Title, unicode.IsControl) >= 0 {
		return message, "Enter a title of up to 120 characters."
	}
	if !utf8.ValidString(message.Body) || utf8.RuneCountInString(message.Body) > maxMessageBody ||
		strings.IndexFunc(message.Body, func(c rune) bool { return unicode.IsControl(c) && c != '\n' && c != '\t' }) >= 0 {
		return message, "Enter a message of up to 4,000 characters."
	}
	if message.Until != "" {
		// Accept today's date from time zones that are behind UTC.
		until, err := time.Parse(time.DateOnly, message.Until)
		if err != nil || until.Before(now.UTC().Add(-36*time.Hour)) || until.Year() > 9999 {
			return message, "Choose a last day that has not passed, or leave it empty."
		}
	}
	return message, ""
}

func (p *Portal) postOrganizationMessage(w http.ResponseWriter, r *http.Request, account store.Account) {
	org := r.PathValue("org")
	if !vaultID.MatchString(org) {
		http.NotFound(w, r)
		return
	}
	if !p.parseLimitedForm(w, r, 64<<10) {
		return
	}
	message, problem := organizationMessage(r, time.Now())
	if problem != "" {
		p.renderOrganizationMessages(w, r, account, http.StatusBadRequest, page{Error: problem, Messages: &messagesPage{Draft: message}})
		return
	}
	err := p.store.PostOrganizationMessage(r.Context(), org, account.ID, message)
	if errors.Is(err, store.ErrOrganizationMessageLimit) {
		p.renderOrganizationMessages(w, r, account, http.StatusConflict, page{
			Error: "This organization has reached its message limit. Remove one first.", Messages: &messagesPage{Draft: message}})
		return
	}
	if err != nil {
		organizationPageError(w, r, err)
		return
	}
	redirect(w, r, organizationsPath+"/"+org+"/messages?saved=posted")
}

func (p *Portal) removeOrganizationMessage(w http.ResponseWriter, r *http.Request, account store.Account) {
	org, id := r.PathValue("org"), r.PathValue("id")
	if !vaultID.MatchString(org) || !vaultID.MatchString(id) {
		http.NotFound(w, r)
		return
	}
	if !p.parseForm(w, r) {
		return
	}
	err := p.store.RemoveOrganizationMessage(r.Context(), org, account.ID, id)
	// Already removed in another tab: the page shows the current list.
	if err != nil && !errors.Is(err, store.ErrOrganizationMessage) {
		organizationPageError(w, r, err)
		return
	}
	redirect(w, r, organizationsPath+"/"+org+"/messages?saved=removed")
}

func (p *Portal) listDeviceMessages(w http.ResponseWriter, r *http.Request) {
	token, ok := deviceRouteToken(w, r)
	if !ok {
		return
	}
	query := r.URL.Query()
	after, ok := parseMessageCursor(query.Get("after"))
	unseen := query.Get("unseen")
	if !ok || (unseen != "" && unseen != "true" && unseen != "false") {
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	messages, next, err := p.store.DeviceMessages(r.Context(), token, unseen == "true", after)
	if err != nil {
		sharedVaultError(w, err)
		return
	}
	answer := struct {
		Messages []store.DeviceMessage `json:"messages"`
		Next     string                `json:"next,omitempty"`
	}{Messages: messages}
	if next != nil {
		answer.Next = strconv.FormatInt(next.CreatedAt.UnixMicro(), 10) + "." + next.ID
	}
	jsonResponse(w, http.StatusOK, answer)
}

// parseMessageCursor reads the "next" value of an earlier page. PostgreSQL
// keeps timestamps in microseconds, so the cursor is exact.
func parseMessageCursor(value string) (*store.MessageCursor, bool) {
	if value == "" {
		return nil, true
	}
	micros, id, _ := strings.Cut(value, ".")
	created, err := strconv.ParseInt(micros, 10, 64)
	// Up to the year 9999, which PostgreSQL can hold.
	if err != nil || created < 0 || created > 253402300799999999 || !vaultID.MatchString(id) {
		return nil, false
	}
	return &store.MessageCursor{CreatedAt: time.UnixMicro(created).UTC(), ID: id}, true
}

func (p *Portal) markDeviceMessageSeen(w http.ResponseWriter, r *http.Request) {
	token, ok := deviceRouteToken(w, r)
	if !ok {
		return
	}
	err := p.store.MarkMessageSeen(r.Context(), token, r.PathValue("id"))
	if errors.Is(err, store.ErrOrganizationMessage) {
		jsonResponse(w, http.StatusNotFound, map[string]string{"error": "message_not_found"})
		return
	}
	if err != nil {
		sharedVaultError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
