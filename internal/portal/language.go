package portal

import (
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"html/template"
	"net/http"
	"strings"

	"github.com/rsipka/ReacherCM-Sync/internal/store"
	"golang.org/x/text/language"
)

const automaticLanguage = "auto"

type portalLanguage struct {
	Code string
	Name string
}

// Keep the codes and endonyms aligned with the Reacher CM app.
var portalLanguages = []portalLanguage{
	{"en", "English"}, {"cs", "Čeština"}, {"de", "Deutsch"},
	{"es", "Español"}, {"fr", "Français"}, {"el", "Ελληνικά"},
	{"it", "Italiano"}, {"bg", "Български"}, {"ru", "Русский"}, {"zh", "中文"},
}

//go:embed locales/*.json
var localeFiles embed.FS

var portalMessages = func() map[string]map[string]string {
	messages := make(map[string]map[string]string, len(portalLanguages)-1)
	for _, locale := range portalLanguages[1:] {
		data, err := localeFiles.ReadFile("locales/" + locale.Code + ".json")
		if err != nil {
			panic(err)
		}
		var catalog map[string]string
		if err := json.Unmarshal(data, &catalog); err != nil {
			panic(err)
		}
		messages[locale.Code] = catalog
	}
	return messages
}()

func resolveLanguage(preference, acceptLanguage string) string {
	if preference == "en" || portalMessages[preference] != nil {
		return preference
	}
	tags, _, _ := language.ParseAcceptLanguage(acceptLanguage)
	for _, tag := range tags {
		base, _ := tag.Base()
		if code := base.String(); code == "en" || portalMessages[code] != nil {
			return code
		}
	}
	return "en"
}

func requestLanguage(r *http.Request) string {
	account, _ := r.Context().Value(signedInAccountContextKey{}).(store.Account)
	return resolveLanguage(account.PortalLanguage, browserLanguages(r))
}

func localizedError(w http.ResponseWriter, r *http.Request, message string, status int) {
	locale := requestLanguage(r)
	w.Header().Set("Content-Language", locale)
	w.Header().Add("Vary", "Accept-Language")
	http.Error(w, translate(locale, message), status)
}

func browserLanguages(r *http.Request) string {
	return strings.Join(r.Header.Values("Accept-Language"), ",")
}

func translate(locale, message string, args ...any) string {
	if text := portalMessages[locale][message]; text != "" {
		message = text
	}
	return formatMessage(message, args)
}

func formatMessage(message string, args []any) string {
	if len(args) == 0 {
		return message
	}
	replacements := make([]string, 0, 2*len(args))
	for index, arg := range args {
		replacements = append(replacements, fmt.Sprintf("{%d}", index), fmt.Sprint(arg))
	}
	return strings.NewReplacer(replacements...).Replace(message)
}

func (data *page) T(message string, args ...any) string {
	return translate(data.Locale, message, args...)
}

// Rich messages can reorder pre-escaped fragments. The catalog itself is
// escaped as text before any formatting, just like a plain template value.
func (data *page) Rich(message string, args ...any) template.HTML {
	for index, arg := range args {
		if _, safe := arg.(template.HTML); !safe {
			args[index] = escapeMessageHTML(fmt.Sprint(arg))
		}
	}
	return template.HTML(formatMessage(escapeMessageHTML(data.T(message)), args))
}

func escapeMessageHTML(text string) string {
	// Match html/template's text escaping for UTF-7 shift characters.
	text = strings.ReplaceAll(text, "\x00", "\uFFFD")
	return strings.ReplaceAll(html.EscapeString(text), "+", "&#43;")
}

func emphasis(text string) template.HTML {
	return template.HTML("<strong>" + escapeMessageHTML(text) + "</strong>")
}

func codeText(text string) template.HTML {
	return template.HTML("<code>" + escapeMessageHTML(text) + "</code>")
}

// portalLink takes a fixed portal-relative path from a template.
func portalLink(path, text string) template.HTML {
	return template.HTML(`<a href="` + escapeMessageHTML(path) + `">` + escapeMessageHTML(text) + "</a>")
}

func (data *page) DisplayError() string {
	return data.T(data.Error, data.ErrorArgs...)
}

func (data *page) DisplayTitle() string {
	if data.Title == "" {
		return data.TitleName
	}
	if data.TitleName != "" {
		return data.T(data.Title, data.TitleName)
	}
	return data.T(data.Title)
}

type localizedVault struct {
	store.VaultStatus
	locale string
}

func localizeVault(locale string, vault store.VaultStatus) localizedVault {
	return localizedVault{VaultStatus: vault, locale: locale}
}

func (vault localizedVault) T(message string) string {
	return translate(vault.locale, message)
}

func (data *page) Languages() []portalLanguage {
	return portalLanguages
}

func (p *Portal) changeLanguage(w http.ResponseWriter, r *http.Request, account store.Account) {
	if !p.parseForm(w, r) {
		return
	}
	choice := r.PostForm.Get("language")
	if choice != automaticLanguage && choice != "en" && portalMessages[choice] == nil {
		data := accountSettingsPage(account, "appearance")
		data.Error = "Choose a supported portal language."
		p.render(w, r, http.StatusBadRequest, data)
		return
	}
	if err := p.store.UpdatePortalLanguage(r.Context(), account.ID, choice); err != nil {
		if errors.Is(err, store.ErrAccount) {
			redirect(w, r, "/sign-in")
			return
		}
		fail(w, err)
		return
	}
	redirect(w, r, accountAppearancePath+"?saved=language")
}
