package portal

import (
	"bytes"
	"context"
	"errors"
	"html"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"net/url"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

func TestAccountMailDelivery(t *testing.T) {
	db, databaseURL := testStore(t)
	ctx := t.Context()
	setupEmailTestAdmin(t, db)
	const memberEmail = "member@example.test"
	const replacementEmail = "replacement@example.test"
	const rejectedEmail = "rejected@example.test"
	const publicURL = "https://sync.example.test"

	type delivery struct {
		recipient string
		wire      []byte
	}
	messages := make(chan delivery, 8)
	origin, err := url.Parse(publicURL)
	if err != nil {
		t.Fatal(err)
	}
	// Test browser requests use a local TLS listener. Generated links use the
	// configured public origin.
	handler, err := NewWithSettings(ctx, db, origin, DefaultVaultMaxBytes, SettingsDefaults{
		Registration: "invite",
		SMTP: SMTPConfig{
			Enabled: true, Host: "smtp.example.test", Port: 587, TLS: "starttls", From: "sync@example.test",
			mailDelivery: func(_ context.Context, recipient string, wire []byte) error {
				if recipient == rejectedEmail {
					return errors.New("relay rejected message")
				}
				messages <- delivery{recipient, wire}
				return nil
			},
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	client := func() *http.Client {
		c := deviceTestClient(t)
		c.Transport = server.Client().Transport
		return c
	}
	admin, member, anonymous := client(), client(), client()
	get := func(c *http.Client, path string, status int) string {
		t.Helper()
		res, err := c.Get(server.URL + path)
		return checkResponse(t, res, err, status)
	}
	csrf := func(c *http.Client, path string) string {
		t.Helper()
		match := csrfField.FindStringSubmatch(get(c, path, http.StatusOK))
		if len(match) != 2 {
			t.Fatal("missing CSRF field")
		}
		return match[1]
	}
	post := func(c *http.Client, path string, fields url.Values, status int) string {
		t.Helper()
		res, err := c.PostForm(server.URL+path, fields)
		return checkResponse(t, res, err, status)
	}
	signIn := func(c *http.Client, username, password string) {
		t.Helper()
		post(c, "/sign-in", url.Values{
			"csrf": {csrf(c, "/sign-in")}, "username": {username}, "password": {password},
		}, http.StatusSeeOther)
	}
	assertMail := func(recipient, subject, path string) (string, string) {
		t.Helper()
		select {
		case sent := <-messages:
			message, err := mail.ReadMessage(bytes.NewReader(sent.wire))
			if err != nil {
				t.Fatal(err)
			}
			if sent.recipient != recipient || message.Header.Get("To") != recipient || message.Header.Get("Subject") != subject {
				t.Fatal("unexpected outbound email recipient or subject")
			}
			mediaType, params, err := mime.ParseMediaType(message.Header.Get("Content-Type"))
			if err != nil || mediaType != "multipart/alternative" || params["boundary"] == "" {
				t.Fatalf("unexpected email content type %q: %v", mediaType, err)
			}
			parts := multipart.NewReader(message.Body, params["boundary"])
			readPart := func(wantType string) string {
				t.Helper()
				part, err := parts.NextPart()
				if err != nil {
					t.Fatal(err)
				}
				if got := part.Header.Get("Content-Type"); got != wantType+"; charset=utf-8" {
					t.Fatalf("part content type %q, want %s", got, wantType)
				}
				body, err := io.ReadAll(part)
				if err != nil {
					t.Fatal(err)
				}
				return string(body)
			}
			plain, markup := readPart("text/plain"), readPart("text/html")
			if _, err := parts.NextPart(); !errors.Is(err, io.EOF) {
				t.Fatalf("expected two email parts, got another part or error: %v", err)
			}
			for field := range strings.FieldsSeq(plain) {
				link, err := url.Parse(field)
				if err == nil && link.Host == origin.Host && link.Path == path &&
					link.Scheme == "https" && link.RawQuery == "" && store.ValidToken(link.Fragment) {
					if !strings.Contains(markup, `href="`+html.EscapeString(link.String())+`"`) {
						t.Fatal("HTML email and plain-text email did not include the same one-time link")
					}
					if path == "/verify-email" && !strings.Contains(markup, ">"+link.Fragment+"</code>") {
						t.Fatal("HTML email omitted the backup verification code")
					}
					return link.Fragment, plain
				}
			}
			t.Fatal("email omitted the expected one-time link")
		default:
			t.Fatal("email was not sent")
		}
		return "", ""
	}

	signIn(admin, "operator", testPassword)
	completeTestBrowserMFA(t, db, admin, server.URL)
	adminCSRF := csrf(admin, "/admin/users")
	invite := url.Values{"csrf": {adminCSRF}, "email": {rejectedEmail}}
	if body := post(admin, "/admin/users/invite", invite, http.StatusServiceUnavailable); !strings.Contains(body, "/register#") {
		t.Fatal("SMTP failure did not preserve a copyable link")
	}
	invite.Set("email", memberEmail)
	if body := post(admin, "/admin/users/invite", invite, http.StatusOK); !strings.Contains(body, "Invitation email sent.") ||
		strings.Contains(body, "/register#") {
		t.Fatal("invitation response did not confirm delivery or displayed the emailed token")
	}
	inviteToken, _ := assertMail(memberEmail, "Reacher CM Sync invitation", "/register")
	post(member, "/register", url.Values{
		"csrf": {csrf(member, "/register")}, "username": {"member"}, "password": {testPassword},
		"token": {inviteToken}, "email": {memberEmail},
	}, http.StatusSeeOther)

	resetForm := url.Values{"csrf": {adminCSRF}, "delivery": {"email"}, "email": {"wrong@example.test"}}
	post(admin, "/admin/users/member/reset", resetForm, http.StatusConflict)
	post(admin, "/admin/users/operator/reset", resetForm, http.StatusNotFound)

	signIn(member, "member", testPassword)
	verifyForm := url.Values{"csrf": {csrf(member, "/account")}, "email": {memberEmail}}
	post(member, "/account/email", verifyForm, http.StatusForbidden)
	verifyForm.Set("current_password", testPassword)
	post(member, "/account/email", verifyForm, http.StatusSeeOther)
	verifyToken, verifyBody := assertMail(memberEmail, "Verify your Reacher CM Sync email address", "/verify-email")
	if !strings.Contains(verifyBody, "\r\n"+verifyToken+"\r\n") {
		t.Fatal("email omitted the backup verification code")
	}
	linkPage := get(anonymous, "/verify-email#"+verifyToken, http.StatusOK)
	match := csrfField.FindStringSubmatch(linkPage)
	if len(match) != 2 || !strings.Contains(linkPage, "/static/token.js") ||
		!strings.Contains(linkPage, `name="code"`) || strings.Contains(linkPage, verifyToken) {
		t.Fatal("link confirmation did not load the form safely")
	}
	if account, err := db.AdminAccount(ctx, "member"); err != nil || account.Email != "" {
		t.Fatalf("opening the confirmation page changed the account: %v", err)
	}
	post(anonymous, "/verify-email", url.Values{"code": {verifyToken}}, http.StatusForbidden)
	linkForm := url.Values{"csrf": {match[1]}, "code": {verifyToken}}
	if body := post(anonymous, "/verify-email", linkForm, http.StatusOK); !strings.Contains(body, "Email address verified.") {
		t.Fatal("confirmation did not report verification")
	}
	post(anonymous, "/verify-email", linkForm, http.StatusBadRequest)
	post(member, "/account/email/verify", url.Values{"csrf": {verifyForm.Get("csrf")}, "code": {verifyToken}}, http.StatusBadRequest)

	if body := post(admin, "/admin/users/member/reset", resetForm, http.StatusOK); !strings.Contains(body, "Password reset email sent.") ||
		strings.Contains(body, "/reset-password#") {
		t.Fatal("reset response did not confirm delivery or displayed the emailed token")
	}
	resetToken, _ := assertMail(memberEmail, "Reacher CM Sync password reset", "/reset-password")
	resetPassword := func(token, password string, status int) {
		t.Helper()
		post(anonymous, "/reset-password", url.Values{
			"csrf": {csrf(anonymous, "/reset-password")}, "password": {password}, "token": {token},
		}, status)
	}
	resetPassword(resetToken, newPassword, http.StatusSeeOther)
	resetPassword(resetToken, testPassword, http.StatusBadRequest)
	signIn(member, "member", newPassword)

	post(admin, "/admin/users/member/reset", resetForm, http.StatusOK)
	oldReset, _ := assertMail(memberEmail, "Reacher CM Sync password reset", "/reset-password")
	conn, err := pgx.Connect(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	allowResend := func() {
		t.Helper()
		if _, err := conn.Exec(ctx, `UPDATE accounts SET email_verification_sent_at=now()-interval '2 minutes' WHERE username='member'`); err != nil {
			t.Fatal(err)
		}
	}
	allowResend()
	verifyForm = url.Values{
		"csrf": {csrf(member, "/account")}, "email": {replacementEmail}, "current_password": {newPassword},
	}
	post(member, "/account/email", verifyForm, http.StatusSeeOther)
	replacementToken, _ := assertMail(replacementEmail, "Verify your Reacher CM Sync email address", "/verify-email")
	post(member, "/account/email/verify", url.Values{"csrf": {verifyForm.Get("csrf")}, "code": {replacementToken}}, http.StatusSeeOther)
	linkForm.Set("code", replacementToken)
	post(anonymous, "/verify-email", linkForm, http.StatusBadRequest)
	resetPassword(oldReset, testPassword, http.StatusBadRequest)

	const pendingEmail = "pending@example.test"
	allowResend()
	verifyForm.Set("email", pendingEmail)
	post(member, "/account/email", verifyForm, http.StatusSeeOther)
	pendingToken, _ := assertMail(pendingEmail, "Verify your Reacher CM Sync email address", "/verify-email")
	post(admin, "/admin/users/member/reset", resetForm, http.StatusOK)
	freshReset, _ := assertMail(replacementEmail, "Reacher CM Sync password reset", "/reset-password")
	resetPassword(freshReset, testPassword, http.StatusSeeOther)
	linkForm.Set("code", pendingToken)
	post(anonymous, "/verify-email", linkForm, http.StatusBadRequest)
}
