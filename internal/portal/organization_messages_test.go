package portal

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

func TestOrganizationMessageForm(t *testing.T) {
	now := time.Date(2026, 12, 29, 1, 0, 0, 0, time.UTC)
	for name, test := range map[string]struct {
		form url.Values
		ok   bool
	}{
		"plain":         {url.Values{"title": {"Hello"}}, true},
		"full":          {url.Values{"title": {"Hello"}, "body": {"# One\r\n- two"}, "until": {"2027-01-05"}, "persistent": {"yes"}}, true},
		"today west":    {url.Values{"title": {"Hello"}, "until": {"2026-12-28"}}, true},
		"passed":        {url.Values{"title": {"Hello"}, "until": {"2026-12-27"}}, false},
		"bad date":      {url.Values{"title": {"Hello"}, "until": {"tomorrow"}}, false},
		"no title":      {url.Values{"title": {"  "}, "body": {"text"}}, false},
		"long title":    {url.Values{"title": {strings.Repeat("ž", 121)}}, false},
		"longest body":  {url.Values{"title": {"Hello"}, "body": {strings.Repeat("ž", 4000)}}, true},
		"long body":     {url.Values{"title": {"Hello"}, "body": {strings.Repeat("a", 4001)}}, false},
		"control in it": {url.Values{"title": {"Hello"}, "body": {"a\x1b[31m"}}, false},
		"newline title": {url.Values{"title": {"a\nb"}}, false},
		"invalid utf-8": {url.Values{"title": {"a\xff"}}, false},
	} {
		message, problem := organizationMessage(&http.Request{PostForm: test.form}, now)
		if (problem == "") != test.ok {
			t.Errorf("%s: problem %q", name, problem)
		}
		if name == "full" && (message.Body != "# One\n- two" || !message.Persistent) {
			t.Errorf("unexpected message: %+v", message)
		}
	}
}

func TestOrganizationMessages(t *testing.T) {
	db, databaseURL := testStore(t)
	ctx := t.Context()
	setup, err := db.IssueGrant(ctx, "setup", "", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	hash := hashPassword(testPassword)
	if err := db.CreateAccount(ctx, "owner", "", hash, "setup", setup); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"member", "outsider"} {
		if err := db.CreateAccount(ctx, name, "", hash, "open", ""); err != nil {
			t.Fatal(err)
		}
	}
	accountOf := func(name string) store.Account {
		t.Helper()
		account, _, err := db.Credentials(ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		return account
	}
	org, err := db.CreateOrganization(ctx, accountOf("owner").ID, "Example Team")
	if err != nil {
		t.Fatal(err)
	}
	invite, err := db.IssueOrganizationInvite(ctx, org.ID, accountOf("owner").ID, "member")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.RedeemOrganizationInvite(ctx, invite, "member", "", "", accountOf("member").ID); err != nil {
		t.Fatal(err)
	}

	origin, _ := url.Parse("http://localhost:8080")
	server := httptest.NewServer(New(db, origin, "invite", 1024))
	t.Cleanup(server.Close)
	csrf := func(client *http.Client, path string) string {
		t.Helper()
		res, err := client.Get(server.URL + path)
		match := csrfField.FindStringSubmatch(checkResponse(t, res, err, http.StatusOK))
		if len(match) != 2 {
			t.Fatal("form missing CSRF token")
		}
		return match[1]
	}
	signedIn := func(name string) *http.Client {
		t.Helper()
		client := deviceTestClient(t)
		res, err := client.PostForm(server.URL+"/sign-in", url.Values{
			"username": {name}, "password": {testPassword}, "csrf": {csrf(client, "/sign-in")}})
		checkResponse(t, res, err, http.StatusSeeOther)
		return client
	}
	owner, member, outsider := signedIn("owner"), signedIn("member"), signedIn("outsider")
	completeTestBrowserMFA(t, db, owner, server.URL)
	path := "/organizations/" + org.ID + "/messages"
	post := func(client *http.Client, target string, fields url.Values, status int) string {
		t.Helper()
		fields.Set("csrf", csrf(client, "/organizations"))
		res, err := client.PostForm(server.URL+target, fields)
		return checkResponse(t, res, err, status)
	}
	open := func(client *http.Client, target string, status int) string {
		t.Helper()
		res, err := client.Get(server.URL + target)
		return checkResponse(t, res, err, status)
	}

	// Only the owner and admins manage messages.
	open(member, path, http.StatusForbidden)
	open(outsider, path, http.StatusNotFound)
	post(member, path, url.Values{"title": {"No"}}, http.StatusForbidden)
	post(outsider, path, url.Values{"title": {"No"}}, http.StatusNotFound)
	res, err := owner.PostForm(server.URL+path, url.Values{"title": {"No CSRF"}})
	checkResponse(t, res, err, http.StatusForbidden)
	if strings.Contains(open(member, "/organizations/"+org.ID, http.StatusOK), path) {
		t.Fatal("a member was offered the messages tab")
	}

	if body := post(owner, path, url.Values{"title": {""}, "body": {"kept draft"}}, http.StatusBadRequest); !strings.Contains(body, "kept draft") {
		t.Fatal("a refused message lost its text")
	}
	tomorrow := time.Now().UTC().AddDate(0, 0, 1).Format(time.DateOnly)
	post(owner, path, url.Values{"title": {"Once <b>"}, "body": {"First\nSecond"}, "until": {tomorrow}}, http.StatusSeeOther)
	post(owner, path, url.Values{"title": {"Always"}, "persistent": {"yes"}}, http.StatusSeeOther)
	if body := open(owner, path, http.StatusOK); !strings.Contains(body, "Once &lt;b&gt;") || !strings.Contains(body, "Shown until "+tomorrow) {
		t.Fatal("the messages page misses a posted message")
	}

	device := func(name string) string {
		t.Helper()
		account := accountOf(name)
		const callback = "http://127.0.0.1:35671/oauth/callback"
		challenge, browser := store.NewToken(), store.NewToken()
		id, err := db.BeginAuthorization(ctx, store.Authorization{RedirectURI: callback, Challenge: challenge, Label: "Test desktop", Platform: "Linux"}, browser)
		if err != nil {
			t.Fatal(err)
		}
		_, code, err := db.DecideAuthorization(ctx, id, browser, testBrowserSession(t, db, account), account.ID, true)
		if err != nil {
			t.Fatal(err)
		}
		tokens, err := db.ExchangeAuthorization(ctx, code, callback, challenge)
		if err != nil {
			t.Fatal(err)
		}
		return tokens.Access
	}
	api := func(method, target, token string, status int) string {
		t.Helper()
		request, _ := http.NewRequest(method, server.URL+target, nil)
		if token != "" {
			request.Header.Set("Authorization", "Bearer "+token)
		}
		res, err := http.DefaultClient.Do(request)
		return checkResponse(t, res, err, status)
	}
	list := func(token string) map[string]store.DeviceMessage {
		t.Helper()
		var answer struct {
			Messages []store.DeviceMessage `json:"messages"`
		}
		if err := json.Unmarshal([]byte(api(http.MethodGet, "/api/v1/messages", token, http.StatusOK)), &answer); err != nil || answer.Messages == nil {
			t.Fatalf("invalid message list: %v", err)
		}
		found := map[string]store.DeviceMessage{}
		for _, message := range answer.Messages {
			found[message.Title] = message
		}
		return found
	}
	phone, laptop, ownerDevice, stranger := device("member"), device("member"), device("owner"), device("outsider")
	api(http.MethodGet, "/api/v1/messages", "", http.StatusUnauthorized)
	if len(list(stranger)) != 0 {
		t.Fatal("messages reached an account outside the organization")
	}
	messages := list(phone)
	once, always := messages["Once <b>"], messages["Always"]
	if len(messages) != 2 || once.Persistent || once.Seen || once.Until != tomorrow || once.Body != "First\nSecond" ||
		once.OrganizationName != "Example Team" || !always.Persistent || always.Until != "" {
		t.Fatalf("unexpected messages: %+v", messages)
	}

	// Seen on one device counts for the account, and for nobody else.
	seen := "/api/v1/messages/" + once.ID + "/seen"
	api(http.MethodPost, seen, stranger, http.StatusNotFound)
	api(http.MethodPost, "/api/v1/messages/not-an-id/seen", phone, http.StatusNotFound)
	api(http.MethodPost, seen, phone, http.StatusNoContent)
	api(http.MethodPost, seen, phone, http.StatusNoContent)
	if !list(laptop)["Once <b>"].Seen || list(ownerDevice)["Once <b>"].Seen {
		t.Fatal("seen state did not follow the account")
	}

	// Past its last day everywhere, a message is no longer sent or listed.
	conn, err := pgx.Connect(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(ctx) }()
	if _, err := conn.Exec(ctx, `UPDATE organization_messages SET until_day=(now() AT TIME ZONE 'UTC')::date-2 WHERE id=$1`, once.ID); err != nil {
		t.Fatal(err)
	}
	if left := list(ownerDevice); len(left) != 1 || strings.Contains(open(owner, path, http.StatusOK), "Once &lt;b&gt;") {
		t.Fatalf("an expired message is still current: %+v", left)
	}

	post(member, path+"/"+always.ID+"/remove", url.Values{}, http.StatusForbidden)
	post(owner, path+"/"+always.ID+"/remove", url.Values{}, http.StatusSeeOther)
	post(owner, path+"/"+always.ID+"/remove", url.Values{}, http.StatusSeeOther)
	if left := list(phone); len(left) != 0 {
		t.Fatalf("a removed message is still sent: %+v", left)
	}
	audit := open(owner, "/organizations/"+org.ID+"/audit", http.StatusOK)
	if !strings.Contains(audit, "Message posted") || !strings.Contains(audit, "Message removed") {
		t.Fatal("the audit log misses the messages")
	}

	// The expired one does not count towards the limit.
	for range store.OrganizationMessageLimit {
		if err := db.PostOrganizationMessage(ctx, org.ID, accountOf("owner").ID, store.OrganizationMessage{Title: "Filler"}); err != nil {
			t.Fatal(err)
		}
	}
	post(owner, path, url.Values{"title": {"One too many"}}, http.StatusConflict)

	// Leaving the organization ends delivery.
	if err := db.ChangeOrganizationMember(ctx, org.ID, accountOf("owner").ID, "member", ""); err != nil {
		t.Fatal(err)
	}
	if len(list(phone)) != 0 {
		t.Fatal("a former member still receives messages")
	}
}
