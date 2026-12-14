package portal

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

func TestPersonalVaultHistoryAndRestore(t *testing.T) {
	db, databaseURL := testStore(t)
	ctx := t.Context()
	grant, err := db.IssueGrant(ctx, "setup", "", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	hash := hashPassword(testPassword)
	if err := db.CreateAccount(ctx, "owner", "", hash, "setup", grant); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateAccount(ctx, "outsider", "", hash, "open", ""); err != nil {
		t.Fatal(err)
	}
	enroll := func(t *testing.T, username string) (store.Account, string, store.DeviceTokens) {
		t.Helper()
		account, _, err := db.Credentials(ctx, username)
		if err != nil {
			t.Fatal(err)
		}
		const callback = "http://127.0.0.1:35671/oauth/callback"
		challenge, browser := store.NewToken(), store.NewToken()
		id, err := db.BeginAuthorization(ctx, store.Authorization{
			RedirectURI: callback, Challenge: challenge, Label: username, Platform: "Linux",
		}, browser)
		if err != nil {
			t.Fatal(err)
		}
		session := testBrowserSession(t, db, account)
		_, code, err := db.DecideAuthorization(ctx, id, browser, session, account.ID, true)
		if err != nil {
			t.Fatal(err)
		}
		tokens, err := db.ExchangeAuthorization(ctx, code, callback, challenge)
		if err != nil {
			t.Fatal(err)
		}
		return account, session, tokens
	}
	owner, session, ownerTokens := enroll(t, "owner")
	_, otherSession, outsiderTokens := enroll(t, "outsider")
	token, otherToken := ownerTokens.Access, outsiderTokens.Access
	origin, _ := url.Parse("http://127.0.0.1:8080")
	server := httptest.NewServer(New(db, origin, "invite", 1<<20))
	defer server.Close()
	client := deviceTestClient(t)
	const id = "70000000-0000-4000-8000-000000000097"
	api := "/api/v1/vaults/" + id
	historyPath := personalHistoryPath(id)
	call := func(method, path, session, bearer, body string, status int, headers map[string]string) (*http.Response, string) {
		t.Helper()
		req, err := http.NewRequest(method, server.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		for key, value := range headers {
			req.Header.Set(key, value)
		}
		if session != "" {
			req.AddCookie(&http.Cookie{Name: "reachersync_session", Value: session})
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		response, err := client.Do(req)
		return response, checkResponse(t, response, err, status)
	}
	write := func(body, revision string) string {
		t.Helper()
		headers := map[string]string{"X-Reacher-Vault-History": "1"}
		if revision == "" {
			headers["If-None-Match"] = "*"
		} else {
			headers["If-Match"] = revision
		}
		response, _ := call("PUT", api+"/bundle", "", token, body, http.StatusNoContent, headers)
		return response.Header.Get("ETag")
	}
	history := func() store.VaultHistory {
		t.Helper()
		value, err := db.PersonalVaultHistory(ctx, owner.ID, id)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}

	first := write("encrypted snapshot contents", "")
	second := write("encrypted previous active state", first)
	if write("encrypted previous active state", second) != second || len(history().Snapshots) != 1 {
		t.Fatal("an identical upload created a duplicate history entry")
	}
	snapshot := history().Snapshots[0]
	path := fmt.Sprintf("%s/%d/restore", historyPath, snapshot.ID)
	call("GET", historyPath, otherSession, "", "", http.StatusNotFound, nil)
	response, html := call("GET", path, session, "", "", http.StatusOK, nil)
	if !strings.Contains(html, "Confirm vault restore") || strings.Contains(html, "encrypted snapshot contents") {
		t.Fatal("portal did not show a private confirmation page")
	}
	csrf := csrfField.FindStringSubmatch(html)[1]
	cookie := ""
	for _, value := range response.Cookies() {
		if value.Name == "reachersync_csrf" {
			cookie = value.String()
			break
		}
	}
	headers := map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Cookie": strings.SplitN(cookie, ";", 2)[0]}
	if cookie == "" {
		t.Fatal("confirmation page didn't return its CSRF cookie")
	}
	active := write("encrypted current active state", second)
	submit := func(revision string) *http.Response {
		t.Helper()
		form := url.Values{"revision": {revision}, "csrf": {csrf}}
		response, _ := call("POST", path, session, "", form.Encode(), http.StatusSeeOther, headers)
		return response
	}
	if !strings.HasSuffix(submit(second).Header.Get("Location"), "?saved=changed") || history().Pending != "" {
		t.Fatal("a stale confirmation was accepted")
	}
	if !strings.HasSuffix(submit(active).Header.Get("Location"), "?saved=requested") {
		t.Fatal("the current restore request was not queued")
	}
	call("PUT", api+"/bundle", "", token, "concurrent update", http.StatusLocked, map[string]string{"If-Match": active})
	call("GET", api+"/restore", "", otherToken, "", http.StatusNotFound, nil)
	head, empty := call("HEAD", api+"/restore", "", token, "", http.StatusOK, nil)
	if empty != "" || head.Header.Get("ETag") != first || head.Header.Get(vaultRestoreActiveHeader) != active {
		t.Fatal("review didn't return the requested snapshot's metadata")
	}
	cancelled := head.Header.Get(vaultRestoreRequestHeader)
	cancelForm := url.Values{"restore_request": {cancelled}, "csrf": {csrf}}
	cancelResponse, _ := call("POST", historyPath+"/cancel", session, "", cancelForm.Encode(), http.StatusSeeOther, headers)
	if !strings.HasSuffix(cancelResponse.Header.Get("Location"), "?saved=cancelled") || history().Pending != "" {
		t.Fatal("cancel did not clear the pending restore")
	}
	if !strings.HasSuffix(submit(active).Header.Get("Location"), "?saved=requested") {
		t.Fatal("could not request the restore again after cancelling")
	}
	head, _ = call("HEAD", api+"/restore", "", token, "", http.StatusOK, nil)
	request := head.Header.Get(vaultRestoreRequestHeader)
	call("PUT", api+"/restore", "", token, "cancelled request", http.StatusPreconditionFailed,
		map[string]string{"If-Match": active, vaultRestoreRequestHeader: cancelled})
	_, data := call("GET", api+"/restore", "", token, "", http.StatusOK, nil)
	if data != "encrypted snapshot contents" {
		t.Fatal("restore returned the wrong snapshot bytes")
	}
	_, original := call("GET", api+"/bundle", "", token, "", http.StatusOK, nil)
	if original != "encrypted current active state" {
		t.Fatal("requesting a restore changed the active revision")
	}
	confirm := map[string]string{"If-Match": active, vaultRestoreRequestHeader: request}
	response, _ = call("PUT", api+"/restore", "", token, "resealed restored revision", http.StatusNoContent, confirm)
	restored := response.Header.Get("ETag")
	call("PUT", api+"/restore", "", token, "replayed revision", http.StatusPreconditionFailed, confirm)
	call("GET", api+"/bundle", "", token, "", http.StatusUpgradeRequired, nil)
	call("GET", api+"/bundle", "", token, "", http.StatusUpgradeRequired, map[string]string{"If-None-Match": restored})
	call("PUT", api+"/bundle", "", token, "legacy upload", http.StatusUpgradeRequired, map[string]string{"If-Match": restored})
	_, current := call("GET", api+"/bundle", "", token, "", http.StatusOK, map[string]string{"X-Reacher-Vault-History": "1"})
	if current != "resealed restored revision" {
		t.Fatal("the newly sealed revision was not published")
	}
	value := history()
	if value.Pending != "" || value.Revision != restored || !value.Snapshots[0].BeforeRestore || value.Snapshots[0].ETag != active {
		t.Fatal("restore did not preserve the active snapshot and consume the request")
	}
	for i := 0; i < 12; i++ {
		restored = write(fmt.Sprintf("revision %d", i), restored)
	}
	value = history()
	if len(value.Snapshots) != 11 || !value.Snapshots[len(value.Snapshots)-1].BeforeRestore {
		t.Fatal("history must retain ten ordinary snapshots and the separate safety snapshot")
	}
	t.Run("QuotaIncludesRetainedSnapshots", func(t *testing.T) {
		conn, err := pgx.Connect(ctx, databaseURL)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close(ctx)
		if _, err := conn.Exec(ctx, "UPDATE accounts SET vault_quota_bytes=40 WHERE id=$1", owner.ID); err != nil {
			t.Fatal(err)
		}
		call("PUT", api+"/bundle", "", token, "small replacement", http.StatusInsufficientStorage, map[string]string{"If-Match": restored, "X-Reacher-Vault-History": "1"})
		after := history()
		if after.Revision != restored || len(after.Snapshots) != len(value.Snapshots) {
			t.Fatal("rejected write changed vault history")
		}
	})
	t.Run("ConcurrentOrganizationQuotas", func(t *testing.T) {
		account, _, another := enroll(t, "outsider")
		conn, err := pgx.Connect(ctx, databaseURL)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close(ctx)
		if _, err := conn.Exec(ctx, "UPDATE accounts SET vault_quota_bytes=1 WHERE id=$1", account.ID); err != nil {
			t.Fatal(err)
		}
		var organizations []store.Organization
		for i := 0; i < 8; i++ {
			org, err := db.CreateOrganization(ctx, account.ID, fmt.Sprintf("Quota test %d", i))
			if err != nil {
				t.Fatal(err)
			}
			organizations = append(organizations, org)
		}
		if _, err := db.CreateOrganization(ctx, account.ID, "One too many"); !errors.Is(err, store.ErrOrganizationLimit) {
			t.Fatalf("organization limit: %v", err)
		}
		start := make(chan struct{})
		results := make(chan error, 2)
		for i, access := range []string{otherToken, another.Access} {
			go func() {
				<-start
				results <- db.WriteSharedVault(ctx, access, organizations[i].ID, id, "", store.VaultBundle{ETag: bundleETag([]byte("x")), Bytes: []byte("x")}, 0, true)
			}()
		}
		close(start)
		accepted, rejected := 0, 0
		for range 2 {
			switch err := <-results; {
			case err == nil:
				accepted++
			case errors.Is(err, store.ErrVaultStorageLimit):
				rejected++
			default:
				t.Fatal(err)
			}
		}
		if accepted != 1 || rejected != 1 {
			t.Fatalf("accepted %d, rejected %d", accepted, rejected)
		}
	})
	t.Run("NativeClients", func(t *testing.T) {
		harness := os.Getenv("REACHER_NATIVE_SYNC_TEST_BIN")
		if harness == "" {
			t.Skip("set REACHER_NATIVE_SYNC_TEST_BIN to the restore-aware desktop Rust lib test executable")
		}
		const username = "native-owner"
		if err := db.CreateAccount(ctx, username, "", hash, "open", ""); err != nil {
			t.Fatal(err)
		}
		_, browser, first := enroll(t, username)
		_, _, second := enroll(t, username)
		type device struct {
			Username string `json:"username"`
			store.DeviceTokens
		}
		fixture, err := json.Marshal(struct {
			Server  string    `json:"server"`
			Session string    `json:"browser_session"`
			Devices [2]device `json:"devices"`
		}{server.URL, browser, [2]device{{username, first}, {username, second}}})
		if err != nil {
			t.Fatal(err)
		}
		runCtx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
		defer cancel()
		const name = "vault::manager::account_sync::tests::personal_vault_restore_through_postgres"
		command := exec.CommandContext(runCtx, harness, "--ignored", "--exact", name, "--nocapture")
		command.Stdin = bytes.NewReader(fixture)
		output, err := command.CombinedOutput()
		if err != nil || !bytes.Contains(output, []byte("1 passed; 0 failed")) {
			t.Fatalf("native personal vault restore failed: %v\n%s", err, output)
		}
		t.Logf("%s", output)
	})
}
