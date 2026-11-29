package portal

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

func TestTerminalHistoryRelay(t *testing.T) {
	db, databaseURL := testStore(t)
	ctx := t.Context()
	grant, err := db.IssueGrant(ctx, "setup", "", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	hash := hashPassword(testPassword)
	if err := db.CreateAccount(ctx, "history-owner", "", hash, "setup", grant); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateAccount(ctx, "history-outsider", "", hash, "open", ""); err != nil {
		t.Fatal(err)
	}
	enroll := func(username string) (store.Account, store.DeviceTokens) {
		t.Helper()
		account, _, err := db.Credentials(ctx, username)
		if err != nil {
			t.Fatal(err)
		}
		const callback = "http://127.0.0.1:35671/oauth/callback"
		challenge, browser := store.NewToken(), store.NewToken()
		id, err := db.BeginAuthorization(ctx, store.Authorization{
			RedirectURI: callback, Challenge: challenge, Label: "test desktop", Platform: "Linux",
		}, browser)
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
		return account, tokens
	}
	owner, a := enroll("history-owner")
	_, b := enroll("history-owner")
	_, outsider := enroll("history-outsider")
	const id = "70000000-0000-4000-8000-000000000098"
	path := "/api/v1/vaults/" + id + "/terminal-history"
	origin, _ := url.Parse("http://127.0.0.1:8080")
	server := httptest.NewServer(New(db, origin, "invite", 1<<20))
	defer server.Close()

	call := func(method, path, token string, body []byte, status int) string {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, server.URL+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		res, err := server.Client().Do(req)
		return checkResponse(t, res, err, status)
	}
	get := func(token string, after store.TerminalHistoryCursor) store.TerminalHistoryPage {
		t.Helper()
		var page store.TerminalHistoryPage
		body := call("GET", fmt.Sprintf("%s?after=%d&anchor=%s", path, after.Revision, after.Anchor), token, nil, http.StatusOK)
		if err := json.Unmarshal([]byte(body), &page); err != nil {
			t.Fatal(err)
		}
		return page
	}
	post := func(token string, cursor store.TerminalHistoryCursor, records []store.TerminalHistoryRecord, status int) store.TerminalHistoryCursor {
		t.Helper()
		data, err := json.Marshal(map[string]any{"cursor": cursor, "records": records})
		if err != nil {
			t.Fatal(err)
		}
		body := call("POST", path, token, data, status)
		var response struct{ Cursor store.TerminalHistoryCursor }
		if err := json.Unmarshal([]byte(body), &response); err != nil {
			t.Fatal(err)
		}
		return response.Cursor
	}
	if err := db.WriteVaultBundle(ctx, a.Access, id, "", store.VaultBundle{
		ETag: bundleETag([]byte("encrypted synthetic vault")), Bytes: []byte("encrypted synthetic vault"),
	}, true); err != nil {
		t.Fatal(err)
	}
	// Another account may use the same personal vault UUID. Its stream
	// must still be independent.
	if err := db.WriteVaultBundle(ctx, outsider.Access, id, "", store.VaultBundle{
		ETag: bundleETag([]byte("unrelated encrypted synthetic vault")), Bytes: []byte("unrelated encrypted synthetic vault"),
	}, true); err != nil {
		t.Fatal(err)
	}

	var zero store.TerminalHistoryCursor
	const run = "ac000000000000000000000000000001"
	records := make([]store.TerminalHistoryRecord, store.TerminalHistoryPageSize)
	for i := range records {
		records[i] = store.TerminalHistoryRecord{ID: fmt.Sprintf("%032x", i+1), RunID: run, Ciphertext: []byte{0x7F, byte(i)}}
	}
	call("GET", path, "", nil, http.StatusUnauthorized)
	call("GET", path+"?after=-1", a.Access, nil, http.StatusBadRequest)
	post(a.Access, zero, records[:0], http.StatusBadRequest)
	first := post(a.Access, zero, records, http.StatusOK)
	if first.Revision != int64(len(records)) || !first.Valid() || post(a.Access, first, records, http.StatusOK) != first {
		t.Fatal("an unchanged retry advanced the cursor")
	}
	if post(a.Access, zero, records, http.StatusConflict) != first {
		t.Fatal("a stale retry did not report the committed cursor")
	}

	additional := store.TerminalHistoryRecord{ID: "dd000000000000000000000000000001", RunID: run, Ciphertext: []byte{0xAB}}
	last := post(b.Access, first, []store.TerminalHistoryRecord{additional}, http.StatusOK)
	page := get(b.Access, zero)
	if len(page.Records) != len(records) || !page.HasMore || page.Cursor != first {
		t.Fatal("first history page has the wrong size or cursor")
	}
	page = get(b.Access, first)
	if len(page.Records) != 1 || page.Records[0].ID != additional.ID || page.HasMore || page.Cursor != last {
		t.Fatal("catch-up page did not contain the final record")
	}
	if page := get(outsider.Access, zero); len(page.Records) != 0 || page.Cursor != zero {
		t.Fatal("history crossed the account boundary")
	}

	entryDeletion := store.TerminalHistoryRecord{ID: additional.ID, Deleted: true, Ciphertext: []byte{0xDC}}
	deleted := post(a.Access, last, []store.TerminalHistoryRecord{entryDeletion}, http.StatusOK)
	if post(b.Access, deleted, []store.TerminalHistoryRecord{additional}, http.StatusOK) != deleted {
		t.Fatal("replaying an entry changed its deletion marker")
	}
	runDeletion := store.TerminalHistoryRecord{ID: run, Deleted: true, Ciphertext: []byte{0xEC}}
	deleted = post(a.Access, deleted, []store.TerminalHistoryRecord{runDeletion}, http.StatusOK)
	if post(b.Access, deleted, records, http.StatusOK) != deleted {
		t.Fatal("replaying a child changed a deleted run")
	}
	page = get(b.Access, zero)
	if len(page.Records) != 2 || !page.Records[0].Deleted || !page.Records[1].Deleted || page.Cursor != deleted {
		t.Fatal("deleted records retained their live ciphertext")
	}

	// Different enrolled devices can write concurrently. Only one can
	// commit against the same cursor, and the loser can fetch the winner.
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for i, token := range []string{a.Access, b.Access} {
		wg.Go(func() {
			record := store.TerminalHistoryRecord{ID: fmt.Sprintf("%032x", i+512),
				RunID: "ee000000000000000000000000000001", Ciphertext: []byte{0xCD}}
			_, err := db.WriteTerminalHistory(ctx, token, id, deleted, []store.TerminalHistoryRecord{record})
			results <- err
		})
	}
	wg.Wait()
	close(results)
	var successes, conflicts int
	for err := range results {
		switch err {
		case nil:
			successes++
		case store.ErrTerminalHistoryCursor:
			conflicts++
		default:
			t.Fatal(err)
		}
	}
	if successes != 1 || conflicts != 1 || len(get(a.Access, deleted).Records) != 1 {
		t.Fatal("concurrent writers did not serialize on the cursor")
	}

	// Restore the stream to the previous head and publish a different
	// record at the same numeric revision.
	original := get(a.Access, deleted).Cursor
	conn, err := pgx.Connect(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	if _, err := conn.Exec(ctx, `WITH removed AS (
        DELETE FROM terminal_history_records WHERE account_id=$1 AND revision=$2 RETURNING octet_length(ciphertext)
    ) UPDATE terminal_history_streams SET revision=revision-1,
        storage_bytes=storage_bytes-(SELECT octet_length + 128 FROM removed) WHERE account_id=$1`,
		owner.ID, original.Revision); err != nil {
		t.Fatal(err)
	}
	replacement := store.TerminalHistoryRecord{ID: "ff000000000000000000000000000092",
		RunID: "ee000000000000000000000000000001", Ciphertext: []byte{0xFE}}
	rebuilt := post(b.Access, deleted, []store.TerminalHistoryRecord{replacement}, http.StatusOK)
	if rebuilt.Revision != original.Revision || rebuilt.Anchor == original.Anchor {
		t.Fatal("the restored stream reused the original cursor")
	}
	call("GET", fmt.Sprintf("%s?after=%d&anchor=%s", path, original.Revision, original.Anchor), a.Access, nil, http.StatusConflict)
	if post(a.Access, original, []store.TerminalHistoryRecord{replacement}, http.StatusConflict) != rebuilt {
		t.Fatal("the original cursor still permits mutations")
	}
	if page := get(a.Access, deleted); len(page.Records) != 1 || page.Records[0].ID != replacement.ID {
		t.Fatal("a verified cursor could not fetch the replacement record")
	}
	// The old live record used for the first page was removed by a run
	// deletion, so it can no longer prove the client's position.
	call("GET", fmt.Sprintf("%s?after=%d&anchor=%s", path, first.Revision, first.Anchor), a.Access, nil, http.StatusConflict)

	if err := db.RevokeDevice(ctx, owner.ID, b.DeviceID); err != nil {
		t.Fatal(err)
	}
	call("GET", path, b.Access, nil, http.StatusUnauthorized)
	post(b.Access, deleted, records, http.StatusUnauthorized)
}
