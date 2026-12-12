package portal

import (
	"bufio"
	"context"
	"crypto/sha256"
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

func TestSyncEventsFollowCommittedRevisionsAndGrants(t *testing.T) {
	db, dsn := testStore(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := conn.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	account := func(username string) (int64, string) {
		t.Helper()
		var id int64
		if err := conn.QueryRow(ctx, `INSERT INTO accounts(username,password_hash) VALUES ($1,'synthetic') RETURNING id`, username).Scan(&id); err != nil {
			t.Fatal(err)
		}
		token := store.NewToken()
		digest := sha256.Sum256([]byte(token))
		exec(`INSERT INTO devices(id,account_id,label,platform) VALUES ($1,$2,'test','Linux')`, username, id)
		exec(`INSERT INTO device_tokens(token_digest,device_id,purpose,expires_at) VALUES ($1,$2,'access',now()+interval '1 minute')`, digest[:], username)
		return id, token
	}
	owner, ownerToken := account("sse-owner")
	reader, readerToken := account("sse-reader")
	_, outsiderToken := account("sse-outsider")
	exec(`INSERT INTO account_preferences(account_id) VALUES ($1)`, owner)
	const vault = "10000000-0000-4000-8000-000000000001"
	const org = "10000000-0000-4000-8000-000000000002"
	exec(`INSERT INTO organizations(id,name) VALUES ($1,'Example')`, org)
	exec(`INSERT INTO organization_members(organization_id,account_id,role) VALUES ($1,$2,'owner'),($1,$3,'member')`, org, owner, reader)
	exec(`INSERT INTO organization_vaults(organization_id,vault_id,owner_account_id) VALUES ($1,$2,$3)`, org, vault, owner)
	exec(`INSERT INTO organization_vault_grants(organization_id,vault_id,account_id,role,wrapped_key) VALUES ($1,$2,$3,'viewer','synthetic')`, org, vault, reader)

	origin, _ := url.Parse("http://127.0.0.1")
	server := httptest.NewUnstartedServer(New(db, origin, "invite", 1<<20))
	server.Config.WriteTimeout = 250 * time.Millisecond
	server.Start()
	defer server.Close()
	streamCtx, stopStream := context.WithCancel(ctx)
	defer stopStream()
	listenerCtx, stopListener := context.WithCancel(streamCtx)
	defer stopListener()
	go db.ListenSyncEvents(listenerCtx)
	open := func(token string) <-chan string {
		t.Helper()
		for {
			req, err := http.NewRequestWithContext(streamCtx, http.MethodGet, server.URL+"/api/v1/events", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+token)
			resp, err := server.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode == http.StatusServiceUnavailable {
				resp.Body.Close()
				time.Sleep(10 * time.Millisecond)
				continue
			}
			if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "text/event-stream" {
				resp.Body.Close()
				t.Fatalf("unexpected stream response: %s", resp.Status)
			}
			events := make(chan string, 16)
			go func() {
				defer close(events)
				defer resp.Body.Close()
				scanner := bufio.NewScanner(resp.Body)
				for scanner.Scan() {
					if data, ok := strings.CutPrefix(scanner.Text(), "data: "); ok {
						select {
						case events <- data:
						case <-streamCtx.Done():
							return
						}
					}
				}
			}()
			return events
		}
	}
	expect := func(events <-chan string, want string) {
		t.Helper()
		select {
		case got, open := <-events:
			if !open || got != want {
				t.Fatalf("stream got %q (open=%v), want %q", got, open, want)
			}
		case <-ctx.Done():
			t.Fatalf("timed out waiting for %q", want)
		}
	}
	quiet := func(events <-chan string) {
		t.Helper()
		select {
		case got, open := <-events:
			t.Fatalf("unexpected hint %q (open=%v)", got, open)
		case <-time.After(100 * time.Millisecond):
		}
	}
	ownerEvents, readerEvents, outsiderEvents := open(ownerToken), open(readerToken), open(outsiderToken)
	expect(ownerEvents, "{}")
	expect(readerEvents, "{}")
	expect(outsiderEvents, "{}")

	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE account_preferences SET revision=1 WHERE account_id=$1`, owner); err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	// The second durable change arrives after the ordinary HTTP write deadline.
	quiet(ownerEvents)
	time.Sleep(250 * time.Millisecond)
	exec(`UPDATE account_preferences SET revision=1 WHERE account_id=$1`, owner)
	expect(ownerEvents, "preferences")

	// Loss of the database listener closes live streams. A write made while
	// disconnected is available through the usual API after the next ready.
	stopListener()
	select {
	case hint, open := <-ownerEvents:
		if open {
			t.Fatalf("listener stop yielded a hint: %q", hint)
		}
	case <-ctx.Done():
		t.Fatal("listener stop did not close the stream")
	}
	exec(`UPDATE account_preferences SET revision=2 WHERE account_id=$1`, owner)
	go db.ListenSyncEvents(streamCtx)
	ownerEvents, readerEvents, outsiderEvents = open(ownerToken), open(readerToken), open(outsiderToken)
	expect(ownerEvents, "{}")
	expect(readerEvents, "{}")
	expect(outsiderEvents, "{}")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/api/v1/preferences", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+ownerToken)
	resp, err := server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var preferences store.Preferences
	decodeErr := json.NewDecoder(resp.Body).Decode(&preferences)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || decodeErr != nil || preferences.Revision != 2 {
		t.Fatalf("catch-up read returned %s revision %d: %v", resp.Status, preferences.Revision, decodeErr)
	}

	exec(`INSERT INTO personal_vault_bundles(account_id,vault_id,etag,bundle) VALUES ($1,$2,'one',decode('01','hex'))`, owner, vault)
	expect(ownerEvents, "personal_vaults")
	exec(`INSERT INTO terminal_history_streams(account_id,vault_id) VALUES ($1,$2)`, owner, vault)
	exec(`UPDATE terminal_history_streams SET revision=1 WHERE account_id=$1`, owner)
	expect(ownerEvents, "terminal_history")
	exec(`INSERT INTO vault_device_links(id,recipient,commitment,expires_at) VALUES ('link',$1,'c',now()+interval '5 minutes')`, "sse-owner")
	expect(ownerEvents, "device_links")
	quiet(readerEvents)

	exec(`UPDATE organization_vaults SET etag='one',bundle=decode('01','hex') WHERE organization_id=$1 AND vault_id=$2`, org, vault)
	target := "organization_vault:" + org + "/" + vault
	expect(ownerEvents, target)
	expect(readerEvents, target)
	quiet(outsiderEvents)
	exec(`UPDATE organizations SET name='Renamed' WHERE id=$1`, org)
	expect(ownerEvents, "organization_vaults")
	expect(readerEvents, "organization_vaults")
	exec(`DELETE FROM organization_vault_grants WHERE organization_id=$1 AND vault_id=$2 AND account_id=$3`, org, vault, reader)
	expect(readerEvents, "organization_vaults")
	exec(`UPDATE organization_vaults SET etag='two' WHERE organization_id=$1 AND vault_id=$2`, org, vault)
	expect(ownerEvents, target)
	quiet(readerEvents)

	if err := db.RevokeDevice(ctx, owner, "sse-owner"); err != nil {
		t.Fatal(err)
	}
	select {
	case hint, open := <-ownerEvents:
		if open {
			t.Fatalf("revoked stream received a hint: %q", hint)
		}
	case <-ctx.Done():
		t.Fatal("revocation did not close the stream")
	}
}
