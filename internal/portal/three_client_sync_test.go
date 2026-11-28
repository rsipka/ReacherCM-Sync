package portal

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

// The optional native harness exercises the actual desktop sync engine
// against this HTTP server and the same PostgreSQL store as the portal.
func TestThreeNativeClients(t *testing.T) {
	harness := os.Getenv("REACHER_NATIVE_SYNC_TEST_BIN")
	if harness == "" {
		t.Skip("set REACHER_NATIVE_SYNC_TEST_BIN to the desktop Rust lib test executable")
	}
	db, _ := testStore(t)
	ctx := t.Context()
	setup, err := db.IssueGrant(ctx, "setup", "", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	hash := hashPassword(testPassword)
	if err := db.CreateAccount(ctx, "owner", "", hash, "setup", setup); err != nil {
		t.Fatal(err)
	}
	owner, _, err := db.Credentials(ctx, "owner")
	if err != nil {
		t.Fatal(err)
	}
	org, err := db.CreateOrganization(ctx, owner.ID, "Synthetic team")
	if err != nil {
		t.Fatal(err)
	}
	for _, username := range []string{"editor", "third"} {
		invite, err := db.IssueOrganizationInvite(ctx, org.ID, owner.ID, username)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.RedeemOrganizationInvite(ctx, invite, username, "", hash, 0); err != nil {
			t.Fatal(err)
		}
	}
	publicURL, _ := url.Parse("http://127.0.0.1:8080")
	server := httptest.NewServer(New(db, publicURL, "invite", 1<<20))
	t.Cleanup(server.Close)

	type enrolledDevice struct {
		Username string `json:"username"`
		store.DeviceTokens
	}
	devices := make([]enrolledDevice, 0, 3)
	for _, username := range []string{"owner", "editor", "third"} {
		account, _, err := db.Credentials(ctx, username)
		if err != nil {
			t.Fatal(err)
		}
		const callback = "http://127.0.0.1:35671/oauth/callback"
		challenge, browser := store.NewToken(), store.NewToken()
		id, err := db.BeginAuthorization(ctx, store.Authorization{
			RedirectURI: callback, Challenge: challenge, Label: "Synthetic " + username, Platform: "Linux",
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
		devices = append(devices, enrolledDevice{Username: username, DeviceTokens: tokens})
	}

	editor, _, err := db.Credentials(ctx, "editor")
	if err != nil {
		t.Fatal(err)
	}
	browserSession := testBrowserSession(t, db, editor)
	fixture, err := json.Marshal(struct {
		Server                string           `json:"server"`
		Organization          string           `json:"organization"`
		RestoreBrowserSession string           `json:"restore_browser_session"`
		Devices               []enrolledDevice `json:"devices"`
	}{server.URL, org.ID, browserSession, devices})
	if err != nil {
		t.Fatal(err)
	}
	runCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	const test = "vault::manager::account_sync::tests::three_native_clients_sync_through_postgres"
	command := exec.CommandContext(runCtx, harness, "--ignored", "--exact", test, "--nocapture")
	command.Stdin = bytes.NewReader(fixture)
	output, err := command.CombinedOutput()
	if err != nil || !bytes.Contains(output, []byte("1 passed; 0 failed")) {
		t.Fatalf("three-client sync harness failed: %v\n%s", err, output)
	}

	for _, username := range []string{"owner", "editor", "third"} {
		account, _, err := db.Credentials(ctx, username)
		if err != nil {
			t.Fatal(err)
		}
		statuses, err := db.VaultStatuses(ctx, account.ID)
		if err != nil {
			t.Fatal(err)
		}
		if username == "third" {
			if len(statuses) != 0 {
				t.Fatal("revoked account can still see the vault in portal inventory")
			}
			continue
		}
		if len(statuses) != 1 || statuses[0].DisplayName != "Synthetic shared vault" || statuses[0].UploadedAt == nil {
			t.Fatalf("%s did not see the stored vault and upload time", username)
		}
		_, receipts, _, err := db.VaultDeviceStatuses(ctx, account.ID, org.ID, statuses[0].ID)
		if err != nil || len(receipts) != 1 || !receipts[0].Current || receipts[0].ReportedAt == nil {
			t.Fatalf("%s did not report the final revision from the native client: %v", username, err)
		}
	}
	t.Logf("%s", output)
}
