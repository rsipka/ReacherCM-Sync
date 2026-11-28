package portal

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

func TestAdminOrganizationDirectory(t *testing.T) {
	db, databaseURL := testStore(t)
	ctx := t.Context()
	setup, err := db.IssueGrant(ctx, "setup", "", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	hash := hashPassword(testPassword)
	if err := db.CreateAccount(ctx, "admin", "", hash, "setup", setup); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateAccount(ctx, "member", "member@example.com", hash, "open", ""); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateAccount(ctx, "recipient", "", hash, "open", ""); err != nil {
		t.Fatal(err)
	}
	recipient, _, err := db.Credentials(ctx, "recipient")
	if err != nil {
		t.Fatal(err)
	}
	member, _, err := db.Credentials(ctx, "member")
	if err != nil {
		t.Fatal(err)
	}
	org, err := db.CreateOrganization(ctx, member.ID, "Example Team")
	if err != nil {
		t.Fatal(err)
	}
	other, err := db.CreateOrganization(ctx, member.ID, "Other Team")
	if err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	if _, err := conn.Exec(ctx, `INSERT INTO organizations(name) VALUES (' example team ')`); err != nil {
		t.Fatal(err)
	}
	const vaultID = "83a08c71-4a34-4b33-a86a-41d697d8a1f0"
	if _, err := conn.Exec(ctx, `INSERT INTO personal_vault_bundles(account_id,vault_id,etag,bundle)
		VALUES ($1,$2,'personal',$3)`, member.ID, vaultID, bytes.Repeat([]byte{1}, 31)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, `INSERT INTO organization_vaults(organization_id,vault_id,owner_account_id,etag,bundle)
		VALUES ($1,$2,$3,'shared',$4), ($1,gen_random_uuid(),$3,NULL,NULL)`, org.ID, vaultID, member.ID, bytes.Repeat([]byte{2}, 1536)); err != nil {
		t.Fatal(err)
	}

	if _, err := conn.Exec(ctx, `INSERT INTO organization_members(organization_id,account_id,role)
		VALUES ($1,$2,'member')`, org.ID, recipient.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, `INSERT INTO organization_vault_grants(organization_id,vault_id,account_id,role,wrapped_key)
		VALUES ($1,$2,$3,'viewer','wrapped')`, org.ID, vaultID, recipient.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, `INSERT INTO shared_vault_snapshots(organization_id,vault_id,etag,bundle,key_epoch,before_restore)
		VALUES ($1,$2,'older',$3,1,false)`, org.ID, vaultID, []byte{3}); err != nil {
		t.Fatal(err)
	}

	origin, _ := url.Parse("http://localhost:8080")
	server := httptest.NewServer(New(db, origin, "open", 2048))
	t.Cleanup(server.Close)
	get := func(client *http.Client, path string, status int) string {
		t.Helper()
		res, err := client.Get(server.URL + path)
		return checkResponse(t, res, err, status)
	}
	post := func(client *http.Client, formPath, path string, fields url.Values, status int) string {
		t.Helper()
		match := csrfField.FindStringSubmatch(get(client, formPath, http.StatusOK))
		if len(match) != 2 {
			t.Fatal("form missing CSRF token")
		}
		fields.Set("csrf", match[1])
		res, err := client.PostForm(server.URL+path, fields)
		return checkResponse(t, res, err, status)
	}
	signIn := func(name string) *http.Client {
		t.Helper()
		client := deviceTestClient(t)
		post(client, "/sign-in", "/sign-in", url.Values{"username": {name}, "password": {testPassword}}, http.StatusSeeOther)
		completeTestBrowserMFA(t, db, client, server.URL)
		return client
	}
	adminClient, memberClient := signIn("admin"), signIn("member")
	directory := "/admin/organizations"
	detail := directory + "/" + org.ID
	get(memberClient, directory, http.StatusForbidden)
	get(memberClient, "/admin/users", http.StatusForbidden)
	post(memberClient, "/organizations", detail+"/delete", url.Values{"current_password": {testPassword}}, http.StatusForbidden)
	if body := get(adminClient, "/organizations", http.StatusOK); strings.Contains(body, "Example Team") || !strings.Contains(body, "Manage all organizations") {
		t.Fatal("the admin's membership view did not link to the separate directory")
	}
	if body := get(adminClient, directory+"?q=example", http.StatusOK); strings.Count(strings.ToLower(body), "example team") != 2 || strings.Contains(body, "Other Team") {
		t.Fatal("the directory did not find both equivalent names and filter unrelated organizations")
	}
	if body := get(adminClient, detail, http.StatusOK); !strings.Contains(body, "2 (1 synced)") || !strings.Contains(body, "/admin/users/member") {
		t.Fatal("the detail page did not show the organization owner and vault counts")
	}

	post(adminClient, "/organizations", "/organizations", url.Values{"name": {" EXAMPLE TEAM "}}, http.StatusConflict)
	rename := url.Values{"current_password": {testPassword}, "name": {"other TEAM"}}
	post(adminClient, detail, detail+"/rename", rename, http.StatusConflict)
	rename.Set("name", "Renamed Team")
	post(adminClient, detail, detail+"/rename", rename, http.StatusSeeOther)
	if body := get(adminClient, detail, http.StatusOK); !strings.Contains(body, "Renamed Team") {
		t.Fatal("the updated name did not appear")
	}

	users, err := db.AdminUsers(ctx, "member", "")
	if err != nil || len(users) != 1 || users[0].Email != "member@example.com" || users[0].PersonalVaults != 1 || users[0].SharedVaults != 1 {
		t.Fatalf("unexpected admin user counts: %+v, %v", users, err)
	}
	grantee, err := db.AdminAccount(ctx, "recipient")
	if err != nil || grantee.PersonalVaults != 0 || grantee.SharedVaults != 1 {
		t.Fatalf("unexpected grantee vault counts: %+v, %v", grantee, err)
	}
	vaults := get(memberClient, "/vaults", http.StatusOK)
	if !strings.Contains(vaults, "31 bytes") || !strings.Contains(vaults, `title="1536 bytes">1.5 KiB`) {
		t.Fatal("the vault inventory did not show both bundle sizes")
	}
	if body := get(adminClient, "/vaults", http.StatusOK); strings.Contains(body, "1536 bytes") || strings.Contains(body, "31 bytes") {
		t.Fatal("the admin's vault inventory showed ungranted vaults")
	}

	confirm := url.Values{"current_password": {"incorrect"}, "confirm_name": {"Renamed Team"}, "members": {"2"}, "vaults": {"2"}}
	post(adminClient, detail, detail+"/delete", confirm, http.StatusForbidden)
	confirm.Set("current_password", testPassword)
	confirm.Set("confirm_name", "renamed team")
	post(adminClient, detail, detail+"/delete", confirm, http.StatusConflict)
	confirm.Set("confirm_name", "Renamed Team")
	confirm.Set("vaults", "1")
	post(adminClient, detail, detail+"/delete", confirm, http.StatusConflict)
	confirm.Set("vaults", "2")
	post(adminClient, detail, detail+"/delete", confirm, http.StatusSeeOther)
	get(adminClient, detail, http.StatusNotFound)
	get(adminClient, directory+"/"+other.ID, http.StatusOK)
	if _, err := db.AdminOrganization(ctx, org.ID); !errors.Is(err, store.ErrOrganization) {
		t.Fatalf("deleted organization lookup returned %v", err)
	}
	statuses, err := db.VaultStatuses(ctx, member.ID)
	if err != nil || len(statuses) != 1 || statuses[0].OrganizationID != "" || statuses[0].BundleBytes != 31 {
		t.Fatalf("organization deletion did not preserve the personal vault: %+v, %v", statuses, err)
	}
	var remaining int
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM shared_vault_snapshots WHERE organization_id=$1`, org.ID).Scan(&remaining); err != nil || remaining != 0 {
		t.Fatalf("deleted organization has %d remaining snapshots: %v", remaining, err)
	}
	var actor, name string
	var members, shared int
	if err := conn.QueryRow(ctx, `SELECT actor,organization_name,member_count,vault_count
		FROM organization_deletions WHERE organization_id=$1`, org.ID).Scan(&actor, &name, &members, &shared); err != nil ||
		actor != "admin" || name != "Renamed Team" || members != 2 || shared != 2 {
		t.Fatalf("unexpected deletion audit record: %s, %s, %d, %d, %v", actor, name, members, shared, err)
	}
}
