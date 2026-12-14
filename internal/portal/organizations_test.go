package portal

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

func TestOrganizationsAndSharedVaults(t *testing.T) {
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
	if err := db.CreateAccount(ctx, "outsider", "", hash, "open", ""); err != nil {
		t.Fatal(err)
	}

	origin, _ := url.Parse("http://localhost:8080")
	server := httptest.NewServer(New(db, origin, "invite", 1024))
	t.Cleanup(server.Close)
	owner := deviceTestClient(t)
	member := deviceTestClient(t)
	outsider := deviceTestClient(t)
	native := &http.Client{Timeout: 5 * time.Second}
	form := func(client *http.Client, path string, fields url.Values, status int) (string, string) {
		t.Helper()
		res, err := client.Get(server.URL + path)
		page := checkResponse(t, res, err, http.StatusOK)
		token := csrfField.FindStringSubmatch(page)
		if len(token) != 2 {
			t.Fatal("form missing CSRF token")
		}
		fields.Set("csrf", token[1])
		response, err := client.PostForm(server.URL+path, fields)
		return checkResponse(t, response, err, status), response.Header.Get("Location")
	}
	// Organization action pages share the detail page's CSRF token.
	action := func(client *http.Client, home, path string, fields url.Values, status int) (string, string) {
		t.Helper()
		res, err := client.Get(server.URL + home)
		page := checkResponse(t, res, err, http.StatusOK)
		match := csrfField.FindStringSubmatch(page)
		if len(match) != 2 {
			t.Fatal("form missing CSRF token")
		}
		fields.Set("csrf", match[1])
		response, err := client.PostForm(server.URL+path, fields)
		return checkResponse(t, response, err, status), response.Header.Get("Location")
	}
	signIn := func(client *http.Client, name string) {
		t.Helper()
		form(client, "/sign-in", url.Values{"username": {name}, "password": {testPassword}}, http.StatusSeeOther)
	}
	signIn(owner, "owner")
	completeTestBrowserMFA(t, db, owner, server.URL)
	signIn(outsider, "outsider")
	_, path := form(owner, "/organizations", url.Values{"name": {"Example Team"}}, http.StatusSeeOther)
	org := strings.TrimPrefix(path, "/organizations/")
	if !vaultID.MatchString(org) {
		t.Fatalf("invalid organization id: %s", org)
	}
	res, err := outsider.Get(server.URL + path)
	checkResponse(t, res, err, http.StatusNotFound)

	issue := func(username string) string {
		t.Helper()
		body, _ := action(owner, path, path+"/invites", url.Values{"username": {username}}, http.StatusOK)
		parts := strings.SplitN(body, "/organizations/join#", 2)
		if len(parts) != 2 || len(parts[1]) < 43 || !store.ValidToken(parts[1][:43]) {
			t.Fatal("invite response missing its one-time token")
		}
		return parts[1][:43]
	}
	invite := issue("new-member")
	form(outsider, "/organizations/join", url.Values{"token": {invite}}, http.StatusBadRequest)
	form(member, "/organizations/join", url.Values{
		"token": {invite}, "username": {"new-member"}, "email": {"member@example.com"}, "password": {testPassword},
	}, http.StatusSeeOther)
	signIn(member, "new-member")
	res, err = member.Get(server.URL + "/account")
	if body := checkResponse(t, res, err, http.StatusOK); !strings.Contains(body, "Awaiting verification: <strong>member@example.com</strong>") {
		t.Fatal("email supplied during organization registration was not pending verification")
	}
	res, err = owner.Get(server.URL + path)
	if body := checkResponse(t, res, err, http.StatusOK); strings.Contains(body, "member@example.com") {
		t.Fatal("organization members' email addresses must stay private")
	}
	form(member, "/organizations/join", url.Values{"token": {invite}}, http.StatusBadRequest)
	action(member, path, path+"/invites", url.Values{"username": {"different"}}, http.StatusForbidden)
	res, err = member.Get(server.URL + path + "/audit")
	checkResponse(t, res, err, http.StatusForbidden)
	action(owner, path, path+"/members", url.Values{"username": {"owner"}, "role": {"remove"}}, http.StatusConflict)
	action(owner, path, path+"/members", url.Values{"username": {"new-member"}, "role": {"admin"}}, http.StatusSeeOther)
	action(member, path, path+"/members", url.Values{"username": {"owner"}, "role": {"remove"}}, http.StatusConflict)

	fakeDevice := func(username string) store.DeviceTokens {
		t.Helper()
		account, _, err := db.Credentials(ctx, username)
		if err != nil {
			t.Fatal(err)
		}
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
		return tokens
	}
	ownerDevice, memberDevice, outsiderDevice := fakeDevice("owner"), fakeDevice("new-member"), fakeDevice("outsider")
	const vault = "70000000-0000-4000-8000-000000000041"
	api := "/api/v1/organizations/" + org + "/vaults"
	slot := api + "/" + vault
	bundle := slot + "/bundle"
	grantPath := slot + "/members/new-member"
	apiCall := func(method, path, access, body, precondition, date string, status int) (string, string) {
		t.Helper()
		req, err := http.NewRequest(method, server.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+access)
		if precondition != "" {
			req.Header.Set(precondition, date)
		}
		response, err := native.Do(req)
		message := checkResponse(t, response, err, status)
		return message, response.Header.Get("ETag")
	}
	get := func(path, token string, status int) string {
		t.Helper()
		body, _ := apiCall("GET", path, token, "", "", "", status)
		return body
	}
	put := func(path, token, body, match, tag string, status int) string {
		t.Helper()
		_, etag := apiCall("PUT", path, token, body, match, tag, status)
		return etag
	}
	vaultPage := func(client *http.Client) string {
		t.Helper()
		response, err := client.Get(server.URL + "/vaults")
		return checkResponse(t, response, err, http.StatusOK)
	}
	const personal = "70000000-0000-4000-8000-000000000042"
	put("/api/v1/vaults/"+personal+"/bundle", ownerDevice.Access,
		`{"format":1,"header":[{"t":"`+personal+`"},{"t":"Private laptop vault"}],"body":"opaque personal body"}`,
		"If-None-Match", "*", http.StatusNoContent)
	if page := vaultPage(owner); !strings.Contains(page, "Private laptop vault") || strings.Contains(page, "opaque personal body") {
		t.Fatal("personal inventory did not show only vault metadata")
	}
	personalURL := "/vaults/" + personal
	action(owner, personalURL+"/devices", personalURL+"/label", url.Values{"label": {"Laptop daily"}}, http.StatusSeeOther)
	if page := vaultPage(owner); !strings.Contains(page, "Laptop daily") {
		t.Fatal("personal portal label did not appear in inventory")
	}
	action(outsider, "/account", personalURL+"/label", url.Values{"label": {"Foreign label"}}, http.StatusNotFound)
	action(owner, personalURL+"/devices", personalURL+"/label", url.Values{"label": {""}}, http.StatusSeeOther)
	if page := vaultPage(owner); !strings.Contains(page, "Private laptop vault") {
		t.Fatal("clearing the portal label did not restore the uploaded name")
	}
	put(bundle, outsiderDevice.Access, "outsider", "If-None-Match", "*", http.StatusNotFound)
	initialBundle := `{"format":1,"header":[{"t":"` + vault + `"},{"t":"Staging <Lab>"}],"body":"opaque shared body"}`
	etag := put(bundle, ownerDevice.Access, initialBundle, "If-None-Match", "*", http.StatusNoContent)
	apiCall("GET", bundle, outsiderDevice.Access, "", "If-None-Match", "*", http.StatusNotFound)
	if body, tag := apiCall("GET", bundle, ownerDevice.Access, "", "If-None-Match", "W/"+etag, http.StatusNotModified); body != "" || tag != etag {
		t.Fatal("shared conditional download lost the revision or returned data")
	}
	t.Run("readers share the organization lock", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		conn, err := pgx.Connect(ctx, databaseURL)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close(t.Context())
		tx, err := conn.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(t.Context())
		if _, err := tx.Exec(ctx, "SELECT id FROM organizations WHERE id=$1 FOR SHARE", org); err != nil {
			t.Fatal(err)
		}
		result, err := db.ReadSharedVault(ctx, ownerDevice.Access, org, vault, []string{etag})
		if err != nil || result.Bytes != nil || result.ETag != etag {
			t.Fatalf("cached read should return only metadata: %v", err)
		}
	})
	if page := vaultPage(owner); !strings.Contains(page, "Staging &lt;Lab&gt;") || !strings.Contains(page, "Last upload") ||
		strings.Contains(page, "opaque shared body") {
		t.Fatal("owner portal did not show safe vault metadata")
	}
	for _, browser := range []*http.Client{member, outsider} {
		if page := vaultPage(browser); strings.Contains(page, vault) || strings.Contains(page, personal) {
			t.Fatal("portal listed a vault the account cannot access")
		}
	}
	// Use the same UUID in a different organization to check tenant
	// scope independently of whether the client normally picks random IDs.
	_, outsidePath := form(outsider, "/organizations", url.Values{"name": {"Outside Team"}}, http.StatusSeeOther)
	outsideOrg := strings.TrimPrefix(outsidePath, "/organizations/")
	outsideBundle := "/api/v1/organizations/" + outsideOrg + "/vaults/" + vault + "/bundle"
	outsideData := `{"format":1,"header":[{"t":"` + vault + `"},{"t":"Outside team vault"}],"body":"other tenant"}`
	put(outsideBundle, outsiderDevice.Access, outsideData, "If-None-Match", "*", http.StatusNoContent)
	get(outsideBundle, ownerDevice.Access, http.StatusNotFound)
	if got := get(outsideBundle, outsiderDevice.Access, http.StatusOK); got != outsideData {
		t.Fatal("the other organization could not read its own vault")
	}
	if page := vaultPage(outsider); !strings.Contains(page, "Outside team vault") ||
		strings.Contains(page, "Staging") || strings.Contains(page, personal) {
		t.Fatal("portal mixed the two organizations' vault metadata")
	}
	if strings.Contains(vaultPage(owner), "Outside team vault") {
		t.Fatal("owner can see the other organization's vault metadata")
	}
	put(bundle, ownerDevice.Access, "duplicate", "If-None-Match", "*", http.StatusPreconditionFailed)
	put(bundle, memberDevice.Access, "takeover", "If-None-Match", "*", http.StatusNotFound)
	if got := get(api, memberDevice.Access, http.StatusOK); strings.TrimSpace(got) != "[]" {
		t.Fatal("organization admin gained automatic vault access")
	}
	get(bundle, memberDevice.Access, http.StatusNotFound)
	get(api, outsiderDevice.Access, http.StatusNotFound)

	// The server routes an opaque per-recipient envelope. It never returns
	// it to other accounts, including the owner who created it.
	wrapped := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xfb}, 86))
	grant := func(role string) string {
		return `{"role":` + strconv.Quote(role) + `,"wrapped_key":` + strconv.Quote(wrapped) + `}`
	}
	put(grantPath, ownerDevice.Access, `{"role":"viewer","wrapped_key":"plain"}`, "", "", http.StatusBadRequest)
	put(grantPath, ownerDevice.Access, grant("viewer"), "", "", http.StatusNoContent)
	var shares []store.SharedVault
	if err := json.Unmarshal([]byte(get(api, memberDevice.Access, http.StatusOK)), &shares); err != nil ||
		len(shares) != 1 || shares[0].Role != "viewer" || shares[0].WrappedKey == nil || *shares[0].WrappedKey != wrapped {
		t.Fatal("recipient did not receive the correct wrapped key and role")
	}
	if got := get(slot+"/members", ownerDevice.Access, http.StatusOK); !strings.Contains(got, `"username":"new-member","role":"viewer"`) || strings.Contains(got, wrapped) {
		t.Fatal("owner did not receive the grant list without key envelopes")
	}
	get(slot+"/members", memberDevice.Access, http.StatusForbidden)
	if strings.Contains(get(api, ownerDevice.Access, http.StatusOK), wrapped) {
		t.Fatal("owner sees a different account's key envelope")
	}
	if page := vaultPage(member); !strings.Contains(page, vault) || !strings.Contains(page, "viewer") || strings.Contains(page, wrapped) {
		t.Fatal("portal did not show the viewer's vault metadata safely")
	}
	if get(bundle, memberDevice.Access, http.StatusOK) != initialBundle {
		t.Fatal("shared bundle was not preserved")
	}
	put(bundle, memberDevice.Access, "viewer changes", "If-Match", etag, http.StatusForbidden)
	apiCall("POST", slot+"/applied", memberDevice.Access, "", "If-Match", etag, http.StatusNoContent)
	statusURL := "/vaults/organizations/" + org + "/" + vault + "/devices"
	res, err = member.Get(server.URL + statusURL)
	if page := checkResponse(t, res, err, http.StatusOK); !strings.Contains(page, "Up to date") {
		t.Fatal("viewer's receipt was not visible to the viewer")
	}
	res, err = owner.Get(server.URL + statusURL)
	if page := checkResponse(t, res, err, http.StatusOK); strings.Contains(page, "Up to date") ||
		!strings.Contains(page, "Revoke access for new-member") || strings.Contains(page, wrapped) {
		t.Fatal("vault owner view did not show grants and only own device receipts")
	}
	managePath := strings.TrimSuffix(statusURL, "/devices")
	action(member, statusURL, managePath+"/label", url.Values{"label": {"Edited by viewer"}}, http.StatusNotFound)
	action(member, statusURL, managePath+"/revoke", url.Values{"username": {"new-member"}}, http.StatusNotFound)
	action(owner, statusURL, managePath+"/label", url.Values{"label": {"Production vault"}}, http.StatusSeeOther)
	if page := vaultPage(member); !strings.Contains(page, "Production vault") {
		t.Fatal("shared portal label did not reach authorized viewers")
	}

	put(grantPath, memberDevice.Access, grant("editor"), "", "", http.StatusForbidden)
	put(grantPath, ownerDevice.Access, grant("editor"), "", "", http.StatusNoContent)
	newTag := put(bundle, memberDevice.Access, "editor changes", "If-Match", etag, http.StatusNoContent)
	put(bundle, ownerDevice.Access, "stale", "If-Match", etag, http.StatusPreconditionFailed)
	rotationPath := slot + "/rotation"
	proof := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{8}, 64))
	replacement := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 86))
	state := func(token string) store.VaultRotationState {
		t.Helper()
		var state store.VaultRotationState
		if err := json.Unmarshal([]byte(get(rotationPath, token, http.StatusOK)), &state); err != nil {
			t.Fatal(err)
		}
		return state
	}
	payload := func(rotation store.VaultRotation, bundle string) string {
		t.Helper()
		metadata, err := json.Marshal(rotation)
		if err != nil {
			t.Fatal(err)
		}
		return string(binary.BigEndian.AppendUint32(nil, uint32(len(metadata)))) + string(metadata) + bundle
	}

	// Retain a second user through the first rotation.
	existingToken := issue("outsider")
	form(outsider, "/organizations/join", url.Values{"token": {existingToken}}, http.StatusSeeOther)
	get(bundle, outsiderDevice.Access, http.StatusNotFound)
	put(slot+"/members/outsider", ownerDevice.Access, grant("viewer"), "", "", http.StatusNoContent)
	get(rotationPath, memberDevice.Access, http.StatusForbidden)
	apiCall("DELETE", grantPath, ownerDevice.Access, "", "", "", http.StatusConflict)

	ownerAccount, _, err := db.Credentials(ctx, "owner")
	if err != nil {
		t.Fatal(err)
	}
	history, err := db.SharedVaultHistory(ctx, ownerAccount.ID, org, vault)
	if err != nil || len(history.Snapshots) != 1 || !history.Snapshots[0].CanRestore {
		t.Fatalf("expected a same-key snapshot after the editor's upload: %+v, %v", history, err)
	}
	oldSnapshot := history.Snapshots[0].ID
	historyPath := vaultHistoryPath(org, vault)
	res, err = member.Get(server.URL + historyPath)
	checkResponse(t, res, err, http.StatusNotFound)
	get(slot+"/restore", memberDevice.Access, http.StatusForbidden)
	get(slot+"/restore", ownerDevice.Access, http.StatusNotFound)
	if err := db.RequestSharedVaultRestore(ctx, ownerAccount.ID, org, vault, oldSnapshot, newTag, history.ACLVersion-1); err != store.ErrVaultRevision {
		t.Fatalf("stale grant revision was accepted: %v", err)
	}
	restorePath := historyPath + "/" + strconv.FormatInt(oldSnapshot, 10) + "/restore"
	_, location := form(owner, restorePath, url.Values{"revision": {newTag}, "acl_version": {strconv.FormatInt(history.ACLVersion, 10)}}, http.StatusSeeOther)
	if location != historyPath+"?saved=requested" {
		t.Fatalf("shared restore was not requested: %s", location)
	}
	put(bundle, memberDevice.Access, "paused while reviewing", "If-Match", newTag, http.StatusLocked)
	get(slot+"/restore", memberDevice.Access, http.StatusForbidden)
	if get(slot+"/restore", ownerDevice.Access, http.StatusOK) != initialBundle {
		t.Fatal("owner did not receive the selected snapshot")
	}

	current := state(ownerDevice.Access)
	revoke := store.VaultRotation{
		KeyEpoch: current.KeyEpoch, ACLVersion: current.ACLVersion,
		Revoke: "new-member", OwnerKey: replacement,
	}
	put(rotationPath, ownerDevice.Access, payload(revoke, "rotated bundle"), "If-Match", etag, http.StatusPreconditionFailed)
	put(rotationPath, ownerDevice.Access, payload(revoke, "rotated bundle"), "If-Match", newTag, http.StatusConflict)
	get(bundle, memberDevice.Access, http.StatusOK)
	revoke.Grants = map[string]store.RotatedVaultGrant{"outsider": {WrappedKey: replacement, RecipientProof: proof}}
	put(rotationPath, memberDevice.Access, payload(revoke, "rotated bundle"), "If-Match", newTag, http.StatusForbidden)
	rotatedTag := put(rotationPath, ownerDevice.Access, payload(revoke, "rotated bundle"), "If-Match", newTag, http.StatusNoContent)
	get(slot+"/restore", ownerDevice.Access, http.StatusNotFound)
	history, err = db.SharedVaultHistory(ctx, ownerAccount.ID, org, vault)
	if err != nil || history.Pending != "" || len(history.Snapshots) != 2 || history.Snapshots[0].CanRestore {
		t.Fatalf("rotation did not invalidate the request and retain older-key snapshots: %+v, %v", history, err)
	}
	if err := db.RequestSharedVaultRestore(ctx, ownerAccount.ID, org, vault, oldSnapshot, rotatedTag, history.ACLVersion); err != store.ErrVaultSnapshotKey {
		t.Fatalf("previous-key snapshot was accepted: %v", err)
	}
	get(bundle, memberDevice.Access, http.StatusNotFound)
	if strings.Contains(vaultPage(member), vault) {
		t.Fatal("revoked user can still see the vault from the portal")
	}
	apiCall("POST", slot+"/applied", memberDevice.Access, "", "If-Match", rotatedTag, http.StatusNotFound)
	res, err = member.Get(server.URL + statusURL)
	checkResponse(t, res, err, http.StatusNotFound)

	put(bundle, memberDevice.Access, "revoked change", "If-Match", rotatedTag, http.StatusNotFound)
	put(bundle, ownerDevice.Access, "old key write", "If-Match", rotatedTag, http.StatusPreconditionFailed)
	if got := get(bundle, outsiderDevice.Access, http.StatusOK); got != "rotated bundle" {
		t.Fatal("retained member did not receive the new bundle")
	}
	if err := json.Unmarshal([]byte(get(api, outsiderDevice.Access, http.StatusOK)), &shares); err != nil ||
		len(shares) != 1 || shares[0].KeyEpoch != 1 || shares[0].WrappedKey == nil || *shares[0].WrappedKey != replacement {
		t.Fatal("retained member did not receive the replacement vault key")
	}

	// A web-portal membership removal revokes immediately and halts uploads
	// until the owner rotates. Old clients cannot bypass either protection.
	put(grantPath, ownerDevice.Access, `{"role":"viewer","key_epoch":1,"wrapped_key":`+strconv.Quote(replacement)+`}`, "", "", http.StatusNoContent)
	stale := state(ownerDevice.Access)
	action(owner, path, path+"/members", url.Values{"username": {"new-member"}, "role": {"remove"}}, http.StatusSeeOther)
	get(bundle, memberDevice.Access, http.StatusNotFound)
	put(bundle, ownerDevice.Access, "queued edit", "If-Match", rotatedTag, http.StatusConflict)
	next := state(ownerDevice.Access)
	if !next.RotationRequired {
		t.Fatal("affected vault is not awaiting rotation")
	}
	if !strings.Contains(vaultPage(owner), "Uploads paused") {
		t.Fatal("portal did not show that uploads are paused")
	}
	finish := store.VaultRotation{
		KeyEpoch: next.KeyEpoch, ACLVersion: stale.ACLVersion, Complete: true, OwnerKey: wrapped, Grants: revoke.Grants,
	}
	put(rotationPath, ownerDevice.Access, payload(finish, "second rotated bundle"), "If-Match", rotatedTag, http.StatusConflict)
	finish.ACLVersion = next.ACLVersion
	put(rotationPath, ownerDevice.Access, payload(finish, "second rotated bundle"), "If-Match", rotatedTag, http.StatusNoContent)
	next = state(ownerDevice.Access)
	if next.RotationRequired {
		t.Fatal("uploads remained paused after completing rotation")
	}
	if strings.Contains(vaultPage(owner), "Uploads paused") {
		t.Fatal("portal still showed uploads paused after rotation")
	}

	put(slot+"/members/outsider", ownerDevice.Access, `{"role":"owner","key_epoch":2,"wrapped_key":`+strconv.Quote(replacement)+`}`,
		"", "", http.StatusNoContent)
	get(bundle, ownerDevice.Access, http.StatusNotFound)
	get(rotationPath, ownerDevice.Access, http.StatusNotFound)
	if !strings.Contains(get(api, outsiderDevice.Access, http.StatusOK), replacement) {
		t.Fatal("new owner did not receive wrapped key")
	}
	next = state(outsiderDevice.Access)
	put(bundle, outsiderDevice.Access, "new owner queued edit", "If-Match", next.Revision, http.StatusConflict)
	transfer := store.VaultRotation{KeyEpoch: next.KeyEpoch, ACLVersion: next.ACLVersion, Complete: true, OwnerKey: wrapped}
	put(rotationPath, outsiderDevice.Access, payload(transfer, "transfer bundle"), "If-Match", next.Revision, http.StatusNoContent)

	action(owner, path, path+"/members", url.Values{"username": {"outsider"}, "role": {"remove"}}, http.StatusConflict)

	res, err = owner.Get(server.URL + path + "/audit")
	audit := checkResponse(t, res, err, http.StatusOK)
	for _, label := range []string{"Organization created", "Invitation issued", "Member joined",
		"Member role changed", "Member removed", "Vault created", "Vault access saved",
		"Vault access revoked", "Vault ownership transferred", "Vault key rotated", vault} {
		if !strings.Contains(audit, label) {
			t.Errorf("audit did not show %q", label)
		}
	}
	for _, secret := range []string{existingToken, invite, wrapped, replacement, "rotated bundle", ownerDevice.Access} {
		if strings.Contains(audit, secret) {
			t.Fatal("audit exposed sensitive material")
		}
	}
	if count := strings.Count(audit, "Vault key rotated"); count != 3 {
		t.Fatalf("audit recorded %d completed rotations, want 3", count)
	}
	res, err = outsider.Get(server.URL + path + "/audit")
	checkResponse(t, res, err, http.StatusForbidden)

	// A shared-vault owner can revoke a grant from the portal even if the
	// departing recipient is the organization owner.
	next = state(outsiderDevice.Access)
	put(slot+"/members/owner", outsiderDevice.Access,
		fmt.Sprintf(`{"role":"viewer","key_epoch":%d,"wrapped_key":%q}`, next.KeyEpoch, wrapped), "", "", http.StatusNoContent)
	get(bundle, ownerDevice.Access, http.StatusOK)
	policy := func(refresh string) store.DeviceVaultPolicy {
		t.Helper()
		var policy store.DeviceVaultPolicy
		if err := json.Unmarshal([]byte(get("/api/v1/device-vault-policy", refresh, http.StatusOK)), &policy); err != nil {
			t.Fatal(err)
		}
		return policy
	}
	grantID := func() string {
		t.Helper()
		var vaults []store.SharedVault
		if err := json.Unmarshal([]byte(get(api, ownerDevice.Access, http.StatusOK)), &vaults); err != nil ||
			len(vaults) != 1 || vaults[0].GrantID == nil {
			t.Fatalf("missing managed grant generation: %v", err)
		}
		return *vaults[0].GrantID
	}
	firstGrant := grantID()
	get("/api/v1/device-vault-policy", ownerDevice.Access, http.StatusUnauthorized)
	action(outsider, statusURL, managePath+"/revoke", url.Values{"username": {"owner"}}, http.StatusSeeOther)
	get(bundle, ownerDevice.Access, http.StatusNotFound)
	next = state(outsiderDevice.Access)
	if !next.RotationRequired {
		t.Fatal("portal revocation did not require key rotation")
	}
	put(bundle, outsiderDevice.Access, "old key", "If-Match", next.Revision, http.StatusConflict)
	complete := store.VaultRotation{KeyEpoch: next.KeyEpoch, ACLVersion: next.ACLVersion, Complete: true, OwnerKey: wrapped}
	put(rotationPath, outsiderDevice.Access, payload(complete, "portal rotated bundle"), "If-Match", next.Revision, http.StatusNoContent)
	get(bundle, ownerDevice.Access, http.StatusNotFound)

	if current := policy(ownerDevice.Refresh); current.State != "active" || len(current.Removals) != 0 {
		t.Fatalf("ordinary revocation queued a managed removal: %+v", current)
	}
	next = state(outsiderDevice.Access)
	put(slot+"/members/owner", outsiderDevice.Access,
		fmt.Sprintf(`{"role":"viewer","key_epoch":%d,"wrapped_key":%q}`, next.KeyEpoch, wrapped), "", "", http.StatusNoContent)
	latestGrant := grantID()
	if latestGrant == firstGrant {
		t.Fatal("regrant reused the previous grant generation")
	}
	action(outsider, statusURL, managePath+"/revoke", url.Values{
		"username": {"owner"}, "remove_copy": {"yes"},
	}, http.StatusSeeOther)
	got := policy(ownerDevice.Refresh)
	if got.Username != "owner" || got.DeviceID != ownerDevice.DeviceID || len(got.Removals) != 1 ||
		got.Removals[0] != (store.ManagedVaultRemoval{OrganizationID: org, VaultID: vault, GrantID: latestGrant}) {
		t.Fatalf("wrong managed removal: %+v", got)
	}
	if got := policy(outsiderDevice.Refresh); len(got.Removals) != 0 {
		t.Fatal("managed removal leaked to another account")
	}
	next = state(outsiderDevice.Access)
	complete = store.VaultRotation{KeyEpoch: next.KeyEpoch, ACLVersion: next.ACLVersion, Complete: true, OwnerKey: wrapped}
	put(rotationPath, outsiderDevice.Access, payload(complete, "managed rotated bundle"), "If-Match", next.Revision, http.StatusNoContent)
	next = state(outsiderDevice.Access)
	put(slot+"/members/owner", outsiderDevice.Access,
		fmt.Sprintf(`{"role":"viewer","key_epoch":%d,"wrapped_key":%q}`, next.KeyEpoch, wrapped), "", "", http.StatusNoContent)
	if got := policy(ownerDevice.Refresh); len(got.Removals) != 0 {
		t.Fatal("regrant left an obsolete managed removal queued")
	}

	// Organization removal is scoped. The original account can still use
	// other organizations and its personal sync identity.
	response, err := native.Get(server.URL + "/healthz")
	checkResponse(t, response, err, http.StatusNoContent)
	request, err := http.NewRequest("GET", server.URL+"/api/v1/me", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+memberDevice.Access)
	response, err = native.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != 200 || !bytes.Contains(body, []byte("new-member")) {
		t.Fatal("organization removal removed the account itself")
	}
}
