package portal

import (
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestAdminBackups(t *testing.T) {
	db, _ := testStore(t)
	ctx := t.Context()
	hash := hashPassword(testPassword)
	token, err := db.IssueGrant(ctx, "setup", "", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.CreateAccount(ctx, "backup-owner", "", hash, "setup", token); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateAccount(ctx, "member", "", hash, "open", ""); err != nil {
		t.Fatal(err)
	}
	origin, _ := url.Parse("http://localhost:8080")
	server := httptest.NewServer(New(db, origin, "invite", DefaultVaultMaxBytes))
	t.Cleanup(server.Close)

	browser := func() *http.Client {
		jar, _ := cookiejar.New(nil)
		return &http.Client{Jar: jar, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}}
	}
	get := func(client *http.Client, path string, status int) string {
		t.Helper()
		response, err := client.Get(server.URL + path)
		return checkResponse(t, response, err, status)
	}
	post := func(client *http.Client, path string, form url.Values, status int) {
		t.Helper()
		response, err := client.PostForm(server.URL+path, form)
		checkResponse(t, response, err, status)
	}
	csrf := func(html string) string {
		t.Helper()
		match := csrfField.FindStringSubmatch(html)
		if len(match) != 2 {
			t.Fatal("missing CSRF token")
		}
		return match[1]
	}

	admin, member := browser(), browser()
	for client, name := range map[*http.Client]string{admin: "backup-owner", member: "member"} {
		post(client, "/sign-in", url.Values{
			"csrf": {csrf(get(client, "/sign-in", http.StatusOK))}, "username": {name}, "password": {testPassword},
		}, http.StatusSeeOther)
		completeTestBrowserMFA(t, db, client, server.URL)
	}
	get(browser(), backupsPath, http.StatusSeeOther)
	get(member, backupsPath, http.StatusForbidden)
	post(member, backupsPath+"/run", nil, http.StatusForbidden)

	body := get(admin, backupsPath, http.StatusOK)
	if !strings.Contains(body, "worker is offline") || strings.Contains(body, "Next scheduled run") {
		t.Fatal("worker status or disabled default is missing")
	}
	form := url.Values{"csrf": {csrf(body)}, "current_password": {testPassword}}
	post(admin, backupsPath+"/run", nil, http.StatusForbidden)
	post(admin, backupsPath+"/run", form, http.StatusSeeOther)
	post(admin, backupsPath+"/run", form, http.StatusSeeOther)
	job, err := db.ClaimBackup(ctx)
	if err != nil || job == 0 {
		t.Fatalf("claiming requested backup: job %d, %v", job, err)
	}
	if id, err := db.ClaimBackup(ctx); err != nil || id != 0 {
		t.Fatalf("duplicate requests queued another job: job %d, %v", id, err)
	}
	if err := db.FinishBackup(ctx, job, "test.dump", 321, ""); err != nil {
		t.Fatal(err)
	}
	body = get(admin, backupsPath, http.StatusOK)
	if !strings.Contains(body, "Succeeded") || !strings.Contains(body, "test.dump") {
		t.Fatal("backup results are missing from the portal")
	}

	form.Set("revision", "0")
	form.Set("enabled", "on")
	form.Set("time_utc", "02:30")
	form.Set("keep", "0")
	post(admin, backupsPath+"/schedule", form, http.StatusBadRequest)
	form.Set("keep", "3")
	post(admin, backupsPath+"/schedule", form, http.StatusSeeOther)
	schedule, err := db.BackupSchedule(ctx)
	if err != nil || !schedule.Enabled || schedule.MinuteUTC != 150 || schedule.Keep != 3 ||
		schedule.NextRun == nil || schedule.NextRun.UTC().Hour() != 2 || schedule.NextRun.UTC().Minute() != 30 {
		t.Fatalf("schedule was not saved: %+v, %v", schedule, err)
	}
	post(admin, backupsPath+"/schedule", form, http.StatusConflict)
	form.Set("revision", "1")
	form.Del("enabled")
	post(admin, backupsPath+"/schedule", form, http.StatusSeeOther)
	schedule, err = db.BackupSchedule(ctx)
	if err != nil || schedule.Enabled || schedule.NextRun != nil {
		t.Fatalf("schedule was not disabled: %+v, %v", schedule, err)
	}
}
