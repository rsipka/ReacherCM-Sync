package portal

import (
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

func TestAdminBackups(t *testing.T) {
	db, databaseURL := testStore(t)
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
	directory := t.TempDir()
	handler, err := NewWithSettings(ctx, db, origin, DefaultVaultMaxBytes, SettingsDefaults{
		Registration: "invite", BackupRoot: directory,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(handler)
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
	filename := fmt.Sprintf("reacher-sync-20261127T000000.000000000Z-%019d.dump", job)
	archive := []byte("PGDMP test archive")
	archivePath := filepath.Join(directory, filename)
	if err := os.WriteFile(archivePath, archive, 0600); err != nil {
		t.Fatal(err)
	}
	downloadPath := fmt.Sprintf("%s/%d/download", backupsPath, job)
	get(admin, downloadPath, http.StatusNotFound) // The run is still in progress.
	if err := db.FinishBackup(ctx, job, filename, int64(len(archive)), ""); err != nil {
		t.Fatal(err)
	}
	body = get(admin, backupsPath, http.StatusOK)
	if !strings.Contains(body, "Succeeded") || !strings.Contains(body, filename) || !strings.Contains(body, downloadPath) {
		t.Fatal("backup results are missing from the portal")
	}
	conn, err := pgx.Connect(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(ctx) })
	if _, err := conn.Exec(ctx, `INSERT INTO backup_runs (trigger,status)
        SELECT 'manual','failed' FROM generate_series(1,20)`); err != nil {
		t.Fatal(err)
	}
	if body := get(admin, backupsPath, http.StatusOK); !strings.Contains(body, downloadPath) {
		t.Fatal("newer failures hid the retained backup's download link")
	}

	get(browser(), downloadPath, http.StatusSeeOther)
	get(member, downloadPath, http.StatusForbidden)
	get(admin, backupsPath+"/invalid/download", http.StatusNotFound)
	if got := get(admin, downloadPath, http.StatusOK); got != string(archive) {
		t.Fatalf("downloaded an unexpected archive: %q", got)
	}
	req, err := http.NewRequest(http.MethodGet, server.URL+downloadPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Range", "bytes=0-4")
	res, err := admin.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	data, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusPartialContent || string(data) != "PGDMP" ||
		res.Header.Get("Content-Disposition") != fmt.Sprintf("attachment; filename=%q", filename) ||
		res.Header.Get("Content-Type") != "application/octet-stream" ||
		res.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("unexpected download response: %d, %v, %q", res.StatusCode, res.Header, data)
	}
	if err := os.Remove(archivePath); err != nil {
		t.Fatal(err)
	}
	get(admin, downloadPath, http.StatusNotFound)
	target := filepath.Join(t.TempDir(), "other-file")
	if err := os.WriteFile(target, archive, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, archivePath); err != nil {
		t.Fatal(err)
	}
	get(admin, downloadPath, http.StatusNotFound)
	if err := os.Remove(archivePath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(archivePath, archive, 0600); err != nil {
		t.Fatal(err)
	}
	if err := db.MarkBackupPruned(ctx, filename); err != nil {
		t.Fatal(err)
	}
	get(admin, downloadPath, http.StatusNotFound)
	if strings.Contains(get(admin, backupsPath, http.StatusOK), downloadPath) {
		t.Fatal("pruned backup shows a download link")
	}
	var lost int64
	if err := conn.QueryRow(ctx, `INSERT INTO backup_runs (trigger) VALUES ('manual') RETURNING id`).Scan(&lost); err != nil {
		t.Fatal(err)
	}
	lostName := fmt.Sprintf("reacher-sync-20261128T000000.000000000Z-%019d.dump", lost)
	if err := db.FinishBackup(ctx, lost, lostName, 10, ""); err != nil {
		t.Fatal(err)
	}
	if err := db.MarkBackupMissing(ctx, lostName); err != nil {
		t.Fatal(err)
	}
	if body := get(admin, backupsPath, http.StatusOK); !strings.Contains(body, ">Missing<") ||
		!strings.Contains(body, store.BackupArchiveMissing) || strings.Contains(body, fmt.Sprintf("%s/%d/download", backupsPath, lost)) {
		t.Fatal("a missing archive is not shown as missing")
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
