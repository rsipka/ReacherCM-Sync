package portal

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/rsipka/ReacherCM-Sync/internal/backup"
	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

const backupsPath = "/admin/settings/backups"

type backupsPage struct {
	Schedule        store.BackupSchedule
	Online          bool
	RunTime         string
	Runs            []store.BackupRun
	DownloadEnabled bool
}

func (p *Portal) adminBackups(w http.ResponseWriter, r *http.Request, account store.Account) {
	var message string
	switch r.URL.Query().Get("saved") {
	case "schedule":
		message = "Backup schedule saved."
	case "queued":
		message = "Backup requested."
	}
	p.renderBackups(w, r, account, http.StatusOK, message, "")
}

func (p *Portal) renderBackups(w http.ResponseWriter, r *http.Request, account store.Account, status int, message, issue string) {
	schedule, err := p.store.BackupSchedule(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	runs, err := p.store.BackupRuns(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	p.render(w, r, status, page{
		Title: "Settings", View: "admin-settings", SettingsSection: "backups", Session: account.Username, Message: message, Error: issue,
		Backups: &backupsPage{
			Schedule: schedule, Online: schedule.WorkerSeen != nil && time.Since(*schedule.WorkerSeen) < 45*time.Second,
			RunTime: fmt.Sprintf("%02d:%02d", schedule.MinuteUTC/60, schedule.MinuteUTC%60), Runs: runs,
			DownloadEnabled: p.settings.defaults.BackupRoot != "",
		},
	})
}

func (p *Portal) downloadBackup(w http.ResponseWriter, r *http.Request, _ store.Account) {
	directory := p.settings.defaults.BackupRoot
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if directory == "" || err != nil || id <= 0 {
		http.NotFound(w, r)
		return
	}
	filename, size, err := p.store.RetainedBackup(r.Context(), id)
	if errors.Is(err, pgx.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		fail(w, err)
		return
	}
	if !backup.ValidArchiveName(filename) {
		http.NotFound(w, r)
		return
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		backupOpenError(w, r, err)
		return
	}
	defer root.Close()
	info, err := root.Lstat(filename)
	if err != nil {
		backupOpenError(w, r, err)
		return
	}
	if !info.Mode().IsRegular() {
		http.NotFound(w, r)
		return
	}
	file, err := root.Open(filename)
	if err != nil {
		backupOpenError(w, r, err)
		return
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		fail(w, err)
		return
	}
	if !os.SameFile(info, opened) || !opened.Mode().IsRegular() || opened.Size() != size {
		http.NotFound(w, r)
		return
	}

	// Allow archive transfers to outlast the server's deadline for portal pages.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(30 * time.Minute))
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	http.ServeContent(w, r, filename, opened.ModTime(), file)
}

func backupOpenError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, os.ErrNotExist) {
		http.NotFound(w, r)
		return
	}
	fail(w, err)
}

func (p *Portal) saveBackupSchedule(w http.ResponseWriter, r *http.Request, account store.Account) {
	hash, ok := p.confirmCurrentPassword(w, r, account, func() {
		p.renderBackups(w, r, account, http.StatusForbidden, "", "Enter your current password to save the backup schedule.")
	})
	if !ok {
		return
	}
	revision, revisionErr := strconv.ParseInt(r.PostForm.Get("revision"), 10, 64)
	minute, timeErr := time.Parse("15:04", r.PostForm.Get("time_utc"))
	keep, keepErr := strconv.Atoi(r.PostForm.Get("keep"))
	if revisionErr != nil || timeErr != nil || keepErr != nil || keep < 1 || keep > 90 {
		p.renderBackups(w, r, account, http.StatusBadRequest, "", "Enter a valid time in UTC and keep between 1 and 90 backups.")
		return
	}
	schedule := store.BackupSchedule{
		Enabled: r.PostForm.Get("enabled") == "on", MinuteUTC: minute.Hour()*60 + minute.Minute(),
		Keep: keep, Revision: revision,
	}
	err := p.store.SaveBackupSchedule(r.Context(), account.ID, hash, schedule)
	if errors.Is(err, store.ErrSettingsChanged) {
		p.renderBackups(w, r, account, http.StatusConflict, "", "The backup schedule changed. Review the current values and try again.")
		return
	}
	if backupActionSucceeded(w, r, err) {
		redirect(w, r, backupsPath+"?saved=schedule")
	}
}

func (p *Portal) runBackupNow(w http.ResponseWriter, r *http.Request, account store.Account) {
	hash, ok := p.confirmCurrentPassword(w, r, account, func() {
		p.renderBackups(w, r, account, http.StatusForbidden, "", "Enter your current password to request a backup.")
	})
	if ok && backupActionSucceeded(w, r, p.store.RequestBackup(r.Context(), account.ID, hash)) {
		redirect(w, r, backupsPath+"?saved=queued")
	}
}

func backupActionSucceeded(w http.ResponseWriter, r *http.Request, err error) bool {
	switch {
	case err == nil:
		return true
	case errors.Is(err, store.ErrServerAdmin):
		localizedError(w, r, "Server administrator access and current password required.", http.StatusForbidden)
	default:
		fail(w, err)
	}
	return false
}
