package backup

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"time"

	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

var archiveName = regexp.MustCompile(`^reacher-sync-[0-9]{8}T[0-9]{6}\.[0-9]{9}Z-[0-9]{19}\.dump$`)
var partialName = regexp.MustCompile(`^\.reacher-sync-[0-9]+\.part$`)

func Run(ctx context.Context, db *store.Store, directory string) error {
	for _, tool := range []string{"pg_dump", "pg_restore"} {
		if _, err := exec.LookPath(tool); err != nil {
			return fmt.Errorf("%s must be installed in the backup worker", tool)
		}
	}
	if err := os.MkdirAll(directory, 0700); err != nil {
		return fmt.Errorf("open backup directory: %w", err)
	}
	probe, err := os.CreateTemp(directory, ".reacher-sync-*.part")
	if err != nil {
		return fmt.Errorf("backup directory is not writable: %w", err)
	}
	_ = probe.Close()
	_ = os.Remove(probe.Name())

	return db.WithBackupWorker(ctx, func(ctx context.Context) error {
		if err := db.ForfeitInterruptedBackups(ctx); err != nil {
			return err
		}
		entries, err := os.ReadDir(directory)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if entry.Type().IsRegular() && partialName.MatchString(entry.Name()) {
				if err := os.Remove(filepath.Join(directory, entry.Name())); err != nil {
					return err
				}
			}
		}
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			id, err := db.ClaimBackup(ctx)
			if err != nil {
				return err
			}
			if id != 0 {
				if err := runJob(ctx, db, directory, id); err != nil {
					return err
				}
			}
			select {
			case <-ctx.Done():
				return nil
			case <-ticker.C:
			}
		}
	})
}

func runJob(ctx context.Context, db *store.Store, directory string, id int64) error {
	dumpContext, cancel := context.WithTimeout(ctx, 2*time.Hour)
	name, size, failure := dump(dumpContext, directory, id)
	cancel()
	if ctx.Err() != nil {
		return nil
	}
	detail := ""
	if failure != nil {
		detail = failure.Error()
	}
	if err := db.FinishBackup(ctx, id, name, size, detail); err != nil {
		return err
	}
	if failure != nil {
		slog.Warn("Backup failed", "run", id, "stage", detail)
	} else if err := prune(ctx, db, directory); err != nil {
		slog.Warn("Backup succeeded; retention cleanup failed", "run", id)
	}
	return db.TrimBackupHistory(ctx)
}

func dump(ctx context.Context, directory string, id int64) (string, int64, error) {
	file, err := os.CreateTemp(directory, ".reacher-sync-*.part")
	if err != nil {
		return "", 0, errors.New("Could not create a temporary archive in the backup directory.")
	}
	defer file.Close()
	defer os.Remove(file.Name())

	cmd := exec.CommandContext(ctx, "pg_dump", "--no-password", "--format=custom", "--no-privileges")
	cmd.Stdout = file
	if err := cmd.Run(); err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return "", 0, errors.New("Database dump timed out.")
		}
		return "", 0, errors.New("PostgreSQL dump failed. Check database access and disk space.")
	}
	if err := file.Sync(); err != nil {
		return "", 0, errors.New("Could not flush the archive to disk.")
	}
	info, err := file.Stat()
	if err != nil || info.Size() == 0 {
		return "", 0, errors.New("The archive is empty or could not be read.")
	}
	if err := file.Close(); err != nil {
		return "", 0, errors.New("Could not close the archive.")
	}
	check := exec.CommandContext(ctx, "pg_restore", "--list", file.Name())
	check.Stdout = io.Discard
	if err := check.Run(); err != nil {
		return "", 0, errors.New("The archive did not pass the PostgreSQL catalog check.")
	}
	if ctx.Err() != nil {
		return "", 0, errors.New("The backup was interrupted.")
	}
	filename := fmt.Sprintf("reacher-sync-%s-%019d.dump", time.Now().UTC().Format("20060102T150405.000000000Z"), id)
	if err := os.Rename(file.Name(), filepath.Join(directory, filename)); err != nil {
		return "", 0, errors.New("Could not publish the verified archive.")
	}
	return filename, info.Size(), nil
}

func prune(ctx context.Context, db *store.Store, directory string) error {
	files, err := db.BackupFilesToPrune(ctx)
	if err != nil {
		return err
	}
	for _, name := range files {
		if !archiveName.MatchString(name) {
			return errors.New("invalid archive filename in backup history")
		}
		if err := os.Remove(filepath.Join(directory, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := db.MarkBackupPruned(ctx, name); err != nil {
			return err
		}
	}
	return nil
}
