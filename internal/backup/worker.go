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
	"strconv"
	"time"

	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

var archiveName = regexp.MustCompile(`^reacher-sync-[0-9]{8}T[0-9]{6}\.[0-9]{9}Z-[0-9]{19}\.dump$`)
var partialName = regexp.MustCompile(`^\.reacher-sync-[0-9]+\.part$`)

func ValidArchiveName(name string) bool {
	return archiveName.MatchString(name)
}

func Run(ctx context.Context, db *store.Store, directory string) error {
	for _, tool := range []string{"pg_dump", "pg_restore"} {
		if _, err := exec.LookPath(tool); err != nil {
			return fmt.Errorf("%s must be installed in the backup worker", tool)
		}
	}
	if err := os.MkdirAll(directory, 0750); err != nil {
		return fmt.Errorf("open backup directory: %w", err)
	}
	probe, err := os.CreateTemp(directory, ".reacher-sync-*.part")
	if err != nil {
		return fmt.Errorf("backup directory is not writable: %w", err)
	}
	_ = probe.Close()
	_ = os.Remove(probe.Name())

	return db.WithBackupWorker(ctx, func(ctx context.Context) error {
		recovered, err := recoverPublishedBackup(ctx, db, directory)
		if err != nil {
			return err
		}
		if err := db.ForfeitInterruptedBackups(ctx); err != nil {
			return err
		}
		if err := checkRetainedArchives(ctx, db, directory); err != nil {
			return err
		}
		entries, err := os.ReadDir(directory)
		if err != nil {
			return err
		}
		// Named volumes can start with default permissions, and older workers
		// created owner-only directories and archives.
		rootInfo, err := os.Stat(directory)
		if err == nil {
			mode := (rootInfo.Mode() &^ 0007) | 0050
			if mode != rootInfo.Mode() {
				err = os.Chmod(directory, mode)
			}
		}
		if err != nil {
			slog.Warn("Could not grant the backup group access to the backup directory")
		}
		for _, entry := range entries {
			if !entry.Type().IsRegular() {
				continue
			}
			path := filepath.Join(directory, entry.Name())
			switch {
			case partialName.MatchString(entry.Name()):
				if err := os.Remove(path); err != nil {
					return err
				}
			case ValidArchiveName(entry.Name()):
				info, err := entry.Info()
				if err == nil && info.Mode().Perm()&0040 == 0 {
					err = os.Chmod(path, info.Mode()|0040)
				}
				if err != nil {
					slog.Warn("Could not grant the backup group read access to an existing archive")
				}
			}
		}
		if recovered {
			if err := prune(ctx, db, directory); err != nil {
				slog.Warn("Backup recovered; retention cleanup failed")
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

// A matching final file was validated before the rename. The staged record
// links it to this run even if the worker stopped before recording success.
func recoverPublishedBackup(ctx context.Context, db *store.Store, directory string) (bool, error) {
	archive, err := db.PendingBackupArchive(ctx)
	if err != nil || archive == nil {
		return false, err
	}
	if !ValidArchiveName(archive.Filename) {
		return false, nil
	}
	info, err := os.Lstat(filepath.Join(directory, archive.Filename))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() || info.Size() != archive.Size || archive.Size <= 0 {
		return false, nil
	}
	// The worker may have stopped between the rename and the directory sync.
	if err := syncDirectory(directory); err != nil {
		return false, err
	}
	err = db.FinishBackup(ctx, archive.ID, archive.Filename, archive.Size, "")
	return err == nil, err
}

func runJob(ctx context.Context, db *store.Store, directory string, id int64) error {
	dumpContext, cancel := context.WithTimeout(ctx, 2*time.Hour)
	major := 0
	if version, err := db.ServerMajorVersion(dumpContext); err == nil {
		major = version
	} else {
		slog.Warn("Could not read the PostgreSQL server version; using client tools from PATH")
	}
	name, size, failure := dump(dumpContext, directory, id, major, func(name string, size int64) error {
		return db.StageBackupArchive(dumpContext, id, name, size)
	})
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

func dump(ctx context.Context, directory string, id int64, major int, stage func(string, int64) error) (string, int64, error) {
	file, err := os.CreateTemp(directory, ".reacher-sync-*.part")
	if err != nil {
		return "", 0, errors.New("Could not create a temporary archive in the backup directory.")
	}
	defer file.Close()
	defer os.Remove(file.Name())

	cmd := exec.CommandContext(ctx, clientTool("pg_dump", major), "--no-password", "--format=custom", "--no-privileges")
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
	check := exec.CommandContext(ctx, clientTool("pg_restore", major), "--list", file.Name())
	check.Stdout = io.Discard
	if err := check.Run(); err != nil {
		return "", 0, errors.New("The archive did not pass the PostgreSQL catalog check.")
	}
	if ctx.Err() != nil {
		return "", 0, errors.New("The backup was interrupted.")
	}
	if err := os.Chmod(file.Name(), 0640); err != nil {
		return "", 0, errors.New("Could not set archive permissions.")
	}
	filename := fmt.Sprintf("reacher-sync-%s-%019d.dump", time.Now().UTC().Format("20060102T150405.000000000Z"), id)
	if err := stage(filename, info.Size()); err != nil {
		return "", 0, errors.New("Could not record the verified archive before publishing it.")
	}
	published := filepath.Join(directory, filename)
	if err := os.Rename(file.Name(), published); err != nil {
		return "", 0, errors.New("Could not publish the verified archive.")
	}
	// The rename is durable only once the directory is synced. Success is
	// recorded, and older archives pruned, only after that.
	if err := syncDirectory(directory); err != nil {
		_ = os.Remove(published)
		return "", 0, errors.New("Could not flush the backup directory to disk.")
	}
	return filename, info.Size(), nil
}

func syncDirectory(directory string) error {
	dir, err := os.Open(directory)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

// checkRetainedArchives marks retained archives that are no longer in the
// directory (lost in a crash, deleted by hand, or on a volume that is not
// mounted) so the history does not offer them for download. The mark is
// reversible: an archive marked missing that is back is retained again.
func checkRetainedArchives(ctx context.Context, db *store.Store, directory string) error {
	archives, err := db.BackupArchivesToCheck(ctx)
	if err != nil {
		return err
	}
	for _, archive := range archives {
		if !ValidArchiveName(archive.Filename) {
			continue
		}
		info, err := os.Lstat(filepath.Join(directory, archive.Filename))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		present := err == nil && info.Mode().IsRegular() && info.Size() == archive.Size
		switch {
		case archive.Missing && present:
			slog.Info("A backup archive marked missing is back in the backup directory", "file", archive.Filename)
			err = db.MarkBackupFound(ctx, archive.Filename)
		case !archive.Missing && !present:
			slog.Warn("A retained backup archive is missing from the backup directory", "file", archive.Filename)
			err = db.MarkBackupMissing(ctx, archive.Filename)
		default:
			continue
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func prune(ctx context.Context, db *store.Store, directory string) error {
	files, err := db.BackupFilesToPrune(ctx)
	if err != nil {
		return err
	}
	for _, name := range files {
		if !ValidArchiveName(name) {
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

// clientRoot holds Debian-style versioned PostgreSQL client tools. The backup
// image ships more than one major so the worker can follow a database upgrade.
var clientRoot = "/usr/lib/postgresql"

// clientTool prefers the client tools of the server's major version and falls
// back to PATH. pg_dump refuses a server newer than itself.
func clientTool(name string, major int) string {
	if major > 0 {
		path := filepath.Join(clientRoot, strconv.Itoa(major), "bin", name)
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0111 != 0 {
			return path
		}
	}
	return name
}
