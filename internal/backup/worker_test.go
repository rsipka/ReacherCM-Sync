package backup

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

func TestRecoverPublishedBackup(t *testing.T) {
	databaseURL := os.Getenv("REACHERSYNC_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set REACHERSYNC_TEST_DATABASE_URL to run the Postgres integration test")
	}
	ctx := t.Context()
	conn, err := pgx.Connect(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	schema := pgx.Identifier{"reacher_backup_" + strings.ToLower(store.NewToken()[:16])}.Sanitize()
	if _, err := conn.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := conn.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Error(err)
		}
	}()
	endpoint, err := url.Parse(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	query := endpoint.Query()
	query.Set("search_path", schema)
	endpoint.RawQuery = query.Encode()
	db, err := store.Open(ctx, endpoint.String())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := conn.Exec(ctx, "SET search_path TO "+schema); err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	archive := []byte("verified synthetic archive")

	for _, published := range []bool{true, false} {
		var id int64
		if err := conn.QueryRow(ctx, `INSERT INTO backup_runs (trigger) VALUES ('manual') RETURNING id`).Scan(&id); err != nil {
			t.Fatal(err)
		}
		filename := fmt.Sprintf("reacher-sync-20261129T000000.000000000Z-%019d.dump", id)
		if err := db.StageBackupArchive(ctx, id, filename, int64(len(archive))); err != nil {
			t.Fatal(err)
		}
		if published {
			if err := os.WriteFile(filepath.Join(directory, filename), archive, 0640); err != nil {
				t.Fatal(err)
			}
		}

		recovered, err := recoverPublishedBackup(ctx, db, directory)
		if err != nil || recovered != published {
			t.Fatalf("published=%t, recovered=%t, err=%v", published, recovered, err)
		}
		if err := db.ForfeitInterruptedBackups(ctx); err != nil {
			t.Fatal(err)
		}
		if published {
			name, size, err := db.RetainedBackup(ctx, id)
			if err != nil || name != filename || size != int64(len(archive)) {
				t.Fatalf("published archive is not retained: name=%q size=%d err=%v", name, size, err)
			}
		} else {
			runs, err := db.BackupRuns(ctx)
			if err != nil || len(runs) == 0 || runs[0].ID != id || runs[0].Status != "failed" || runs[0].Filename != "" {
				t.Fatalf("unpublished archive was not marked failed: %+v, %v", runs, err)
			}
		}
	}
}

func TestCheckRetainedArchives(t *testing.T) {
	databaseURL := os.Getenv("REACHERSYNC_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set REACHERSYNC_TEST_DATABASE_URL to run the Postgres integration test")
	}
	ctx := t.Context()
	conn, err := pgx.Connect(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	schema := pgx.Identifier{"reacher_backup_" + strings.ToLower(store.NewToken()[:16])}.Sanitize()
	if _, err := conn.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := conn.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Error(err)
		}
	}()
	endpoint, err := url.Parse(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	query := endpoint.Query()
	query.Set("search_path", schema)
	endpoint.RawQuery = query.Encode()
	db, err := store.Open(ctx, endpoint.String())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := conn.Exec(ctx, "SET search_path TO "+schema); err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	archive := []byte("verified synthetic archive")

	// Two completed runs; a crash lost the second one's directory entry.
	ids := map[bool]int64{}
	for _, onDisk := range []bool{true, false} {
		var id int64
		if err := conn.QueryRow(ctx, `INSERT INTO backup_runs (trigger) VALUES ('manual') RETURNING id`).Scan(&id); err != nil {
			t.Fatal(err)
		}
		filename := fmt.Sprintf("reacher-sync-20261214T000000.000000000Z-%019d.dump", id)
		if err := db.FinishBackup(ctx, id, filename, int64(len(archive)), ""); err != nil {
			t.Fatal(err)
		}
		if onDisk {
			if err := os.WriteFile(filepath.Join(directory, filename), archive, 0640); err != nil {
				t.Fatal(err)
			}
		}
		ids[onDisk] = id
	}
	if err := checkRetainedArchives(ctx, db, directory); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.RetainedBackup(ctx, ids[true]); err != nil {
		t.Fatalf("archive on disk is no longer retained: %v", err)
	}
	if _, _, err := db.RetainedBackup(ctx, ids[false]); err == nil {
		t.Fatal("missing archive is still offered for download")
	}
	runs, err := db.BackupRuns(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, run := range runs {
		if run.Missing() != (run.ID == ids[false]) {
			t.Fatalf("run %d: missing=%t detail=%q", run.ID, run.Missing(), run.Detail)
		}
	}

	// More than 100 newer runs while the volume is still absent: history
	// trimming keeps the run whose archive is missing.
	if _, err := conn.Exec(ctx, `INSERT INTO backup_runs (trigger,status)
        SELECT 'manual','failed' FROM generate_series(1,120)`); err != nil {
		t.Fatal(err)
	}
	if err := db.TrimBackupHistory(ctx); err != nil {
		t.Fatal(err)
	}
	if runs, err := db.BackupRuns(ctx); err != nil || !slices.ContainsFunc(runs, func(run store.BackupRun) bool {
		return run.ID == ids[false] && run.Missing()
	}) {
		t.Fatalf("an older missing archive is not listed as missing: %v", err)
	}

	// The volume is mounted again: the archive is offered again.
	lost := fmt.Sprintf("reacher-sync-20261214T000000.000000000Z-%019d.dump", ids[false])
	if err := os.WriteFile(filepath.Join(directory, lost), archive, 0640); err != nil {
		t.Fatal(err)
	}
	if err := checkRetainedArchives(ctx, db, directory); err != nil {
		t.Fatal(err)
	}
	if name, _, err := db.RetainedBackup(ctx, ids[false]); err != nil || name != lost {
		t.Fatalf("archive back on disk is not retained again: %q %v", name, err)
	}
	if runs, err := db.BackupRuns(ctx); err != nil || !slices.ContainsFunc(runs, func(run store.BackupRun) bool {
		return run.ID == ids[false] && run.Retained && !run.Missing() && run.Detail == ""
	}) {
		t.Fatalf("archive back on disk still marked missing: %v", err)
	}
}
