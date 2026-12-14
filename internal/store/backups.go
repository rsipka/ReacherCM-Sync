package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

const backupWorkerLock = 19745032

type BackupSchedule struct {
	Enabled    bool
	MinuteUTC  int
	Keep       int
	Revision   int64
	NextRun    *time.Time
	Requested  bool
	WorkerSeen *time.Time
}

type BackupRun struct {
	ID         int64
	Trigger    string
	Status     string
	StartedAt  time.Time
	FinishedAt *time.Time
	Filename   string
	SizeBytes  int64
	Retained   bool
	Detail     string
}

func (s *Store) BackupSchedule(ctx context.Context) (BackupSchedule, error) {
	var schedule BackupSchedule
	err := s.pool.QueryRow(ctx, `SELECT enabled, minute_utc, keep_count, revision, next_run, requested, worker_seen
		FROM backup_schedule`).Scan(&schedule.Enabled, &schedule.MinuteUTC, &schedule.Keep, &schedule.Revision,
		&schedule.NextRun, &schedule.Requested, &schedule.WorkerSeen)
	return schedule, err
}

func (s *Store) BackupRuns(ctx context.Context) ([]BackupRun, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, trigger, status, started_at, finished_at, COALESCE(filename, ''),
		COALESCE(size_bytes, 0), retained, COALESCE(detail, '')
		FROM backup_runs
        WHERE retained OR (status='succeeded' AND detail IS NOT DISTINCT FROM $1)
           OR id IN (SELECT id FROM backup_runs ORDER BY id DESC LIMIT 20)
        ORDER BY id DESC`, BackupArchiveMissing)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[BackupRun])
}

func (s *Store) RetainedBackup(ctx context.Context, id int64) (filename string, size int64, err error) {
	err = s.pool.QueryRow(ctx, `SELECT filename, size_bytes FROM backup_runs
		WHERE id=$1 AND status='succeeded' AND retained`, id).Scan(&filename, &size)
	return filename, size, err
}

func (s *Store) SaveBackupSchedule(ctx context.Context, actorID int64, hash string, schedule BackupSchedule) error {
	return s.changeBackups(ctx, actorID, hash, func(tx pgx.Tx) error {
		var next *time.Time
		if schedule.Enabled {
			var now time.Time
			if err := tx.QueryRow(ctx, `SELECT now()`).Scan(&now); err != nil {
				return err
			}
			value := nextBackupTime(now, schedule.MinuteUTC)
			next = &value
		}
		result, err := tx.Exec(ctx, `UPDATE backup_schedule SET enabled=$1, minute_utc=$2, keep_count=$3,
			next_run=CASE WHEN enabled AND $1 AND minute_utc=$2 THEN next_run ELSE $4 END, revision=revision+1
			WHERE revision=$5`, schedule.Enabled, schedule.MinuteUTC, schedule.Keep, next, schedule.Revision)
		if err == nil && result.RowsAffected() == 0 {
			return ErrSettingsChanged
		}
		return err
	})
}

func (s *Store) RequestBackup(ctx context.Context, actorID int64, hash string) error {
	return s.changeBackups(ctx, actorID, hash, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE backup_schedule SET requested=true`)
		return err
	})
}

func (s *Store) changeBackups(ctx context.Context, actorID int64, hash string, change func(pgx.Tx) error) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := checkSettingsAdmin(ctx, tx, actorID, hash); err != nil {
			return err
		}
		return change(tx)
	})
}

func nextBackupTime(now time.Time, minuteUTC int) time.Time {
	now = now.UTC()
	next := time.Date(now.Year(), now.Month(), now.Day(), 0, minuteUTC, 0, 0, time.UTC)
	if !next.After(now) {
		next = next.AddDate(0, 0, 1)
	}
	return next
}

func (s *Store) ClaimBackup(ctx context.Context) (int64, error) {
	var id int64
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var requested bool
		var now time.Time
		var next *time.Time
		var minute int
		err := tx.QueryRow(ctx, `SELECT requested, now(), next_run, minute_utc
			FROM backup_schedule FOR UPDATE`).Scan(&requested, &now, &next, &minute)
		if err != nil {
			return err
		}
		due := next != nil && !next.After(now)
		if !requested && !due {
			return nil
		}
		trigger := "scheduled"
		if requested {
			trigger = "manual"
		}
		if due {
			value := nextBackupTime(now, minute)
			next = &value
		}
		if _, err := tx.Exec(ctx, `UPDATE backup_schedule SET requested=false, next_run=$1`, next); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `INSERT INTO backup_runs (trigger) VALUES ($1) RETURNING id`, trigger).Scan(&id)
	})
	return id, err
}

// StageBackupArchive records which validated file the worker is about to publish.
func (s *Store) StageBackupArchive(ctx context.Context, id int64, filename string, size int64) error {
	result, err := s.pool.Exec(ctx, `UPDATE backup_runs SET filename=$2,size_bytes=$3
        WHERE id=$1 AND status='running'`, id, filename, size)
	if err == nil && result.RowsAffected() != 1 {
		return pgx.ErrNoRows
	}
	return err
}

type PendingBackupArchive struct {
	ID       int64
	Filename string
	Size     int64
}

func (s *Store) PendingBackupArchive(ctx context.Context) (*PendingBackupArchive, error) {
	var archive PendingBackupArchive
	err := s.pool.QueryRow(ctx, `SELECT id,filename,size_bytes FROM backup_runs
        WHERE status='running' AND filename IS NOT NULL AND size_bytes IS NOT NULL`).
		Scan(&archive.ID, &archive.Filename, &archive.Size)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return &archive, err
}

func (s *Store) FinishBackup(ctx context.Context, id int64, filename string, size int64, detail string) error {
	_, err := s.pool.Exec(ctx, `UPDATE backup_runs SET
		status=CASE WHEN $2='' THEN 'failed' ELSE 'succeeded' END, finished_at=now(),
		filename=NULLIF($2,''), size_bytes=CASE WHEN $2='' THEN NULL ELSE $3::bigint END, retained=($2<>''), detail=NULLIF($4,'')
		WHERE id=$1 AND status='running'`, id, filename, size, detail)
	return err
}

func (s *Store) ForfeitInterruptedBackups(ctx context.Context) error {
	_, err := s.pool.Exec(ctx, `UPDATE backup_runs SET status='failed', finished_at=now(), filename=NULL, size_bytes=NULL,
        detail='The worker stopped before finishing.'
		WHERE status='running'`)
	return err
}

func (s *Store) BackupFilesToPrune(ctx context.Context) ([]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT filename FROM backup_runs WHERE retained ORDER BY id DESC
		OFFSET (SELECT keep_count FROM backup_schedule)`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

func (s *Store) MarkBackupPruned(ctx context.Context, name string) error {
	_, err := s.pool.Exec(ctx, `UPDATE backup_runs SET retained=false WHERE filename=$1 AND retained`, name)
	return err
}

// BackupArchiveMissing is the detail of a succeeded run whose archive the
// worker did not find in the backup directory when it started.
const BackupArchiveMissing = "The archive was missing from the backup directory when the backup worker started."

// Missing reports a succeeded run whose archive was not found later.
func (r BackupRun) Missing() bool {
	return r.Status == "succeeded" && !r.Retained && r.Detail == BackupArchiveMissing
}

type BackupArchiveCheck struct {
	Filename string
	Size     int64
	Missing  bool
}

// BackupArchivesToCheck lists retained archives and those marked missing,
// whose files the worker checks at start.
func (s *Store) BackupArchivesToCheck(ctx context.Context) ([]BackupArchiveCheck, error) {
	rows, err := s.pool.Query(ctx, `SELECT filename, size_bytes, NOT retained FROM backup_runs
        WHERE status='succeeded' AND filename IS NOT NULL AND size_bytes IS NOT NULL
          AND (retained OR detail=$1) ORDER BY id`, BackupArchiveMissing)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[BackupArchiveCheck])
}

func (s *Store) MarkBackupFound(ctx context.Context, name string) error {
	_, err := s.pool.Exec(ctx, `UPDATE backup_runs SET retained=true, detail=NULL
        WHERE filename=$1 AND NOT retained AND status='succeeded' AND detail=$2`, name, BackupArchiveMissing)
	return err
}

func (s *Store) MarkBackupMissing(ctx context.Context, name string) error {
	_, err := s.pool.Exec(ctx, `UPDATE backup_runs SET retained=false, detail=$2 WHERE filename=$1 AND retained`,
		name, BackupArchiveMissing)
	return err
}

func (s *Store) TrimBackupHistory(ctx context.Context) error {
	// Runs whose archive is marked missing stay, so the archive can be
	// retained again when its file comes back.
	_, err := s.pool.Exec(ctx, `DELETE FROM backup_runs WHERE NOT retained
		AND NOT (status='succeeded' AND detail IS NOT DISTINCT FROM $1)
		AND id < (SELECT min(id) FROM (SELECT id FROM backup_runs ORDER BY id DESC LIMIT 100) AS recent)`,
		BackupArchiveMissing)
	return err
}

// Hold a session lock on the connection that reports the worker heartbeat.
// ServerMajorVersion reports the connected server's major version, such as 18.
func (s *Store) ServerMajorVersion(ctx context.Context) (int, error) {
	var version int
	err := s.pool.QueryRow(ctx, `SELECT current_setting('server_version_num')::int / 10000`).Scan(&version)
	return version, err
}

func (s *Store) WithBackupWorker(ctx context.Context, run func(context.Context) error) error {
	conn, err := pgx.ConnectConfig(ctx, s.pool.Config().ConnConfig)
	if err != nil {
		return err
	}
	defer conn.Close(context.Background())
	var locked bool
	if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock($1)`, backupWorkerLock).Scan(&locked); err != nil {
		return err
	}
	if !locked {
		return errors.New("another backup worker holds the database lock")
	}
	heartbeat := func(ctx context.Context) error {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		_, err := conn.Exec(ctx, `UPDATE backup_schedule SET worker_seen=now()`)
		return err
	}
	if err := heartbeat(ctx); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- run(ctx) }()
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case err := <-done:
			return err
		case <-ctx.Done():
			return <-done
		case <-ticker.C:
			if err := heartbeat(ctx); err != nil {
				cancel()
				return errors.Join(err, <-done)
			}
		}
	}
}
