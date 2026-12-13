package main

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/rsipka/ReacherCM-Sync/internal/backup"
	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

func runBackupWorker() error {
	logStarting("Reacher CM Sync backup worker")
	// Both pg_dump and the worker use libpq-style environment variables.
	if os.Getenv("PGHOST") == "" || os.Getenv("PGDATABASE") == "" || os.Getenv("PGUSER") == "" {
		return errors.New("set PGHOST, PGDATABASE, and PGUSER for the backup worker")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	startup, cancel := context.WithTimeout(ctx, 20*time.Second)
	db, err := store.Open(startup, "")
	cancel()
	if err != nil {
		return errors.New("backup worker could not connect to PostgreSQL or apply migrations")
	}
	defer db.Close()
	return backup.Run(ctx, db, env("BACKUP_ROOT", "/backups"))
}
