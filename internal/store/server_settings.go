package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

var ErrSettingsChanged = errors.New("server settings changed")

func (s *Store) ServerSettings(ctx context.Context) (int64, []byte, error) {
	var revision int64
	var config []byte
	err := s.pool.QueryRow(ctx, "SELECT revision, config FROM server_settings").Scan(&revision, &config)
	return revision, config, err
}

func (s *Store) SaveServerSettings(ctx context.Context, accountID int64, passwordHash string, revision int64, config []byte) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := checkSettingsAdmin(ctx, tx, accountID, passwordHash); err != nil {
			return err
		}
		result, err := tx.Exec(ctx, "UPDATE server_settings SET revision = revision + 1, config = $1 WHERE revision = $2", config, revision)
		if err == nil && result.RowsAffected() == 0 {
			return ErrSettingsChanged
		}
		return err
	})
}

func checkSettingsAdmin(ctx context.Context, tx pgx.Tx, accountID int64, passwordHash string) error {
	if err := lockAccounts(ctx, tx); err != nil {
		return err
	}
	var allowed bool
	err := tx.QueryRow(ctx, "SELECT server_admin AND password_hash = $2 FROM accounts WHERE id = $1 FOR UPDATE",
		accountID, passwordHash).Scan(&allowed)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !allowed) {
		return ErrServerAdmin
	}
	if err != nil {
		return err
	}
	return nil
}
