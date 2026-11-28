package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

var ErrAccountDeletionRequiresSuspension = errors.New("account must be suspended before deletion")
var ErrAccountDeletionTooSoon = errors.New("account has not been suspended for 30 days")
var ErrAccountDeletionMemberships = errors.New("account still belongs to an organization")

const accountDeletionDate = "suspended_at + interval '720 hours'"

func (s *Store) DeleteAccount(ctx context.Context, actorID int64, session, hash, username string, allowImmediate bool) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := checkSettingsAdmin(ctx, tx, actorID, hash); err != nil {
			return err
		}
		if err := requireBrowserSession(ctx, tx, actorID, session); err != nil {
			return err
		}
		var id int64
		var admin, cooldownMet bool
		var suspendedAt *time.Time
		// The row lock prevents concurrent membership inserts through their
		// foreign key while we verify that organization access is gone.
		err := tx.QueryRow(ctx, `SELECT id,server_admin,suspended_at,COALESCE(`+accountDeletionDate+` <= statement_timestamp(),false)
			FROM accounts WHERE username=$1 FOR UPDATE`, username).Scan(&id, &admin, &suspendedAt, &cooldownMet)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrAccount
		}
		if err != nil {
			return err
		}
		if admin {
			return ErrProtectedAdmin
		}
		if suspendedAt == nil {
			return ErrAccountDeletionRequiresSuspension
		}
		if !allowImmediate && !cooldownMet {
			return ErrAccountDeletionTooSoon
		}
		var hasMemberships bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM organization_members WHERE account_id=$1)`, id).Scan(&hasMemberships); err != nil {
			return err
		}
		if hasMemberships {
			return ErrAccountDeletionMemberships
		}
		if _, err := tx.Exec(ctx, `INSERT INTO account_deletions(username,actor,suspended_at)
			SELECT $1,username,$2 FROM accounts WHERE id=$3`, username, suspendedAt, actorID); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `DELETE FROM accounts WHERE id=$1`, id)
		return err
	})
}
