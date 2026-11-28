package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

var ErrServerAdmin = errors.New("server administrator access required")

const AdminUserPageSize = 50

type AdminUser struct {
	Username       string
	ServerAdmin    bool
	CreatedAt      time.Time
	ActiveDevices  int
	SuspendedAt    *time.Time
	Email          string
	PersonalVaults int
	SharedVaults   int
}

// Count synced vaults across both ownership and current sharing grants.
const adminVaultCounts = `(SELECT count(*) FROM personal_vault_bundles p WHERE p.account_id=a.id),
	(SELECT count(*) FROM organization_vaults v WHERE v.owner_account_id=a.id AND v.bundle IS NOT NULL)
	+ (SELECT count(*) FROM organization_vault_grants g JOIN organization_vaults v USING (organization_id,vault_id)
		WHERE g.account_id=a.id AND v.owner_account_id<>a.id AND v.bundle IS NOT NULL)`

func (s *Store) AdminUsers(ctx context.Context, query, after string) ([]AdminUser, error) {
	rows, err := s.pool.Query(ctx, `SELECT a.username,a.server_admin,a.created_at,
		(SELECT count(*) FROM devices d WHERE d.account_id=a.id AND d.revoked_at IS NULL), a.suspended_at, COALESCE(a.email,''), `+adminVaultCounts+`
		FROM accounts a WHERE strpos(a.username,$1)>0 AND a.username>$2
		ORDER BY a.username LIMIT $3`, query, after, AdminUserPageSize+1)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[AdminUser])
}

func (s *Store) SetServerAdmin(ctx context.Context, username string, grant bool) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockAccounts(ctx, tx); err != nil {
			return err
		}
		var id int64
		err := tx.QueryRow(ctx, `UPDATE accounts SET server_admin=$2 WHERE username=$1 AND (NOT $2 OR suspended_at IS NULL) RETURNING id`, username, grant).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrAccount
		}
		if err != nil {
			return err
		}
		// A server-admin promotion must invalidate earlier support reset links.
		if grant {
			_, err = tx.Exec(ctx, `DELETE FROM account_grants WHERE account_id=$1 AND purpose='reset'`, id)
			if err == nil {
				_, err = tx.Exec(ctx, `DELETE FROM browser_sessions WHERE account_id=$1`, id)
			}
		}
		return err
	})
}
