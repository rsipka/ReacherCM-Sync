package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

type ManagedVaultRemoval struct {
	OrganizationID string `json:"organization_id"`
	VaultID        string `json:"vault_id"`
	GrantID        string `json:"grant_id"`
}

type DeviceVaultPolicy struct {
	Version  int                   `json:"version"`
	DeviceID string                `json:"device_id"`
	Username string                `json:"username"`
	State    string                `json:"state"`
	Removals []ManagedVaultRemoval `json:"removals"`
}

func cancelManagedVaultRemoval(ctx context.Context, tx pgx.Tx, org, vault string, accountID int64) error {
	_, err := tx.Exec(ctx, `DELETE FROM managed_vault_removals WHERE organization_id=$1 AND vault_id=$2 AND account_id=$3`, org, vault, accountID)
	return err
}

// This read-only endpoint accepts an unused refresh token even after its device is
// revoked. It never grants a new session or returns any vault data.
func (s *Store) DeviceVaultPolicy(ctx context.Context, refresh string) (DeviceVaultPolicy, error) {
	policy := DeviceVaultPolicy{Version: 1, Removals: []ManagedVaultRemoval{}}
	if !ValidToken(refresh) {
		return policy, ErrDeviceToken
	}
	err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly, IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		var id int64
		err := tx.QueryRow(ctx, `SELECT a.id, a.username, d.id,
			CASE WHEN a.suspended_at IS NOT NULL THEN 'suspended' WHEN d.revoked_at IS NOT NULL THEN 'revoked' ELSE 'active' END
			FROM device_tokens t JOIN devices d ON d.id=t.device_id JOIN accounts a ON a.id=d.account_id
			WHERE t.token_digest=$1 AND t.purpose='refresh' AND t.used_at IS NULL AND t.expires_at>now()`,
			digest(refresh)).Scan(&id, &policy.Username, &policy.DeviceID, &policy.State)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrDeviceToken
		}
		if err != nil || policy.State != "active" {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT organization_id::text, vault_id::text, grant_id::text
			FROM managed_vault_removals WHERE account_id=$1 ORDER BY organization_id,vault_id`, id)
		if err != nil {
			return err
		}
		policy.Removals, err = pgx.AppendRows(policy.Removals, rows, pgx.RowToStructByPos[ManagedVaultRemoval])
		return err
	})
	return policy, err
}
