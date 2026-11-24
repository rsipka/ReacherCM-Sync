package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

type VaultDeviceStatus struct {
	Label      string
	Platform   string
	Current    bool
	ReportedAt *time.Time
}

// Accept the receipt only while the revision is current. The vault lock
// serializes the check with new uploads and grant revocation.
func (s *Store) ReportVaultApplied(ctx context.Context, token, org, vault, revision string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		account, device, err := deviceAccount(ctx, tx, token)
		if err != nil {
			return err
		}
		var current string
		if org == "" {
			err = tx.QueryRow(ctx, `SELECT etag FROM personal_vault_bundles
				WHERE account_id=$1 AND vault_id=$2 FOR SHARE`, account.ID, vault).Scan(&current)
		} else {
			if _, err := lockOrganization(ctx, tx, org); err != nil {
				return err
			}
			if _, err := sharedVaultRole(ctx, tx, org, vault, account.ID); err != nil {
				return err
			}
			err = tx.QueryRow(ctx, `SELECT etag FROM organization_vaults
				WHERE organization_id=$1 AND vault_id=$2 AND etag IS NOT NULL`, org, vault).Scan(&current)
		}
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrVaultBundleMissing
		}
		if err != nil {
			return err
		}
		if current != revision {
			return ErrVaultRevision
		}
		_, err = tx.Exec(ctx, `INSERT INTO vault_device_receipts(device_id,organization_id,vault_id,revision,reported_at)
			VALUES($1,NULLIF($2,'')::uuid,$3,$4,clock_timestamp())
			ON CONFLICT (device_id,organization_id,vault_id)
			DO UPDATE SET revision=excluded.revision,reported_at=excluded.reported_at`, device, org, vault, revision)
		return err
	})
}

func (s *Store) VaultDeviceStatuses(ctx context.Context, accountID int64, org, id string) (VaultStatus, []VaultDeviceStatus, []VaultMember, error) {
	var vault VaultStatus
	var devices []VaultDeviceStatus
	var members []VaultMember
	// The inventory authorization and device receipts should all reflect
	// the same snapshot when a revision changes or an account loses a grant.
	err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT * FROM (`+visibleVaults+`) AS allowed
			WHERE vault_id=$2 AND organization_id=$3`, accountID, id, org)
		if err != nil {
			return err
		}
		vault, err = pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[VaultStatus])
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrVaultBundleMissing
		}
		if err != nil {
			return err
		}
		rows, err = tx.Query(ctx, `SELECT d.label,d.platform,COALESCE(r.revision=$4,false),r.reported_at FROM devices d
			LEFT JOIN vault_device_receipts r ON r.device_id=d.id AND r.vault_id=$3
				AND r.organization_id IS NOT DISTINCT FROM NULLIF($2,'')::uuid
			WHERE d.account_id=$1 AND d.revoked_at IS NULL
			ORDER BY d.label,d.id`, accountID, org, id, vault.Revision)
		if err != nil {
			return err
		}
		devices, err = pgx.CollectRows(rows, pgx.RowToStructByPos[VaultDeviceStatus])
		if err != nil || vault.Role != "owner" || org == "" {
			return err
		}
		rows, err = tx.Query(ctx, `SELECT a.username,g.role FROM organization_vault_grants g
			JOIN accounts a ON a.id=g.account_id
			WHERE g.organization_id=$1 AND g.vault_id=$2 ORDER BY a.username`, org, id)
		if err != nil {
			return err
		}
		members, err = pgx.CollectRows(rows, pgx.RowToStructByPos[VaultMember])
		return err
	})
	return vault, devices, members, err
}
