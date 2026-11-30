package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

var ErrVaultSnapshotKey = errors.New("snapshot uses a previous vault key")

func (s *Store) SharedVaultHistory(ctx context.Context, accountID int64, org, vault string) (VaultHistory, error) {
	var history VaultHistory
	err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var epoch int64
		err := tx.QueryRow(ctx, `SELECT v.etag,v.key_epoch,v.acl_version,v.rotation_required,
			COALESCE(r.request_id,''),COALESCE(r.snapshot_id,0)
			FROM organization_vaults v JOIN organization_members m
				ON m.organization_id=v.organization_id AND m.account_id=$3
			LEFT JOIN shared_vault_restores r ON r.organization_id=v.organization_id AND r.vault_id=v.vault_id
			WHERE v.organization_id=$1 AND v.vault_id=$2 AND v.owner_account_id=$3 AND v.bundle IS NOT NULL`, org, vault, accountID).
			Scan(&history.Revision, &epoch, &history.ACLVersion, &history.RotationRequired, &history.Pending, &history.SnapshotID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrVaultBundleMissing
		}
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT id,etag,uploaded_at,saved_at,before_restore,key_epoch=$3
			FROM shared_vault_snapshots WHERE organization_id=$1 AND vault_id=$2 ORDER BY id DESC LIMIT $4`,
			org, vault, epoch, vaultHistoryLimit+beforeRestoreHistoryLimit)
		if err != nil {
			return err
		}
		history.Snapshots, err = pgx.CollectRows(rows, pgx.RowToStructByPos[VaultSnapshot])
		return err
	})
	return history, err
}

// Callers hold the organization lock used by uploads, grants, and rotation.
func saveSharedVaultSnapshot(ctx context.Context, tx pgx.Tx, org, vault string, beforeRestore bool) error {
	if _, err := tx.Exec(ctx, `INSERT INTO shared_vault_snapshots(organization_id,vault_id,etag,bundle,uploaded_at,key_epoch,before_restore)
		SELECT organization_id,vault_id,etag,bundle,uploaded_at,key_epoch,$3 FROM organization_vaults
		WHERE organization_id=$1 AND vault_id=$2 AND bundle IS NOT NULL`, org, vault, beforeRestore); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `DELETE FROM shared_vault_snapshots WHERE id IN (
		SELECT id FROM (
			SELECT id,before_restore,row_number() OVER (PARTITION BY before_restore ORDER BY id DESC) AS position
			FROM shared_vault_snapshots WHERE organization_id=$1 AND vault_id=$2
		) history WHERE position > CASE WHEN before_restore THEN $4::integer ELSE $3::integer END
	)`, org, vault, vaultHistoryLimit, beforeRestoreHistoryLimit)
	return err
}

func sharedVaultRestoreState(ctx context.Context, tx pgx.Tx, accountID int64, org, vault string) (VaultRotationState, error) {
	var state VaultRotationState
	err := tx.QueryRow(ctx, `SELECT v.etag,v.key_epoch,v.acl_version,v.rotation_required FROM organization_vaults v
		JOIN organization_members m ON m.organization_id=v.organization_id AND m.account_id=$3
		WHERE v.organization_id=$1 AND v.vault_id=$2 AND v.owner_account_id=$3 AND v.bundle IS NOT NULL`, org, vault, accountID).
		Scan(&state.Revision, &state.KeyEpoch, &state.ACLVersion, &state.RotationRequired)
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrVaultBundleMissing
	}
	return state, err
}

func (s *Store) RequestSharedVaultRestore(ctx context.Context, accountID int64, org, vault string, snapshot int64, expected string, acl int64) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := lockOrganization(ctx, tx, org); err != nil {
			return err
		}
		state, err := sharedVaultRestoreState(ctx, tx, accountID, org, vault)
		if err != nil {
			return err
		}
		if state.Revision != expected || state.ACLVersion != acl || state.RotationRequired {
			return ErrVaultRevision
		}
		var epoch int64
		err = tx.QueryRow(ctx, `SELECT key_epoch FROM shared_vault_snapshots WHERE organization_id=$1 AND vault_id=$2 AND id=$3`,
			org, vault, snapshot).Scan(&epoch)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrVaultSnapshotMissing
		}
		if err != nil {
			return err
		}
		if epoch != state.KeyEpoch {
			return ErrVaultSnapshotKey
		}
		result, err := tx.Exec(ctx, `INSERT INTO shared_vault_restores(organization_id,vault_id,snapshot_id,request_id,expected_etag,key_epoch,acl_version)
			VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING`, org, vault, snapshot, NewToken(), expected, epoch, acl)
		if err != nil {
			return err
		}
		if result.RowsAffected() == 0 {
			return ErrVaultRestorePending
		}
		return recordOrganizationEvent(ctx, tx, org, accountID, "Vault restore requested", "", vault, "")
	})
}

func (s *Store) CancelSharedVaultRestore(ctx context.Context, accountID int64, org, vault, request string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := lockOrganization(ctx, tx, org); err != nil {
			return err
		}
		if _, err := sharedVaultRestoreState(ctx, tx, accountID, org, vault); err != nil {
			return err
		}
		result, err := tx.Exec(ctx, `DELETE FROM shared_vault_restores WHERE organization_id=$1 AND vault_id=$2 AND request_id=$3`, org, vault, request)
		if err != nil {
			return err
		}
		if result.RowsAffected() == 0 {
			return ErrVaultRevision
		}
		return recordOrganizationEvent(ctx, tx, org, accountID, "Vault restore cancelled", "", vault, "")
	})
}

func (s *Store) PendingSharedVaultRestore(ctx context.Context, token, org, vault string, includeBundle bool) (VaultRestore, error) {
	var restore VaultRestore
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := vaultOwner(ctx, tx, token, org, vault); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, `SELECT r.request_id,r.expected_etag,h.etag,CASE WHEN $3 THEN h.bundle END
			FROM shared_vault_restores r JOIN shared_vault_snapshots h ON h.id=r.snapshot_id
			WHERE r.organization_id=$1 AND r.vault_id=$2`, org, vault, includeBundle).
			Scan(&restore.RequestID, &restore.Current, &restore.Snapshot.ETag, &restore.Snapshot.Bytes)
		if errors.Is(err, pgx.ErrNoRows) {
			err = ErrVaultSnapshotMissing
		}
		return err
	})
	return restore, err
}

func (s *Store) CompleteSharedVaultRestore(ctx context.Context, token, org, vault, request, expected string, bundle VaultBundle) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		owner, err := vaultOwner(ctx, tx, token, org, vault)
		if err != nil {
			return err
		}
		state, err := sharedVaultRestoreState(ctx, tx, owner.ID, org, vault)
		if err != nil {
			return err
		}
		if state.Revision != expected || state.RotationRequired || bundle.ETag == expected {
			return ErrVaultRevision
		}
		result, err := tx.Exec(ctx, `DELETE FROM shared_vault_restores WHERE organization_id=$1 AND vault_id=$2
			AND request_id=$3 AND expected_etag=$4 AND key_epoch=$5 AND acl_version=$6`,
			org, vault, request, expected, state.KeyEpoch, state.ACLVersion)
		if err != nil {
			return err
		}
		if result.RowsAffected() == 0 {
			return ErrVaultRevision
		}
		if err := saveSharedVaultSnapshot(ctx, tx, org, vault, true); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE organization_vaults SET etag=$3,bundle=$4,was_restored=true,
			display_name=COALESCE(NULLIF($5,''),display_name),uploaded_at=clock_timestamp()
			WHERE organization_id=$1 AND vault_id=$2`, org, vault, bundle.ETag, bundle.Bytes, bundle.DisplayName); err != nil {
			return err
		}
		if err := checkVaultStorage(ctx, tx, 0, org); err != nil {
			return err
		}
		return recordOrganizationEvent(ctx, tx, org, owner.ID, "Vault restored", "", vault, "")
	})
}
