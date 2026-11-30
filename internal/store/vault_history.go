package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

const vaultHistoryLimit = 10
const beforeRestoreHistoryLimit = 3

var (
	ErrVaultSnapshotMissing = errors.New("vault snapshot does not exist")
	ErrVaultRestorePending  = errors.New("vault restore is pending")
	ErrVaultRestoreUpgrade  = errors.New("vault sync client update required")
)

type VaultSnapshot struct {
	ID            int64
	ETag          string
	UploadedAt    *time.Time
	SavedAt       time.Time
	BeforeRestore bool
	CanRestore    bool
}

type VaultHistory struct {
	Revision         string
	Snapshots        []VaultSnapshot
	Pending          string
	SnapshotID       int64
	ACLVersion       int64
	RotationRequired bool
}

type VaultRestore struct {
	RequestID string
	Current   string
	Snapshot  VaultBundle
}

func (s *Store) PersonalVaultHistory(ctx context.Context, accountID int64, vault string) (VaultHistory, error) {
	var history VaultHistory
	err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT v.etag, COALESCE(r.request_id,''), COALESCE(r.snapshot_id,0)
			FROM personal_vault_bundles v LEFT JOIN personal_vault_restores r USING (account_id)
			WHERE v.account_id=$1 AND v.vault_id=$2`, accountID, vault).
			Scan(&history.Revision, &history.Pending, &history.SnapshotID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrVaultBundleMissing
		}
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT id,etag,uploaded_at,saved_at,before_restore,true FROM personal_vault_snapshots
			WHERE account_id=$1 AND vault_id=$2 ORDER BY id DESC LIMIT $3`, accountID, vault, vaultHistoryLimit+beforeRestoreHistoryLimit)
		if err != nil {
			return err
		}
		history.Snapshots, err = pgx.CollectRows(rows, pgx.RowToStructByPos[VaultSnapshot])
		return err
	})
	return history, err
}

func lockPersonalVault(ctx context.Context, tx pgx.Tx, accountID int64, vault string) (string, error) {
	var current string
	err := tx.QueryRow(ctx, `SELECT etag FROM personal_vault_bundles WHERE account_id=$1 AND vault_id=$2 FOR UPDATE`,
		accountID, vault).Scan(&current)
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrVaultBundleMissing
	}
	return current, err
}

// The caller holds the active vault row lock. History and the new active
// revision commit together, including the safety snapshot of a restore.
func replacePersonalVault(ctx context.Context, tx pgx.Tx, accountID int64, vault string, bundle VaultBundle, beforeRestore bool) error {
	if _, err := tx.Exec(ctx, `INSERT INTO personal_vault_snapshots(account_id,vault_id,etag,bundle,uploaded_at,before_restore)
		SELECT account_id,vault_id,etag,bundle,uploaded_at,$3 FROM personal_vault_bundles
		WHERE account_id=$1 AND vault_id=$2`, accountID, vault, beforeRestore); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE personal_vault_bundles SET etag=$3,bundle=$4,
		display_name=COALESCE(NULLIF($5,''),display_name),uploaded_at=clock_timestamp(),was_restored=was_restored OR $6
		WHERE account_id=$1 AND vault_id=$2`, accountID, vault, bundle.ETag, bundle.Bytes, bundle.DisplayName, beforeRestore); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `DELETE FROM personal_vault_snapshots WHERE id IN (
		SELECT id FROM (
			SELECT id,before_restore,row_number() OVER (PARTITION BY before_restore ORDER BY id DESC) AS position
			FROM personal_vault_snapshots WHERE account_id=$1 AND vault_id=$2
		) history WHERE position > CASE WHEN before_restore THEN $4::integer ELSE $3::integer END
	)`, accountID, vault, vaultHistoryLimit, beforeRestoreHistoryLimit)
	return err
}

func (s *Store) RequestPersonalVaultRestore(ctx context.Context, accountID int64, vault string, snapshot int64, expected string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		current, err := lockPersonalVault(ctx, tx, accountID, vault)
		if err != nil {
			return err
		}
		if current != expected {
			return ErrVaultRevision
		}
		result, err := tx.Exec(ctx, `INSERT INTO personal_vault_restores(account_id,snapshot_id,request_id,expected_etag)
			SELECT account_id,id,$4,$5 FROM personal_vault_snapshots WHERE account_id=$1 AND vault_id=$2 AND id=$3
			ON CONFLICT (account_id) DO NOTHING`, accountID, vault, snapshot, NewToken(), expected)
		if err != nil {
			return err
		}
		if result.RowsAffected() != 0 {
			return nil
		}
		var pending bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM personal_vault_restores WHERE account_id=$1)`, accountID).Scan(&pending); err != nil {
			return err
		}
		if pending {
			return ErrVaultRestorePending
		}
		return ErrVaultSnapshotMissing
	})
}

func (s *Store) CancelPersonalVaultRestore(ctx context.Context, accountID int64, vault, request string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := lockPersonalVault(ctx, tx, accountID, vault); err != nil {
			return err
		}
		result, err := tx.Exec(ctx, `DELETE FROM personal_vault_restores WHERE account_id=$1 AND request_id=$2`, accountID, request)
		if err == nil && result.RowsAffected() == 0 {
			return ErrVaultRevision
		}
		return err
	})
}

func (s *Store) PendingVaultRestore(ctx context.Context, bearer, vault string, includeBundle bool) (VaultRestore, error) {
	var restore VaultRestore
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		account, _, err := deviceAccount(ctx, tx, bearer)
		if err != nil {
			return err
		}
		err = tx.QueryRow(ctx, `SELECT r.request_id,r.expected_etag,h.etag,CASE WHEN $3 THEN h.bundle END
			FROM personal_vault_restores r JOIN personal_vault_snapshots h ON h.id=r.snapshot_id
			WHERE r.account_id=$1 AND h.vault_id=$2`, account.ID, vault, includeBundle).
			Scan(&restore.RequestID, &restore.Current, &restore.Snapshot.ETag, &restore.Snapshot.Bytes)
		if errors.Is(err, pgx.ErrNoRows) {
			err = ErrVaultSnapshotMissing
		}
		return err
	})
	return restore, err
}

func (s *Store) CompletePersonalVaultRestore(ctx context.Context, bearer, vault, request, expected string, bundle VaultBundle) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		account, _, err := deviceAccount(ctx, tx, bearer)
		if err != nil {
			return err
		}
		current, err := lockPersonalVault(ctx, tx, account.ID, vault)
		if err != nil {
			return err
		}
		if current != expected || bundle.ETag == current {
			return ErrVaultRevision
		}
		result, err := tx.Exec(ctx, `DELETE FROM personal_vault_restores WHERE account_id=$1 AND request_id=$2 AND expected_etag=$3`,
			account.ID, request, expected)
		if err != nil {
			return err
		}
		if result.RowsAffected() == 0 {
			return ErrVaultRevision
		}
		if err := replacePersonalVault(ctx, tx, account.ID, vault, bundle, true); err != nil {
			return err
		}
		return checkVaultStorage(ctx, tx, account.ID, "")
	})
}
