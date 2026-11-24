package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

var ErrVaultBundleMissing = errors.New("vault bundle does not exist")
var ErrVaultAlreadyExists = errors.New("account already has a different personal vault")
var ErrVaultRevision = errors.New("vault bundle revision does not match")

type VaultBundle struct {
	ETag        string
	Bytes       []byte
	DisplayName string
}

func (s *Store) VaultIDs(ctx context.Context, token string) ([]string, error) {
	ids := []string{}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		account, _, err := deviceAccount(ctx, tx, token)
		if err != nil {
			return err
		}
		var id string
		err = tx.QueryRow(ctx, `SELECT vault_id::text FROM personal_vault_bundles WHERE account_id=$1`, account.ID).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err == nil {
			ids = append(ids, id)
		}
		return err
	})
	return ids, err
}

func (s *Store) ReadVaultBundle(ctx context.Context, token, vault string) (VaultBundle, error) {
	var bundle VaultBundle
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		account, _, err := deviceAccount(ctx, tx, token)
		if err != nil {
			return err
		}
		err = tx.QueryRow(ctx, `SELECT etag,bundle FROM personal_vault_bundles WHERE account_id=$1 AND vault_id=$2`,
			account.ID, vault).Scan(&bundle.ETag, &bundle.Bytes)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrVaultBundleMissing
		}
		return err
	})
	return bundle, err
}

// WriteVaultBundle serializes authorization with revocation. An empty expected
// revision requests creation, and otherwise only that revision may be replaced.
func (s *Store) WriteVaultBundle(ctx context.Context, token, vault, expected string, bundle VaultBundle) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		account, _, err := deviceAccount(ctx, tx, token)
		if err != nil {
			return err
		}
		if expected != "" {
			result, err := tx.Exec(ctx, `UPDATE personal_vault_bundles SET etag=$4,bundle=$5,
				display_name=COALESCE(NULLIF($6,''),display_name),uploaded_at=clock_timestamp()
				WHERE account_id=$1 AND vault_id=$2 AND etag=$3`, account.ID, vault, expected, bundle.ETag, bundle.Bytes, bundle.DisplayName)
			if err == nil && result.RowsAffected() == 0 {
				return ErrVaultRevision
			}
			return err
		}
		result, err := tx.Exec(ctx, `INSERT INTO personal_vault_bundles (account_id,vault_id,etag,bundle,display_name,uploaded_at)
			VALUES ($1,$2,$3,$4,$5,clock_timestamp()) ON CONFLICT (account_id) DO NOTHING`, account.ID, vault, bundle.ETag, bundle.Bytes, bundle.DisplayName)
		if err != nil || result.RowsAffected() == 1 {
			return err
		}
		var current string
		if err := tx.QueryRow(ctx, `SELECT vault_id::text FROM personal_vault_bundles WHERE account_id=$1`, account.ID).Scan(&current); err != nil {
			return err
		}
		if current != vault {
			return ErrVaultAlreadyExists
		}
		return ErrVaultRevision
	})
}
