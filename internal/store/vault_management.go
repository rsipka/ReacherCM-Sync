package store

import (
	"context"

	"github.com/jackc/pgx/v5"
)

type VaultMember struct {
	Username string
	Role     string
}

func (s *Store) UpdateVaultLabel(ctx context.Context, actorID int64, org, id, label string) error {
	query := `UPDATE personal_vault_bundles SET portal_label=$3 WHERE account_id=$1 AND vault_id=$2`
	args := []any{actorID, id, label}
	if org != "" {
		query = `UPDATE organization_vaults SET portal_label=$3
			WHERE owner_account_id=$1 AND vault_id=$2 AND organization_id=$4 AND etag IS NOT NULL`
		args = append(args, org)
	}
	result, err := s.pool.Exec(ctx, query, args...)
	if err == nil && result.RowsAffected() == 0 {
		return ErrVaultBundleMissing
	}
	return err
}

func (s *Store) RevokeVaultMember(ctx context.Context, actorID int64, org, id, username string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := lockOrganization(ctx, tx, org); err != nil {
			return err
		}
		result, err := tx.Exec(ctx, `UPDATE organization_vaults
			SET rotation_required=true,acl_version=acl_version+1
			WHERE organization_id=$1 AND vault_id=$2 AND owner_account_id=$3 AND etag IS NOT NULL`, org, id, actorID)
		if err != nil {
			return err
		}
		if result.RowsAffected() == 0 {
			return ErrVaultBundleMissing
		}
		result, err = tx.Exec(ctx, `DELETE FROM organization_vault_grants g USING accounts a
			WHERE g.organization_id=$1 AND g.vault_id=$2 AND g.account_id=a.id AND a.username=$3`, org, id, username)
		if err != nil {
			return err
		}
		if result.RowsAffected() == 0 {
			return ErrVaultBundleMissing
		}
		return recordOrganizationEvent(ctx, tx, org, actorID, "Vault access revoked", username, id, "")
	})
}
