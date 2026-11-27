package store

import (
	"context"
	"errors"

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

func (s *Store) RevokeVaultMember(ctx context.Context, actorID int64, session, org, id, username string, removeCopy bool) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockAccounts(ctx, tx); err != nil {
			return err
		}
		if err := requireBrowserSession(ctx, tx, actorID, session); err != nil {
			return err
		}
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
		var recipient int64
		var grant string
		err = tx.QueryRow(ctx, `DELETE FROM organization_vault_grants g USING accounts a
			WHERE g.organization_id=$1 AND g.vault_id=$2 AND g.account_id=a.id AND a.username=$3
			RETURNING g.account_id,g.grant_id::text`, org, id, username).Scan(&recipient, &grant)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrVaultBundleMissing
		}
		if err != nil {
			return err
		}
		if removeCopy {
			_, err := tx.Exec(ctx, `INSERT INTO managed_vault_removals(account_id,organization_id,vault_id,grant_id)
				VALUES($1,$2,$3,$4) ON CONFLICT (account_id,organization_id,vault_id)
				DO UPDATE SET grant_id=excluded.grant_id`, recipient, org, id, grant)
			if err != nil {
				return err
			}
			return recordOrganizationEvent(ctx, tx, org, actorID, "Vault access revoked and managed removal requested", username, id, "")
		}
		return recordOrganizationEvent(ctx, tx, org, actorID, "Vault access revoked", username, id, "")
	})
}
