package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

const ownedOrganizationLimit = 8

var ErrVaultStorageLimit = errors.New("account vault storage limit reached")
var ErrOrganizationLimit = errors.New("owned organization limit reached")

// Check the final state, after snapshot retention. Serialize checks across
// different vaults so concurrent writes cannot both consume the same space.
func checkVaultStorage(ctx context.Context, tx pgx.Tx, account int64, org string) error {
	if org != "" {
		if err := tx.QueryRow(ctx, "SELECT account_id FROM organization_members WHERE organization_id=$1 AND role='owner'", org).Scan(&account); err != nil {
			return err
		}
	}
	var limit int64
	if err := tx.QueryRow(ctx, "SELECT vault_quota_bytes FROM accounts WHERE id=$1 FOR NO KEY UPDATE", account).Scan(&limit); err != nil {
		return err
	}
	var total int64
	err := tx.QueryRow(ctx, `WITH owned AS (SELECT organization_id FROM organization_members WHERE account_id=$1 AND role='owner')
 SELECT COALESCE(sum(size),0) FROM (
 SELECT octet_length(bundle) AS size FROM personal_vault_bundles WHERE account_id=$1
 UNION ALL SELECT octet_length(bundle) FROM personal_vault_snapshots WHERE account_id=$1
 UNION ALL SELECT octet_length(bundle) FROM organization_vaults JOIN owned USING(organization_id)
 UNION ALL SELECT octet_length(bundle) FROM shared_vault_snapshots JOIN owned USING(organization_id)
 ) AS retained`, account).Scan(&total)
	if err == nil && total > limit {
		return ErrVaultStorageLimit
	}
	return err
}
