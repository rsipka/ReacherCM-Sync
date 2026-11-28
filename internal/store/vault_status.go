package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

type VaultStatus struct {
	ID               string
	DisplayName      string
	PortalLabel      string
	OrganizationID   string
	OrganizationName string
	Role             string
	UploadedAt       *time.Time
	RotationRequired bool
	Revision         string
	BundleBytes      int64
}

// The inventory projects metadata only. Organization roles do not give
// visibility into a vault unless the account owns it or has a grant.
const visibleVaults = `SELECT vault_id::text AS vault_id,display_name,portal_label,'' AS organization_id,
	'' AS organization_name,'owner',uploaded_at,false,etag,octet_length(bundle)::bigint AS bundle_bytes FROM personal_vault_bundles WHERE account_id=$1
	UNION ALL
	SELECT v.vault_id::text,v.display_name,v.portal_label,o.id::text,o.name,
		CASE WHEN v.owner_account_id=$1 THEN 'owner' ELSE g.role END,v.uploaded_at,v.rotation_required,v.etag,octet_length(v.bundle)::bigint
	FROM organization_vaults v
	JOIN organizations o ON o.id=v.organization_id
	JOIN organization_members m ON m.organization_id=o.id AND m.account_id=$1
	LEFT JOIN organization_vault_grants g ON g.organization_id=v.organization_id AND g.vault_id=v.vault_id AND g.account_id=$1
	WHERE v.etag IS NOT NULL AND (v.owner_account_id=$1 OR g.account_id IS NOT NULL)`

func (s *Store) VaultStatuses(ctx context.Context, accountID int64) ([]VaultStatus, error) {
	rows, err := s.pool.Query(ctx, `SELECT * FROM (`+visibleVaults+`) AS allowed ORDER BY organization_name,COALESCE(NULLIF(portal_label,''),display_name),vault_id`, accountID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[VaultStatus])
}
