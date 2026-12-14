package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

var (
	ErrSharedVaultLimit      = errors.New("organization vault limit reached")
	ErrVaultRotationRequired = errors.New("revoke vault access with key rotation first")
	ErrVaultRotationState    = errors.New("vault membership or key changed")
)

type SharedVault struct {
	ID               string  `json:"id"`
	Role             string  `json:"role"`
	WrappedKey       *string `json:"wrapped_key,omitempty"`
	KeyEpoch         int64   `json:"key_epoch"`
	RotationRequired bool    `json:"rotation_required,omitempty"`
	GrantID          *string `json:"grant_id,omitempty"`
}

func organizationDevice(ctx context.Context, tx pgx.Tx, token, org string) (Account, error) {
	account, _, err := deviceAccount(ctx, tx, token)
	if err != nil {
		return Account{}, err
	}
	if _, err := lockOrganization(ctx, tx, org); err != nil {
		return Account{}, err
	}
	_, err = organizationRole(ctx, tx, org, account.ID)
	return account, err
}

// Readers can share the organization lock. Membership and grant changes
// still take FOR UPDATE, so neither can change during an authorized read.
func organizationReader(ctx context.Context, tx pgx.Tx, token, org string) (Account, error) {
	account, _, err := deviceAccount(ctx, tx, token)
	if err != nil {
		return Account{}, err
	}
	var id string
	err = tx.QueryRow(ctx, `SELECT id FROM organizations WHERE id=$1 FOR SHARE`, org).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return Account{}, ErrOrganization
	}
	if err != nil {
		return Account{}, err
	}
	_, err = organizationRole(ctx, tx, org, account.ID)
	return account, err
}

func sharedVaultRole(ctx context.Context, tx pgx.Tx, org, vault string, accountID int64) (string, error) {
	var role string
	err := tx.QueryRow(ctx, `SELECT CASE WHEN v.owner_account_id=$3 THEN 'owner' ELSE g.role END
		FROM organization_vaults v LEFT JOIN organization_vault_grants g
		ON g.organization_id=v.organization_id AND g.vault_id=v.vault_id AND g.account_id=$3
		WHERE v.organization_id=$1 AND v.vault_id=$2 AND (v.owner_account_id=$3 OR g.account_id IS NOT NULL)`,
		org, vault, accountID).Scan(&role)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrOrganization
	}
	return role, err
}

func (s *Store) DeviceOrganizations(ctx context.Context, token string) ([]Organization, error) {
	account, _, err := s.DeviceAccount(ctx, token)
	if err != nil {
		return nil, err
	}
	return s.Organizations(ctx, account.ID)
}

func (s *Store) SharedVaults(ctx context.Context, token, org string) ([]SharedVault, error) {
	vaults := []SharedVault{}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		account, err := organizationReader(ctx, tx, token, org)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT v.vault_id::text,CASE WHEN v.owner_account_id=$2 THEN 'owner' ELSE g.role END,
			CASE WHEN v.owner_account_id=$2 THEN v.owner_wrapped_key ELSE g.wrapped_key END, v.key_epoch, v.rotation_required, CASE WHEN v.owner_account_id<>$2 THEN g.grant_id::text END
			FROM organization_vaults v LEFT JOIN organization_vault_grants g
			ON g.organization_id=v.organization_id AND g.vault_id=v.vault_id AND g.account_id=$2
			WHERE v.organization_id=$1 AND (v.owner_account_id=$2 OR g.account_id IS NOT NULL) ORDER BY v.vault_id`,
			org, account.ID)
		if err != nil {
			return err
		}
		vaults, err = pgx.AppendRows(vaults, rows, pgx.RowToStructByPos[SharedVault])
		return err
	})
	return vaults, err
}

type SharedVaultGrant struct {
	Username       string `json:"username"`
	Role           string `json:"role"`
	RecipientProof string `json:"recipient_proof,omitempty"`
}

func (s *Store) SharedVaultGrants(ctx context.Context, token, org, vault string) ([]SharedVaultGrant, error) {
	grants := []SharedVaultGrant{}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		account, err := organizationDevice(ctx, tx, token, org)
		if err != nil {
			return err
		}
		role, err := sharedVaultRole(ctx, tx, org, vault, account.ID)
		if err != nil {
			return err
		}
		if role != "owner" {
			return ErrOrganizationRole
		}
		rows, err := tx.Query(ctx, `SELECT a.username, g.role, g.recipient_proof FROM organization_vault_grants g
			JOIN accounts a ON a.id=g.account_id
			WHERE g.organization_id=$1 AND g.vault_id=$2 ORDER BY a.username`, org, vault)
		if err != nil {
			return err
		}
		grants, err = pgx.AppendRows(grants, rows, pgx.RowToStructByPos[SharedVaultGrant])
		return err
	})
	return grants, err
}

func (s *Store) ChangeSharedVaultGrant(ctx context.Context, token, org, vault, username, role, wrappedKey, proof string, epoch int64) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		account, err := organizationDevice(ctx, tx, token, org)
		if err != nil {
			return err
		}
		ownRole, err := sharedVaultRole(ctx, tx, org, vault, account.ID)
		if err != nil {
			return err
		}
		if ownRole != "owner" {
			return ErrOrganizationRole
		}
		if role == "" {
			return ErrVaultRotationRequired
		}
		var recipient int64
		err = tx.QueryRow(ctx, `SELECT a.id FROM accounts a JOIN organization_members m ON m.account_id=a.id
			WHERE m.organization_id=$1 AND a.username=$2`, org, username).Scan(&recipient)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrOrganization
		}
		if err != nil {
			return err
		}
		if recipient == account.ID {
			return ErrOrganizationVaultOwner
		}
		if role == "owner" {
			// The departing owner can wrap the current key for the new owner.
			// Only the new owner can generate a key the departing owner
			// never receives, so pause uploads until they rotate it.
			result, err := tx.Exec(ctx, `UPDATE organization_vaults SET owner_account_id=$4,owner_wrapped_key=$5,
				rotation_required=true,acl_version=acl_version+1
				WHERE organization_id=$1 AND vault_id=$2 AND key_epoch=$3 AND NOT rotation_required`,
				org, vault, epoch, recipient, wrappedKey)
			if err != nil {
				return err
			}
			if result.RowsAffected() != 1 {
				return ErrVaultRotationState
			}
			_, err = tx.Exec(ctx, `DELETE FROM organization_vault_grants
				WHERE organization_id=$1 AND vault_id=$2 AND account_id=$3`, org, vault, recipient)
			if err != nil {
				return err
			}
			if err := cancelManagedVaultRemoval(ctx, tx, org, vault, recipient); err != nil {
				return err
			}
			return recordOrganizationEvent(ctx, tx, org, account.ID, "Vault ownership transferred", username, vault, "owner")
		}
		result, err := tx.Exec(ctx, `UPDATE organization_vaults SET acl_version=acl_version+1
			WHERE organization_id=$1 AND vault_id=$2 AND key_epoch=$3`, org, vault, epoch)
		if err != nil {
			return err
		}
		if result.RowsAffected() != 1 {
			return ErrVaultRotationState
		}
		_, err = tx.Exec(ctx, `INSERT INTO organization_vault_grants(organization_id,vault_id,account_id,role,wrapped_key,recipient_proof)
			VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(organization_id,vault_id,account_id)
			DO UPDATE SET role=excluded.role,wrapped_key=excluded.wrapped_key,recipient_proof=excluded.recipient_proof`,
			org, vault, recipient, role, wrappedKey, proof)
		if err != nil {
			return err
		}
		if err := cancelManagedVaultRemoval(ctx, tx, org, vault, recipient); err != nil {
			return err
		}
		return recordOrganizationEvent(ctx, tx, org, account.ID, "Vault access saved", username, vault, role)
	})
}

// A create-only upload can atomically register a new vault and save its
// first bundle. A vault that already exists still requires its own grant.
func authorizeSharedWrite(ctx context.Context, tx pgx.Tx, token, org, vault string, create bool) (Account, bool, error) {
	account, err := organizationDevice(ctx, tx, token, org)
	if err != nil {
		return Account{}, false, err
	}
	role, err := sharedVaultRole(ctx, tx, org, vault, account.ID)
	if errors.Is(err, ErrOrganization) && create {
		var exists bool
		if queryErr := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM organization_vaults WHERE organization_id=$1 AND vault_id=$2)`, org, vault).Scan(&exists); queryErr != nil {
			return Account{}, false, queryErr
		}
		if !exists {
			return account, true, nil
		}
	}
	if err != nil {
		return Account{}, false, err
	}
	if role == "viewer" {
		return Account{}, false, ErrOrganizationRole
	}
	var frozen, restorePending bool
	if err := tx.QueryRow(ctx, `SELECT rotation_required, EXISTS(SELECT 1 FROM shared_vault_restores WHERE organization_id=$1 AND vault_id=$2)
		FROM organization_vaults WHERE organization_id=$1 AND vault_id=$2`, org, vault).Scan(&frozen, &restorePending); err != nil {
		return Account{}, false, err
	}
	if frozen {
		return Account{}, false, ErrVaultRotationRequired
	}
	if restorePending {
		return Account{}, false, ErrVaultRestorePending
	}
	return account, false, nil
}

func (s *Store) CanWriteSharedVault(ctx context.Context, token, org, vault string, create bool) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		_, _, err := authorizeSharedWrite(ctx, tx, token, org, vault, create)
		return err
	})
}

// ReadSharedVault returns nil Bytes for a cached revision. Select the payload
// conditionally in the same snapshot as its revision and restore flag.
func (s *Store) ReadSharedVault(ctx context.Context, token, org, vault string, cached []string) (VaultBundle, error) {
	var bundle VaultBundle
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		account, err := organizationReader(ctx, tx, token, org)
		if err != nil {
			return err
		}
		if _, err := sharedVaultRole(ctx, tx, org, vault, account.ID); err != nil {
			return err
		}
		err = tx.QueryRow(ctx, `SELECT etag,
			CASE WHEN etag=ANY($3::text[]) OR '*'=ANY($3::text[]) THEN NULL ELSE bundle END,
			was_restored FROM organization_vaults
			WHERE organization_id=$1 AND vault_id=$2 AND bundle IS NOT NULL`, org, vault, cached).Scan(&bundle.ETag, &bundle.Bytes, &bundle.WasRestored)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrVaultBundleMissing
		}
		return err
	})
	return bundle, err
}

func (s *Store) WriteSharedVault(ctx context.Context, token, org, vault, expected string, bundle VaultBundle, epoch int64, restoreAware bool) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		account, create, err := authorizeSharedWrite(ctx, tx, token, org, vault, expected == "")
		if err != nil {
			return err
		}
		if create {
			if epoch != 0 {
				return ErrVaultRotationState
			}
			var count int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM organization_vaults WHERE organization_id=$1`, org).Scan(&count); err != nil {
				return err
			}
			if count >= 32 {
				return ErrSharedVaultLimit
			}
			_, err := tx.Exec(ctx, `INSERT INTO organization_vaults(organization_id,vault_id,owner_account_id,etag,bundle,display_name,uploaded_at)
				VALUES($1,$2,$3,$4,$5,$6,clock_timestamp())`, org, vault, account.ID, bundle.ETag, bundle.Bytes, bundle.DisplayName)
			if err != nil {
				return err
			}
			if err := checkVaultStorage(ctx, tx, 0, org); err != nil {
				return err
			}
			return recordOrganizationEvent(ctx, tx, org, account.ID, "Vault created", "", vault, "")
		}
		var current string
		var currentEpoch int64
		var restored bool
		if err := tx.QueryRow(ctx, `SELECT COALESCE(etag,''),key_epoch,was_restored FROM organization_vaults
			WHERE organization_id=$1 AND vault_id=$2`, org, vault).Scan(&current, &currentEpoch, &restored); err != nil {
			return err
		}
		if current != expected || currentEpoch != epoch {
			return ErrVaultRevision
		}
		if restored && !restoreAware {
			return ErrVaultRestoreUpgrade
		}
		if current == bundle.ETag {
			return nil
		}
		if current != "" {
			if err := saveSharedVaultSnapshot(ctx, tx, org, vault, false); err != nil {
				return err
			}
		}
		result, err := tx.Exec(ctx, `UPDATE organization_vaults SET etag=$4,bundle=$5,
			display_name=COALESCE(NULLIF($7,''),display_name),uploaded_at=clock_timestamp()
			WHERE organization_id=$1 AND vault_id=$2 AND etag IS NOT DISTINCT FROM NULLIF($3,'') AND key_epoch=$6`,
			org, vault, expected, bundle.ETag, bundle.Bytes, epoch, bundle.DisplayName)
		if err == nil && result.RowsAffected() == 0 {
			return ErrVaultRevision
		}
		if err == nil {
			return checkVaultStorage(ctx, tx, 0, org)
		}
		return err
	})
}
