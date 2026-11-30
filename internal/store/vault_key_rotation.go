package store

import (
	"context"

	"github.com/jackc/pgx/v5"
)

type VaultRotationState struct {
	Revision         string             `json:"revision"`
	KeyEpoch         int64              `json:"key_epoch"`
	ACLVersion       int64              `json:"acl_version"`
	RotationRequired bool               `json:"rotation_required"`
	Grants           []SharedVaultGrant `json:"grants"`
}

type RotatedVaultGrant struct {
	WrappedKey     string `json:"wrapped_key"`
	RecipientProof string `json:"recipient_proof"`
}

type VaultRotation struct {
	KeyEpoch   int64                        `json:"key_epoch"`
	ACLVersion int64                        `json:"acl_version"`
	Revoke     string                       `json:"revoke,omitempty"`
	Complete   bool                         `json:"complete,omitempty"`
	OwnerKey   string                       `json:"owner_key"`
	Grants     map[string]RotatedVaultGrant `json:"grants"`
}

func vaultOwner(ctx context.Context, tx pgx.Tx, token, org, vault string) (Account, error) {
	account, err := organizationDevice(ctx, tx, token, org)
	if err != nil {
		return Account{}, err
	}
	role, err := sharedVaultRole(ctx, tx, org, vault, account.ID)
	if err != nil {
		return Account{}, err
	}
	if role != "owner" {
		return Account{}, ErrOrganizationRole
	}
	return account, nil
}

func (s *Store) SharedVaultRotation(ctx context.Context, token, org, vault string) (VaultRotationState, error) {
	state := VaultRotationState{Grants: []SharedVaultGrant{}}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := vaultOwner(ctx, tx, token, org, vault); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT etag,key_epoch,acl_version,rotation_required FROM organization_vaults
			WHERE organization_id=$1 AND vault_id=$2`, org, vault).Scan(&state.Revision, &state.KeyEpoch, &state.ACLVersion, &state.RotationRequired); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT a.username,g.role,g.recipient_proof FROM organization_vault_grants g
			JOIN accounts a ON a.id=g.account_id WHERE g.organization_id=$1 AND g.vault_id=$2 ORDER BY a.username`, org, vault)
		if err != nil {
			return err
		}
		state.Grants, err = pgx.AppendRows(state.Grants, rows, pgx.RowToStructByPos[SharedVaultGrant])
		return err
	})
	return state, err
}

func (s *Store) RotateSharedVault(ctx context.Context, token, org, vault, revision string, rotation VaultRotation, bundle VaultBundle) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		owner, err := vaultOwner(ctx, tx, token, org, vault)
		if err != nil {
			return err
		}
		var current string
		var epoch, version int64
		var frozen bool
		if err := tx.QueryRow(ctx, `SELECT etag,key_epoch,acl_version,rotation_required FROM organization_vaults
			WHERE organization_id=$1 AND vault_id=$2`, org, vault).Scan(&current, &epoch, &version, &frozen); err != nil {
			return err
		}
		if current != revision {
			return ErrVaultRevision
		}
		if epoch != rotation.KeyEpoch || version != rotation.ACLVersion || current == bundle.ETag {
			return ErrVaultRotationState
		}
		remaining := make(map[string]int64)
		rows, err := tx.Query(ctx, `SELECT a.username,a.id FROM organization_vault_grants g
			JOIN accounts a ON a.id=g.account_id WHERE g.organization_id=$1 AND g.vault_id=$2`, org, vault)
		if err != nil {
			return err
		}
		var username string
		var id int64
		_, err = pgx.ForEachRow(rows, []any{&username, &id}, func() error {
			remaining[username] = id
			return nil
		})
		if err != nil {
			return err
		}
		removed := int64(0)
		switch {
		case rotation.Revoke != "":
			removed = remaining[rotation.Revoke]
			if removed == 0 {
				return ErrOrganization
			}
			delete(remaining, rotation.Revoke)
		case rotation.Complete && frozen:
		default:
			return ErrVaultRotationState
		}
		if len(remaining) != len(rotation.Grants) {
			return ErrVaultRotationState
		}
		for user, account := range remaining {
			grant, ok := rotation.Grants[user]
			if !ok {
				return ErrVaultRotationState
			}
			if _, err := tx.Exec(ctx, `UPDATE organization_vault_grants SET wrapped_key=$4,recipient_proof=$5
				WHERE organization_id=$1 AND vault_id=$2 AND account_id=$3`, org, vault, account, grant.WrappedKey, grant.RecipientProof); err != nil {
				return err
			}
		}
		if removed != 0 {
			if _, err := tx.Exec(ctx, `DELETE FROM organization_vault_grants
				WHERE organization_id=$1 AND vault_id=$2 AND account_id=$3`, org, vault, removed); err != nil {
				return err
			}
		}
		if err := saveSharedVaultSnapshot(ctx, tx, org, vault, false); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE organization_vaults SET etag=$3,bundle=$4,key_epoch=key_epoch+1,
			acl_version=acl_version+1,rotation_required=false,owner_wrapped_key=$5,
			display_name=COALESCE(NULLIF($6,''),display_name),uploaded_at=clock_timestamp()
			WHERE organization_id=$1 AND vault_id=$2`, org, vault, bundle.ETag, bundle.Bytes, rotation.OwnerKey, bundle.DisplayName)
		if err != nil {
			return err
		}
		if rotation.Revoke != "" {
			if err := recordOrganizationEvent(ctx, tx, org, owner.ID, "Vault access revoked", rotation.Revoke, vault, ""); err != nil {
				return err
			}
		}
		if err := checkVaultStorage(ctx, tx, 0, org); err != nil {
			return err
		}
		return recordOrganizationEvent(ctx, tx, org, owner.ID, "Vault key rotated", "", vault, "")
	})
}
