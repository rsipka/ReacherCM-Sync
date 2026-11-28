package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

const AdminOrganizationPageSize = 50
const organizationNameLock = 19745037

var ErrOrganizationChanged = errors.New("organization changed since confirmation")

type AdminOrganization struct {
	ID           string
	Name         string
	Owner        string
	CreatedAt    time.Time
	Members      int
	Vaults       int
	SyncedVaults int
}

const adminOrganizations = `SELECT o.id::text,o.name,COALESCE(a.username,''),o.created_at,
	(SELECT count(*) FROM organization_members m WHERE m.organization_id=o.id),
	(SELECT count(*) FROM organization_vaults v WHERE v.organization_id=o.id),
	(SELECT count(*) FROM organization_vaults v WHERE v.organization_id=o.id AND v.bundle IS NOT NULL)
	FROM organizations o
	LEFT JOIN organization_members owner ON owner.organization_id=o.id AND owner.role='owner'
	LEFT JOIN accounts a ON a.id=owner.account_id`

func (s *Store) AdminOrganizations(ctx context.Context, query string, offset int) ([]AdminOrganization, error) {
	rows, err := s.pool.Query(ctx, adminOrganizations+`
		WHERE strpos(lower(o.name),lower($1))>0 OR $1=''
		ORDER BY lower(o.name),o.id LIMIT $2 OFFSET $3`, query, AdminOrganizationPageSize+1, offset)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[AdminOrganization])
}

func (s *Store) AdminOrganization(ctx context.Context, id string) (AdminOrganization, error) {
	rows, err := s.pool.Query(ctx, adminOrganizations+` WHERE o.id=$1`, id)
	if err != nil {
		return AdminOrganization{}, err
	}
	org, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[AdminOrganization])
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrOrganization
	}
	return org, err
}

// Serialize name changes while allowing upgrades to keep existing duplicate names.
func checkOrganizationName(ctx context.Context, tx pgx.Tx, name, except string) error {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, organizationNameLock); err != nil {
		return err
	}
	var taken bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM organizations
		WHERE lower(btrim(name))=lower(btrim($1)) AND id IS DISTINCT FROM NULLIF($2,'')::uuid)`,
		name, except).Scan(&taken)
	if err == nil && taken {
		return ErrOrganizationName
	}
	return err
}

func (s *Store) RenameOrganization(ctx context.Context, actorID int64, session, hash, org, name string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := checkOrganizationName(ctx, tx, name, org); err != nil {
			return err
		}
		// Match the lock order used for vault access changes.
		if err := lockAccounts(ctx, tx); err != nil {
			return err
		}
		current, err := lockOrganization(ctx, tx, org)
		if err != nil {
			return err
		}
		if err := checkSettingsAdmin(ctx, tx, actorID, hash); err != nil {
			return err
		}
		if err := requireBrowserSession(ctx, tx, actorID, session); err != nil {
			return err
		}
		if current == name {
			return nil
		}
		if _, err := tx.Exec(ctx, `UPDATE organizations SET name=$2 WHERE id=$1`, org, name); err != nil {
			return err
		}
		return recordOrganizationEvent(ctx, tx, org, actorID, "Organization renamed", "", "", "")
	})
}

func (s *Store) DeleteOrganization(ctx context.Context, actorID int64, session, hash, org, name string, members, vaults int) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// Match the lock order used for vault access changes.
		if err := lockAccounts(ctx, tx); err != nil {
			return err
		}
		current, err := lockOrganization(ctx, tx, org)
		if err != nil {
			return err
		}
		if err := checkSettingsAdmin(ctx, tx, actorID, hash); err != nil {
			return err
		}
		if err := requireBrowserSession(ctx, tx, actorID, session); err != nil {
			return err
		}
		var currentMembers, currentVaults int
		if err := tx.QueryRow(ctx, `SELECT
			(SELECT count(*) FROM organization_members WHERE organization_id=$1),
			(SELECT count(*) FROM organization_vaults WHERE organization_id=$1)`, org).Scan(&currentMembers, &currentVaults); err != nil {
			return err
		}
		if current != name || currentMembers != members || currentVaults != vaults {
			return ErrOrganizationChanged
		}
		if _, err := tx.Exec(ctx, `INSERT INTO organization_deletions(organization_id,organization_name,actor,member_count,vault_count)
			SELECT $1,$2,username,$3,$4 FROM accounts WHERE id=$5`, org, current, members, vaults, actorID); err != nil {
			return err
		}
		// The vault owner references an organization member with a RESTRICT
		// constraint. Delete vaults while those member rows still exist.
		if _, err := tx.Exec(ctx, `DELETE FROM organization_vaults WHERE organization_id=$1`, org); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `DELETE FROM organizations WHERE id=$1`, org)
		return err
	})
}
