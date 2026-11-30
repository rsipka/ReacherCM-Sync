package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

var ErrOrganization = errors.New("organization or member not found")
var ErrOrganizationName = errors.New("organization name already in use")
var ErrOrganizationRole = errors.New("insufficient organization permission")
var ErrOrganizationOwner = errors.New("organization owner cannot be removed")
var ErrOrganizationVaultOwner = errors.New("member owns a shared vault and must transfer it before removal")

type Organization struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Role string `json:"role"`
}

type OrganizationMember struct {
	Username string `json:"username"`
	Role     string `json:"role"`
}

func (s *Store) CreateOrganization(ctx context.Context, accountID int64, name string) (Organization, error) {
	org := Organization{Name: name, Role: "owner"}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := checkOrganizationName(ctx, tx, name, ""); err != nil {
			return err
		}
		var count int
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM organization_members WHERE account_id=$1 AND role='owner'", accountID).Scan(&count); err != nil {
			return err
		}
		if count >= ownedOrganizationLimit {
			return ErrOrganizationLimit
		}
		if err := tx.QueryRow(ctx, `INSERT INTO organizations (name) VALUES ($1) RETURNING id::text`, name).Scan(&org.ID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO organization_members(organization_id,account_id,role) VALUES($1,$2,'owner')`, org.ID, accountID); err != nil {
			return err
		}
		return recordOrganizationEvent(ctx, tx, org.ID, accountID, "Organization created", "", "", "")
	})
	return org, err
}

func (s *Store) Organizations(ctx context.Context, accountID int64) ([]Organization, error) {
	rows, err := s.pool.Query(ctx, `SELECT o.id::text,o.name,m.role FROM organizations o
		JOIN organization_members m ON m.organization_id=o.id WHERE m.account_id=$1 ORDER BY o.name,o.id`, accountID)
	if err != nil {
		return nil, err
	}
	return pgx.AppendRows([]Organization{}, rows, pgx.RowToStructByPos[Organization])
}

const OrganizationPageSize = 50

type OrganizationDirectoryEntry struct {
	Organization
	Owner        string
	Members      int
	SyncedVaults int
}

func (s *Store) OrganizationDirectory(ctx context.Context, account Account, query string, offset int) ([]OrganizationDirectoryEntry, error) {
	rows, err := s.pool.Query(ctx, `SELECT o.id::text,o.name,COALESCE(m.role,''),
		CASE WHEN $2 THEN COALESCE((
			SELECT a.username FROM organization_members owner
			JOIN accounts a ON a.id=owner.account_id
			WHERE owner.organization_id=o.id AND owner.role='owner'
		),'') ELSE '' END,
		CASE WHEN $2 THEN (SELECT count(*) FROM organization_members WHERE organization_id=o.id) ELSE 0 END,
		CASE WHEN $2 THEN (SELECT count(*) FROM organization_vaults WHERE organization_id=o.id AND bundle IS NOT NULL) ELSE 0 END
		FROM organizations o
		LEFT JOIN organization_members m ON m.organization_id=o.id AND m.account_id=$1
		WHERE ($2 OR m.account_id IS NOT NULL) AND ($3='' OR strpos(lower(o.name),lower($3))>0)
		ORDER BY lower(o.name),o.id LIMIT $4 OFFSET $5`, account.ID, account.ServerAdmin, query, OrganizationPageSize+1, offset)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[OrganizationDirectoryEntry])
}

func lockOrganization(ctx context.Context, tx pgx.Tx, org string) (string, error) {
	var name string
	err := tx.QueryRow(ctx, `SELECT name FROM organizations WHERE id=$1 FOR UPDATE`, org).Scan(&name)
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrOrganization
	}
	return name, err
}

func organizationRole(ctx context.Context, tx pgx.Tx, org string, accountID int64) (string, error) {
	var role string
	err := tx.QueryRow(ctx, `SELECT role FROM organization_members WHERE organization_id=$1 AND account_id=$2`, org, accountID).Scan(&role)
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrOrganization
	}
	return role, err
}

func (s *Store) Organization(ctx context.Context, id string, accountID int64) (Organization, []OrganizationMember, error) {
	org := Organization{ID: id}
	members := []OrganizationMember{}
	err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT o.name,m.role FROM organizations o
			JOIN organization_members m ON m.organization_id=o.id
			WHERE o.id=$1 AND m.account_id=$2`, id, accountID).Scan(&org.Name, &org.Role)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrOrganization
		}
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT a.username,m.role FROM organization_members m
			JOIN accounts a ON a.id=m.account_id WHERE m.organization_id=$1 ORDER BY a.username`, id)
		if err != nil {
			return err
		}
		members, err = pgx.AppendRows(members, rows, pgx.RowToStructByPos[OrganizationMember])
		return err
	})
	return org, members, err
}

func (s *Store) IssueOrganizationInvite(ctx context.Context, org string, actorID int64, username string) (string, error) {
	token := NewToken()
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := lockOrganization(ctx, tx, org); err != nil {
			return err
		}
		role, err := organizationRole(ctx, tx, org, actorID)
		if err != nil {
			return err
		}
		if role == "member" {
			return ErrOrganizationRole
		}
		_, err = tx.Exec(ctx, `INSERT INTO organization_invites(token_digest,organization_id,username,expires_at)
			VALUES($1,$2,$3,now()+interval '24 hours')
			ON CONFLICT(organization_id,username) DO UPDATE SET token_digest=excluded.token_digest,expires_at=excluded.expires_at`,
			digest(token), org, username)
		if err != nil {
			return err
		}
		return recordOrganizationEvent(ctx, tx, org, actorID, "Invitation issued", username, "", "")
	})
	return token, err
}

// An invitation can add an existing signed-in account or create a local
// account for the named recipient. Both consume the invitation transactionally.
func (s *Store) RedeemOrganizationInvite(ctx context.Context, token, username, email, passwordHash string, signedInID int64) (string, error) {
	if !ValidToken(token) {
		return "", ErrGrant
	}
	var org string
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT organization_id::text FROM organization_invites
			WHERE token_digest=$1 AND username=$2 AND expires_at > now()`, digest(token), username).Scan(&org)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrGrant
		}
		if err != nil {
			return err
		}
		if _, err := lockOrganization(ctx, tx, org); err != nil {
			return err
		}
		consumed, err := tx.Exec(ctx, `DELETE FROM organization_invites WHERE token_digest=$1 AND username=$2 AND expires_at > now()`, digest(token), username)
		if err != nil {
			return err
		}
		if consumed.RowsAffected() != 1 {
			return ErrGrant
		}
		account := signedInID
		if account == 0 {
			err = tx.QueryRow(ctx, `INSERT INTO accounts(username,pending_email,password_hash) VALUES ($1,NULLIF($2,''),$3) RETURNING id`, username, email, passwordHash).Scan(&account)
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23505" {
				return ErrUsername
			}
			if err != nil {
				return err
			}
		}
		result, err := tx.Exec(ctx, `INSERT INTO organization_members(organization_id,account_id,role)
			VALUES($1,$2,'member') ON CONFLICT DO NOTHING`, org, account)
		if err != nil || result.RowsAffected() == 0 {
			return err
		}
		return recordOrganizationEvent(ctx, tx, org, account, "Member joined", "", "", "member")
	})
	return org, err
}

func (s *Store) ChangeOrganizationMember(ctx context.Context, org string, actorID int64, username, role string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := lockOrganization(ctx, tx, org); err != nil {
			return err
		}
		actor, err := organizationRole(ctx, tx, org, actorID)
		if err != nil {
			return err
		}
		if actor == "member" {
			return ErrOrganizationRole
		}
		var id int64
		var current string
		err = tx.QueryRow(ctx, `SELECT a.id,m.role FROM organization_members m JOIN accounts a ON a.id=m.account_id
			WHERE m.organization_id=$1 AND a.username=$2`, org, username).Scan(&id, &current)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrOrganization
		}
		if err != nil {
			return err
		}
		if current == "owner" {
			return ErrOrganizationOwner
		}
		if role != "" {
			if actor != "owner" {
				return ErrOrganizationRole
			}
			if current == role {
				return nil
			}
			if _, err := tx.Exec(ctx, `UPDATE organization_members SET role=$3 WHERE organization_id=$1 AND account_id=$2`, org, id, role); err != nil {
				return err
			}
			return recordOrganizationEvent(ctx, tx, org, actorID, "Member role changed", username, "", role)
		}
		if current == "admin" && actor != "owner" {
			return ErrOrganizationRole
		}
		var owns bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM organization_vaults WHERE organization_id=$1 AND owner_account_id=$2)`, org, id).Scan(&owns); err != nil {
			return err
		}
		if owns {
			return ErrOrganizationVaultOwner
		}
		// Remove access immediately. Freeze affected vaults until the owner
		// rotates their keys, so new content cannot be published under a key
		// the removed member may have kept.
		if _, err := tx.Exec(ctx, `UPDATE organization_vaults v SET rotation_required=true,acl_version=v.acl_version+1
			FROM organization_vault_grants g WHERE v.organization_id=$1 AND g.account_id=$2
			AND g.organization_id=v.organization_id AND g.vault_id=v.vault_id`, org, id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM organization_invites WHERE organization_id=$1 AND username=$2`, org, username); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM organization_members WHERE organization_id=$1 AND account_id=$2`, org, id); err != nil {
			return err
		}
		return recordOrganizationEvent(ctx, tx, org, actorID, "Member removed", username, "", "")
	})
}
