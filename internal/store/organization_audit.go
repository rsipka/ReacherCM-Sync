package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

const AuditPageSize = 50

type OrganizationAuditEvent struct {
	ID         int64
	OccurredAt time.Time
	Action     string
	Actor      string
	Subject    string
	VaultID    string
	Role       string
}

func recordOrganizationEvent(ctx context.Context, tx pgx.Tx, org string, actor int64, action, subject, vault, role string) error {
	_, err := tx.Exec(ctx, `INSERT INTO organization_audit (organization_id,actor,action,subject,vault_id,role)
		VALUES ($1,(SELECT username FROM accounts WHERE id=$2),$3,$4,NULLIF($5,'')::uuid,$6)`,
		org, actor, action, subject, vault, role)
	return err
}

func (s *Store) OrganizationAudit(ctx context.Context, org string, accountID, before int64) (string, []OrganizationAuditEvent, int64, error) {
	var name string
	var events []OrganizationAuditEvent
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		name, err = lockOrganization(ctx, tx, org)
		if err != nil {
			return err
		}
		role, err := organizationRole(ctx, tx, org, accountID)
		if err != nil {
			return err
		}
		if role == "member" {
			return ErrOrganizationRole
		}
		rows, err := tx.Query(ctx, `SELECT id,occurred_at,action,actor,subject,COALESCE(vault_id::text,''),role
			FROM organization_audit WHERE organization_id=$1 AND ($2=0 OR id<$2)
			ORDER BY id DESC LIMIT $3`, org, before, AuditPageSize+1)
		if err != nil {
			return err
		}
		events, err = pgx.CollectRows(rows, pgx.RowToStructByPos[OrganizationAuditEvent])
		return err
	})
	var next int64
	if len(events) > AuditPageSize {
		events = events[:AuditPageSize]
		next = events[len(events)-1].ID
	}
	return name, events, next, err
}
