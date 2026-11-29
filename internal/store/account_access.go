package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

var ErrProtectedAdmin = errors.New("server admin account is protected")
var ErrAccessAction = errors.New("unknown account access action")
var ErrSession = errors.New("browser session is no longer active")

type AccountAccessEvent struct {
	Actor      string
	Action     string
	OccurredAt time.Time
}

type AdminAccount struct {
	Username       string
	Email          string
	PersonalVaults int
	SharedVaults   int
	ServerAdmin    bool
	CreatedAt      time.Time
	SuspendedAt    *time.Time
	Devices        []Device
	AccessLog      []AccountAccessEvent

	DeletionAvailableAt *time.Time
	DeletionCooldownMet bool
	OrganizationCount   int
}

func (s *Store) AdminAccount(ctx context.Context, username string) (AdminAccount, error) {
	var user AdminAccount
	var id int64
	err := s.pool.QueryRow(ctx, `SELECT id, username, server_admin, created_at, suspended_at, COALESCE(email,''), `+adminVaultCounts+`,
		`+accountDeletionDate+`, COALESCE(`+accountDeletionDate+` <= statement_timestamp(),false),
		(SELECT count(*) FROM organization_members m WHERE m.account_id=a.id)
		FROM accounts a WHERE username=$1`, username).
		Scan(&id, &user.Username, &user.ServerAdmin, &user.CreatedAt, &user.SuspendedAt, &user.Email, &user.PersonalVaults, &user.SharedVaults,
			&user.DeletionAvailableAt, &user.DeletionCooldownMet, &user.OrganizationCount)
	if errors.Is(err, pgx.ErrNoRows) {
		return AdminAccount{}, ErrAccount
	}
	if err != nil {
		return AdminAccount{}, err
	}
	user.Devices, err = s.Devices(ctx, id)
	if err != nil {
		return AdminAccount{}, err
	}
	rows, err := s.pool.Query(ctx, `SELECT actor, action, occurred_at FROM account_access_audit
		WHERE account_id=$1 ORDER BY id DESC LIMIT 20`, id)
	if err != nil {
		return AdminAccount{}, err
	}
	user.AccessLog, err = pgx.CollectRows(rows, pgx.RowToStructByPos[AccountAccessEvent])
	return user, err
}

func (s *Store) ChangeAccountAccess(ctx context.Context, actorID int64, session, username, action string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockAccounts(ctx, tx); err != nil {
			return err
		}
		if err := requireBrowserSession(ctx, tx, actorID, session); err != nil {
			return err
		}
		var actor string
		err := tx.QueryRow(ctx, `SELECT username FROM accounts WHERE id=$1 AND server_admin`, actorID).Scan(&actor)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrServerAdmin
		}
		if err != nil {
			return err
		}

		var id int64
		var admin, suspended bool
		err = tx.QueryRow(ctx, `SELECT id, server_admin, suspended_at IS NOT NULL FROM accounts WHERE username=$1`, username).
			Scan(&id, &admin, &suspended)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrAccount
		}
		if err != nil {
			return err
		}
		if admin {
			return ErrProtectedAdmin
		}

		switch action {
		case "suspend":
			if suspended {
				return nil
			}
			if _, err := tx.Exec(ctx, `UPDATE accounts SET suspended_at=clock_timestamp() WHERE id=$1`, id); err != nil {
				return err
			}
		case "reactivate":
			if !suspended {
				return nil
			}
			if _, err := tx.Exec(ctx, `UPDATE accounts SET suspended_at=NULL WHERE id=$1`, id); err != nil {
				return err
			}
		case "revoke":
		default:
			return ErrAccessAction
		}
		if action != "reactivate" {
			if err := revokeAccountAccess(ctx, tx, id); err != nil {
				return err
			}
		}
		_, err = tx.Exec(ctx, `INSERT INTO account_access_audit(account_id, actor, action) VALUES ($1,$2,$3)`, id, actor, action)
		return err
	})
}

// The account lock also serializes session creation and device enrollment.
// Updating the device rows serializes revocation with in-flight device writes.
func revokeAccountAccess(ctx context.Context, tx pgx.Tx, id int64) error {
	for _, statement := range []string{
		`UPDATE devices SET revoked_at=clock_timestamp() WHERE account_id=$1 AND revoked_at IS NULL`,
		`DELETE FROM device_authorizations WHERE account_id=$1`,
		`DELETE FROM device_pairings WHERE account_id=$1`,
		`DELETE FROM account_grants WHERE account_id=$1`,
		`UPDATE accounts SET email_verification_digest=NULL, email_verification_expires_at=NULL WHERE id=$1`,
		`DELETE FROM oidc_flows WHERE link_account_id=$1`,
		`DELETE FROM passkey_flows f USING browser_sessions s WHERE f.session_digest=s.token_digest AND s.account_id=$1`,
		`DELETE FROM browser_sessions WHERE account_id=$1`,
	} {
		if _, err := tx.Exec(ctx, statement, id); err != nil {
			return err
		}
	}
	return nil
}

func requireBrowserSession(ctx context.Context, tx pgx.Tx, accountID int64, session string) error {
	var active bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM browser_sessions s JOIN accounts a ON a.id=s.account_id
		WHERE s.account_id=$1 AND s.token_digest=$2 AND s.expires_at>now() AND a.suspended_at IS NULL AND `+browserMFAAllowed+`)`,
		accountID, digest(session)).Scan(&active)
	if err != nil {
		return err
	}
	if !active {
		return ErrSession
	}
	return nil
}
