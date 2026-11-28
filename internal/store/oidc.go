package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

var ErrOIDCLink = errors.New("the provider identity or account is already linked")

type OIDCFlow struct {
	Nonce           string
	Verifier        string
	ApprovalRequest string
	LinkAccountID   *int64
}

func (s *Store) StartOIDCFlow(ctx context.Context, issuer, clientID, state, browser, session string, flow OIDCFlow) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM oidc_flows WHERE expires_at <= now()`); err != nil {
			return err
		}
		var sessionDigest []byte
		if flow.LinkAccountID != nil {
			sessionDigest = digest(session)
		}
		_, err := tx.Exec(ctx, `INSERT INTO oidc_flows
			(state_digest,browser_digest,issuer,client_id,nonce,code_verifier,approval_request,link_account_id,link_session_digest,expires_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,now()+interval '10 minutes')`,
			digest(state), digest(browser), issuer, clientID, flow.Nonce, flow.Verifier, flow.ApprovalRequest, flow.LinkAccountID, sessionDigest)
		return err
	})
}

func (s *Store) ConsumeOIDCFlow(ctx context.Context, issuer, clientID, state, browser, session string) (OIDCFlow, error) {
	if !ValidToken(state) || !ValidToken(browser) {
		return OIDCFlow{}, ErrGrant
	}
	var flow OIDCFlow
	err := s.pool.QueryRow(ctx, `DELETE FROM oidc_flows
		WHERE state_digest=$1 AND browser_digest=$2 AND issuer=$3 AND client_id=$4 AND expires_at>now()
		AND (link_session_digest IS NULL OR link_session_digest=$5)
		RETURNING nonce,code_verifier,approval_request,link_account_id`,
		digest(state), digest(browser), issuer, clientID, digest(session)).
		Scan(&flow.Nonce, &flow.Verifier, &flow.ApprovalRequest, &flow.LinkAccountID)
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrGrant
	}
	return flow, err
}

func (s *Store) OIDCLinked(ctx context.Context, accountID int64, issuer string) (bool, error) {
	var linked bool
	err := s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM oidc_identities WHERE account_id=$1 AND issuer=$2)`,
		accountID, issuer).Scan(&linked)
	return linked, err
}

func (s *Store) LinkOIDCIdentity(ctx context.Context, accountID int64, session, issuer, subject string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockAccounts(ctx, tx); err != nil {
			return err
		}
		result, err := tx.Exec(ctx, `INSERT INTO oidc_identities(issuer,subject,account_id)
			SELECT $1,$2,s.account_id FROM browser_sessions s JOIN accounts a ON a.id=s.account_id
			WHERE s.account_id=$3 AND s.token_digest=$4 AND s.expires_at>now() AND a.suspended_at IS NULL AND `+browserMFAAllowed, issuer, subject, accountID, digest(session))
		var databaseError *pgconn.PgError
		switch {
		case errors.As(err, &databaseError) && databaseError.Code == "23505":
			return ErrOIDCLink
		case err != nil:
			return err
		case result.RowsAffected() == 0:
			return ErrAccount
		default:
			return nil
		}
	})
}

func (s *Store) UnlinkOIDCIdentity(ctx context.Context, accountID int64, issuer, verifiedHash string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockAccounts(ctx, tx); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `DELETE FROM oidc_identities i USING accounts a
			WHERE i.account_id=$1 AND i.issuer=$2 AND a.id=i.account_id AND a.password_hash=$3`, accountID, issuer, verifiedHash)
		return err
	})
}

func (s *Store) StartOIDCSession(ctx context.Context, issuer, subject, previous string, expires time.Time) (string, error) {
	token := NewToken()
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockAccounts(ctx, tx); err != nil {
			return err
		}
		var id int64
		err := tx.QueryRow(ctx, `SELECT a.id FROM oidc_identities i JOIN accounts a ON a.id=i.account_id
			WHERE i.issuer=$1 AND i.subject=$2 AND a.suspended_at IS NULL`, issuer, subject).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrAccount
		}
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM browser_sessions
			WHERE token_digest=$1 OR (account_id=$2 AND expires_at<=now())`, digest(previous), id); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO browser_sessions(token_digest,account_id,expires_at,primary_at) VALUES($1,$2,$3,now())`,
			digest(token), id, expires)
		return err
	})
	if err != nil {
		return "", err
	}
	return token, nil
}
