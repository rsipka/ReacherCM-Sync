package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

var (
	ErrEmailVerificationRate = errors.New("email verification was requested recently")
	ErrEmailVerificationCode = errors.New("email verification code is invalid or expired")
)

func (s *Store) BeginAccountEmailVerification(ctx context.Context, accountID int64, session, email, code string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockAccounts(ctx, tx); err != nil {
			return err
		}
		if err := requireBrowserSession(ctx, tx, accountID, session); err != nil {
			return err
		}
		result, err := tx.Exec(ctx, `UPDATE accounts SET pending_email=$2,
			email_verification_digest=$3, email_verification_expires_at=now()+interval '15 minutes',
			email_verification_sent_at=now()
			WHERE id=$1 AND mfa_method<>'email'
			  AND (email_verification_sent_at IS NULL OR email_verification_sent_at<=now()-interval '1 minute')`, accountID, email, digest(code))
		if err == nil && result.RowsAffected() == 0 {
			return ErrEmailVerificationRate
		}
		return err
	})
}

// Resolve the public link by digest before entering the account transaction.
func (s *Store) VerifyAccountEmailLink(ctx context.Context, code string) error {
	if !ValidToken(code) {
		return ErrEmailVerificationCode
	}
	var id int64
	err := s.pool.QueryRow(ctx, `SELECT id FROM accounts
		WHERE email_verification_digest=$1 AND email_verification_expires_at>now()
		  AND suspended_at IS NULL AND mfa_method<>'email'`, digest(code)).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrEmailVerificationCode
	}
	if err != nil {
		return err
	}
	return s.VerifyAccountEmail(ctx, id, code)
}

func (s *Store) VerifyAccountEmail(ctx context.Context, accountID int64, code string) error {
	if !ValidToken(code) {
		return ErrEmailVerificationCode
	}
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// Serialize with enrollment in email MFA, which binds its challenge
		// to the verified address.
		if err := lockAccounts(ctx, tx); err != nil {
			return err
		}
		result, err := tx.Exec(ctx, `UPDATE accounts SET email=pending_email, pending_email=NULL,
			email_verification_digest=NULL, email_verification_expires_at=NULL
			WHERE id=$1 AND suspended_at IS NULL AND mfa_method<>'email'
			  AND pending_email IS NOT NULL AND email_verification_digest=$2 AND email_verification_expires_at>now()`,
			accountID, digest(code))
		if err != nil {
			return err
		}
		if result.RowsAffected() == 0 {
			return ErrEmailVerificationCode
		}
		return revokeEmailedPasswordResets(ctx, tx, accountID)
	})
}

func (s *Store) RemoveAccountEmail(ctx context.Context, accountID int64, session string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockAccounts(ctx, tx); err != nil {
			return err
		}
		if err := requireBrowserSession(ctx, tx, accountID, session); err != nil {
			return err
		}
		result, err := tx.Exec(ctx, `UPDATE accounts SET email=NULL, pending_email=NULL,
			email_verification_digest=NULL, email_verification_expires_at=NULL
			WHERE id=$1 AND suspended_at IS NULL AND mfa_method<>'email'`, accountID)
		if err != nil {
			return err
		}
		if result.RowsAffected() == 0 {
			return ErrMFAEmail
		}
		return revokeEmailedPasswordResets(ctx, tx, accountID)
	})
}

func revokeEmailedPasswordResets(ctx context.Context, tx pgx.Tx, accountID int64) error {
	_, err := tx.Exec(ctx, `DELETE FROM account_grants WHERE account_id=$1 AND purpose='reset' AND email_delivery`, accountID)
	return err
}
