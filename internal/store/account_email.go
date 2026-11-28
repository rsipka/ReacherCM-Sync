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

func (s *Store) BeginAccountEmailVerification(ctx context.Context, accountID int64, email, code string) error {
	result, err := s.pool.Exec(ctx, `UPDATE accounts SET pending_email=$2,
		email_verification_digest=$3, email_verification_expires_at=now()+interval '15 minutes',
		email_verification_sent_at=now()
		WHERE id=$1 AND suspended_at IS NULL AND mfa_method<>'email'
		  AND (email_verification_sent_at IS NULL OR email_verification_sent_at<=now()-interval '1 minute')`, accountID, email, digest(code))
	if err == nil && result.RowsAffected() == 0 {
		return ErrEmailVerificationRate
	}
	return err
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
		if err == nil && result.RowsAffected() == 0 {
			return ErrEmailVerificationCode
		}
		return err
	})
}

func (s *Store) RemoveAccountEmail(ctx context.Context, accountID int64) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockAccounts(ctx, tx); err != nil {
			return err
		}
		result, err := tx.Exec(ctx, `UPDATE accounts SET email=NULL, pending_email=NULL,
			email_verification_digest=NULL, email_verification_expires_at=NULL
			WHERE id=$1 AND suspended_at IS NULL AND mfa_method<>'email'`, accountID)
		if err == nil && result.RowsAffected() == 0 {
			return ErrMFAEmail
		}
		return err
	})
}
