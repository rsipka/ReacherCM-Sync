package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

var (
	ErrMFACode  = errors.New("invalid or expired two-factor code")
	ErrMFARate  = errors.New("two-factor rate limit")
	ErrMFAEmail = errors.New("email address is used for two-factor authentication")
)

// Both the browser entry points and transactions that consume browser sessions
// must enforce the same policy. Only a verified TOTP factor satisfies admin access.
const browserMFAAllowed = `((NOT a.server_admin AND a.mfa_method='') OR
	(a.mfa_method<>'' AND s.mfa_verified=a.mfa_method AND (NOT a.server_admin OR a.mfa_method='totp')))`

type BrowserMFA struct {
	Account
	Method, Verified, Challenge string
	Secret, ChallengeSecret     []byte
	LastStep                    int64
}

func (m BrowserMFA) NeedsVerification() bool { return m.Method != "" && m.Method != m.Verified }
func (m BrowserMFA) NeedsEnrollment() bool {
	return m.ServerAdmin && m.Method != "totp" && !m.NeedsVerification()
}
func (m BrowserMFA) canEnroll() bool { return m.Method == "" || m.NeedsEnrollment() }

type mfaQuerier interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func browserMFA(ctx context.Context, db mfaQuerier, session string) (BrowserMFA, error) {
	var m BrowserMFA
	if !ValidToken(session) {
		return m, ErrAccount
	}
	// An incomplete sign-in lasts ten minutes. Old pre-MFA sessions can access
	// this state only while they still qualify as fully signed in.
	err := db.QueryRow(ctx, `SELECT a.id,a.username,COALESCE(a.email,''),a.server_admin,
		a.portal_theme,a.mfa_method,s.mfa_verified,a.mfa_secret,a.mfa_last_step,
		CASE WHEN c.active THEN s.mfa_challenge ELSE '' END,
		CASE WHEN c.active THEN s.mfa_challenge_secret END
		FROM browser_sessions s JOIN accounts a ON a.id=s.account_id
		CROSS JOIN LATERAL (SELECT s.mfa_challenge_expires > now()
		  AND (s.mfa_challenge <> 'email' OR s.mfa_challenge_email=a.email) AS active) c
		WHERE s.token_digest=$1 AND s.expires_at>now() AND a.suspended_at IS NULL
		AND (s.primary_at>now()-interval '10 minutes' OR `+browserMFAAllowed+`)`, digest(session)).
		Scan(&m.ID, &m.Username, &m.Email, &m.ServerAdmin, &m.PortalTheme, &m.Method, &m.Verified, &m.Secret, &m.LastStep, &m.Challenge, &m.ChallengeSecret)
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrAccount
	}
	return m, err
}

func (s *Store) BrowserMFA(ctx context.Context, session string) (BrowserMFA, error) {
	return browserMFA(ctx, s.pool, session)
}

func (s *Store) StartMFAChallenge(ctx context.Context, session, method, email string, secret []byte) (bool, error) {
	saved := false
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockAccounts(ctx, tx); err != nil {
			return err
		}
		m, err := browserMFA(ctx, tx, session)
		if err != nil {
			return err
		}
		switch method {
		case "totp":
			if !m.canEnroll() {
				return ErrAccount
			}
			if m.Challenge == method {
				return nil
			}
		case "email":
			if email == "" || m.Email != email ||
				!(m.NeedsVerification() && m.Method == method || m.canEnroll() && !m.ServerAdmin) {
				return ErrAccount
			}
			result, err := tx.Exec(ctx, `UPDATE accounts SET mfa_email_sent=now() WHERE id=$1
				AND (mfa_email_sent IS NULL OR mfa_email_sent<=now()-interval '1 minute')`, m.ID)
			if err != nil {
				return err
			}
			if result.RowsAffected() == 0 {
				return ErrMFARate
			}
		default:
			return ErrAccount
		}
		result, err := tx.Exec(ctx, `UPDATE browser_sessions SET mfa_challenge=$2,mfa_challenge_secret=$3,
			mfa_challenge_email=NULLIF($4,''),mfa_challenge_expires=now()+interval '5 minutes'
			WHERE token_digest=$1`, digest(session), method, secret, email)
		saved = err == nil && result.RowsAffected() == 1
		return err
	})
	return saved, err
}

// FinishBrowserMFA verifies and consumes a code, then rotates the session in
// the same transaction. verify returns the matched TOTP step, or -1 for email.
func (s *Store) FinishBrowserMFA(ctx context.Context, session, method, recoveryCode string, recoveryCodes []string,
	verify func(BrowserMFA) (int64, bool, error)) (string, error) {
	token := NewToken()
	accepted := false
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockAccounts(ctx, tx); err != nil {
			return err
		}
		m, err := browserMFA(ctx, tx, session)
		if err != nil {
			return err
		}
		enroll := !m.NeedsVerification()
		if enroll && (!m.canEnroll() || m.Challenge != method || m.ServerAdmin && method != "totp") ||
			!enroll && m.Method != method || method != "totp" && method != "email" {
			return ErrAccount
		}
		result, err := tx.Exec(ctx, `UPDATE accounts SET
			mfa_attempts=CASE WHEN mfa_attempt_window>now() THEN mfa_attempts+1 ELSE 1 END,
			mfa_attempt_window=CASE WHEN mfa_attempt_window>now() THEN mfa_attempt_window ELSE now()+interval '5 minutes' END
			WHERE id=$1 AND (mfa_attempt_window IS NULL OR mfa_attempt_window<=now() OR mfa_attempts<10)`, m.ID)
		if err != nil {
			return err
		}
		if result.RowsAffected() == 0 {
			return ErrMFARate
		}
		step := int64(-1)
		if !enroll && recoveryCode != "" {
			used, err := tx.Exec(ctx, `DELETE FROM mfa_recovery_codes WHERE account_id=$1 AND code_digest=$2`, m.ID, digest(recoveryCode))
			if err != nil {
				return err
			}
			if used.RowsAffected() == 0 {
				return nil
			}
		} else {
			var match bool
			step, match, err = verify(m)
			if err != nil || !match || !enroll && method == "totp" && step <= m.LastStep {
				return err
			}
		}
		if enroll {
			var secret []byte
			if method == "totp" {
				secret = m.ChallengeSecret
			}
			if _, err := tx.Exec(ctx, `UPDATE accounts SET mfa_method=$2,mfa_secret=$3,mfa_last_step=$4 WHERE id=$1`, m.ID, method, secret, step); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `DELETE FROM mfa_recovery_codes WHERE account_id=$1`, m.ID); err != nil {
				return err
			}
			for _, code := range recoveryCodes {
				if _, err := tx.Exec(ctx, `INSERT INTO mfa_recovery_codes(account_id,code_digest) VALUES($1,$2)`, m.ID, digest(code)); err != nil {
					return err
				}
			}
		} else if step >= 0 {
			if _, err := tx.Exec(ctx, `UPDATE accounts SET mfa_last_step=$2 WHERE id=$1`, m.ID, step); err != nil {
				return err
			}
		}
		result, err = tx.Exec(ctx, `WITH previous AS (
			DELETE FROM browser_sessions WHERE token_digest=$1 AND expires_at>now()
			RETURNING account_id,expires_at,primary_at
		) INSERT INTO browser_sessions(token_digest, account_id, expires_at, primary_at, mfa_verified)
		  SELECT $2,account_id,expires_at,primary_at,$3 FROM previous`, digest(session), digest(token), method)
		if err != nil {
			return err
		}
		if result.RowsAffected() == 0 {
			return ErrAccount
		}
		if enroll {
			if _, err := tx.Exec(ctx, `DELETE FROM browser_sessions WHERE account_id=$1 AND token_digest<>$2`, m.ID, digest(token)); err != nil {
				return err
			}
		}
		accepted = true
		return nil
	})
	if err != nil {
		return "", err
	}
	if !accepted {
		return "", ErrMFACode
	}
	return token, nil
}

func (s *Store) RemoveBrowserMFA(ctx context.Context, accountID int64, session, verifiedHash string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockAccounts(ctx, tx); err != nil {
			return err
		}
		if err := requireBrowserSession(ctx, tx, accountID, session); err != nil {
			return err
		}
		var id int64
		err := tx.QueryRow(ctx, `SELECT id FROM accounts WHERE id=$1 AND password_hash=$2 AND mfa_method<>''`,
			accountID, verifiedHash).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrAccount
		}
		if err != nil {
			return err
		}
		return clearBrowserMFA(ctx, tx, id)
	})
}

func (s *Store) ResetBrowserMFA(ctx context.Context, username string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockAccounts(ctx, tx); err != nil {
			return err
		}
		var id int64
		err := tx.QueryRow(ctx, `SELECT id FROM accounts WHERE username=$1`, username).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrAccount
		}
		if err != nil {
			return err
		}
		return clearBrowserMFA(ctx, tx, id)
	})
}

func clearBrowserMFA(ctx context.Context, tx pgx.Tx, accountID int64) error {
	for _, query := range []string{
		`UPDATE accounts SET mfa_method='',mfa_secret=NULL,mfa_last_step=-1,mfa_attempts=0,
			mfa_attempt_window=NULL,mfa_email_sent=NULL WHERE id=$1`,
		`DELETE FROM mfa_recovery_codes WHERE account_id=$1`,
		`DELETE FROM browser_sessions WHERE account_id=$1`,
	} {
		if _, err := tx.Exec(ctx, query, accountID); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) UpdateAccountEmail(ctx context.Context, accountID int64, email string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockAccounts(ctx, tx); err != nil {
			return err
		}
		result, err := tx.Exec(ctx, `UPDATE accounts SET email=NULLIF($2,'') WHERE id=$1
			AND (mfa_method<>'email' OR email=$2)`, accountID, email)
		if err == nil && result.RowsAffected() == 0 {
			return ErrMFAEmail
		}
		return err
	})
}
