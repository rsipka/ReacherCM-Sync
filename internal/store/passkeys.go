package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const MaxPasskeys = 12

var (
	ErrPasskeyLimit     = errors.New("account already has the maximum number of passkeys")
	ErrPasskeyDuplicate = errors.New("passkey is already registered")
)

type Passkey struct {
	ID         int64
	Label      string
	CreatedAt  time.Time
	LastUsedAt *time.Time
	Data       []byte
}

type PasskeyOwner struct {
	AccountID int64
	Username  string
	Handle    []byte
	Revision  int64
	Data      []byte
}

func (s *Store) PasskeyHandle(ctx context.Context, accountID int64) ([]byte, error) {
	var handle []byte
	err := s.pool.QueryRow(ctx, `SELECT uuid_send(passkey_handle) FROM accounts WHERE id=$1`, accountID).Scan(&handle)
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrAccount
	}
	return handle, err
}

func (s *Store) Passkeys(ctx context.Context, accountID int64, rpID string) ([]Passkey, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, label, created_at, last_used_at, credential
		FROM passkeys WHERE account_id=$1 AND rp_id=$2 ORDER BY created_at, id`, accountID, rpID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Passkey])
}

func (s *Store) PasskeyOwner(ctx context.Context, id []byte, rpID string) (PasskeyOwner, error) {
	var owner PasskeyOwner
	err := s.pool.QueryRow(ctx, `SELECT a.id, a.username, uuid_send(a.passkey_handle), p.revision, p.credential
		FROM passkeys p JOIN accounts a ON a.id=p.account_id WHERE p.credential_id=$1 AND p.rp_id=$2 AND a.suspended_at IS NULL`, id, rpID).
		Scan(&owner.AccountID, &owner.Username, &owner.Handle, &owner.Revision, &owner.Data)
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrAccount
	}
	return owner, err
}

func (s *Store) SavePasskeyFlow(ctx context.Context, token, browser, session, purpose string, state []byte, expires time.Time) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM passkey_flows WHERE expires_at<=now()`); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO passkey_flows(flow_digest,browser_digest,session_digest,purpose,state,expires_at)
			VALUES($1,$2,$3,$4,$5,$6)`, digest(token), digest(browser), digest(session), purpose, state, expires)
		return err
	})
}

func (s *Store) TakePasskeyFlow(ctx context.Context, token, browser, session, purpose string) ([]byte, error) {
	if !ValidToken(token) || !ValidToken(browser) {
		return nil, ErrGrant
	}
	var state []byte
	err := s.pool.QueryRow(ctx, `DELETE FROM passkey_flows WHERE flow_digest=$1 AND browser_digest=$2
		AND session_digest=$3 AND purpose=$4 AND expires_at>now() RETURNING state`,
		digest(token), digest(browser), digest(session), purpose).Scan(&state)
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrGrant
	}
	return state, err
}

func (s *Store) AddPasskey(ctx context.Context, accountID int64, session, rpID, label string, id, data []byte) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockAccounts(ctx, tx); err != nil {
			return err
		}
		var count int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM passkeys WHERE account_id=$1 AND rp_id=$2`, accountID, rpID).Scan(&count); err != nil {
			return err
		}
		if count >= MaxPasskeys {
			return ErrPasskeyLimit
		}
		result, err := tx.Exec(ctx, `INSERT INTO passkeys(credential_id,account_id,rp_id,label,credential)
			SELECT $1,s.account_id,$4,$5,$6 FROM browser_sessions s JOIN accounts a ON a.id=s.account_id
			WHERE s.account_id=$2 AND s.token_digest=$3 AND s.expires_at>now() AND a.suspended_at IS NULL AND `+browserMFAAllowed,
			id, accountID, digest(session), rpID, label, data)
		var conflict *pgconn.PgError
		switch {
		case errors.As(err, &conflict) && conflict.Code == "23505":
			return ErrPasskeyDuplicate
		case err != nil:
			return err
		case result.RowsAffected() == 0:
			return ErrAccount
		default:
			return nil
		}
	})
}

func (s *Store) RemovePasskey(ctx context.Context, accountID, id int64, verifiedHash string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockAccounts(ctx, tx); err != nil {
			return err
		}
		result, err := tx.Exec(ctx, `DELETE FROM passkeys p USING accounts a
			WHERE p.account_id=$1 AND p.id=$2 AND a.id=p.account_id AND a.password_hash=$3`,
			accountID, id, verifiedHash)
		if err == nil && result.RowsAffected() == 0 {
			return ErrAccount
		}
		return err
	})
}

func (s *Store) StartPasskeySession(ctx context.Context, owner PasskeyOwner, id, data []byte, previous string, expires time.Time) (string, error) {
	token := NewToken()
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockAccounts(ctx, tx); err != nil {
			return err
		}
		result, err := tx.Exec(ctx, `UPDATE passkeys p SET credential=$1, last_used_at=now(), revision=p.revision+1
			FROM accounts a WHERE p.credential_id=$2 AND p.account_id=$3 AND p.revision=$4
			AND a.id=p.account_id AND a.suspended_at IS NULL`, data, id, owner.AccountID, owner.Revision)
		if err != nil {
			return err
		}
		if result.RowsAffected() == 0 {
			return ErrAccount
		}
		if _, err := tx.Exec(ctx, `DELETE FROM browser_sessions WHERE token_digest=$1 OR (account_id=$2 AND expires_at<=now())`,
			digest(previous), owner.AccountID); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO browser_sessions(token_digest,account_id,expires_at,primary_at) VALUES($1,$2,$3,now())`,
			digest(token), owner.AccountID, expires)
		return err
	})
	if err != nil {
		return "", err
	}
	return token, nil
}
