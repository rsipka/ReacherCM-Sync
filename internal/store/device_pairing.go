package store

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

var ErrPairingPending = errors.New("device pairing is waiting for approval")

type DevicePairing struct {
	ID       string
	Code     string
	Label    string
	Platform string
	Approved bool
}

func (s *Store) BeginDevicePairing(ctx context.Context, accountID int64, session string) (string, string, error) {
	id, secret := NewToken(), NewToken()
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockAccounts(ctx, tx); err != nil {
			return err
		}
		if err := requireBrowserSession(ctx, tx, accountID, session); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM device_pairings WHERE expires_at<=now()`); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO device_pairings(id,account_id,secret_digest,expires_at)
			VALUES ($1,$2,$3,now()+interval '5 minutes')
			ON CONFLICT (account_id) DO UPDATE SET id=excluded.id,secret_digest=excluded.secret_digest,
				proof_digest=NULL,verification_code=NULL,label=NULL,platform=NULL,approved=false,expires_at=excluded.expires_at`,
			id, accountID, digest(secret))
		return err
	})
	return id, secret, err
}

func (s *Store) DevicePairing(ctx context.Context, accountID int64, id string) (DevicePairing, error) {
	pair := DevicePairing{ID: id}
	err := s.pool.QueryRow(ctx, `SELECT COALESCE(verification_code,''),COALESCE(label,''),COALESCE(platform,''),approved
		FROM device_pairings WHERE id=$1 AND account_id=$2 AND expires_at>now()`, id, accountID).
		Scan(&pair.Code, &pair.Label, &pair.Platform, &pair.Approved)
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrGrant
	}
	return pair, err
}

func (s *Store) ClaimDevicePairing(ctx context.Context, secret, proof, label, platform string) (string, error) {
	sum := sha256.Sum256([]byte(secret + proof))
	code := fmt.Sprintf("%06d", binary.BigEndian.Uint32(sum[:4])%1_000_000)
	result, err := s.pool.Exec(ctx, `UPDATE device_pairings SET proof_digest=$2,verification_code=$3,label=$4,platform=$5
		WHERE secret_digest=$1 AND proof_digest IS NULL AND expires_at>now()`, digest(secret), digest(proof), code, label, platform)
	if err == nil && result.RowsAffected() != 1 {
		err = ErrGrant
	}
	return code, err
}

func (s *Store) DecideDevicePairing(ctx context.Context, accountID int64, id, code string, approve bool) error {
	if !approve {
		result, err := s.pool.Exec(ctx, `DELETE FROM device_pairings WHERE id=$1 AND account_id=$2`, id, accountID)
		if err == nil && result.RowsAffected() != 1 {
			err = ErrGrant
		}
		return err
	}
	result, err := s.pool.Exec(ctx, `UPDATE device_pairings SET approved=true
		WHERE id=$1 AND account_id=$2 AND verification_code=$3 AND expires_at>now() AND NOT approved`, id, accountID, code)
	if err == nil && result.RowsAffected() != 1 {
		err = ErrGrant
	}
	return err
}

func (s *Store) RedeemDevicePairing(ctx context.Context, secret, proof string) (DeviceTokens, error) {
	secretDigest, proofDigest := digest(secret), digest(proof)
	var approved bool
	err := s.pool.QueryRow(ctx, `SELECT approved FROM device_pairings
		WHERE secret_digest=$1 AND proof_digest=$2 AND expires_at>now()`, secretDigest, proofDigest).Scan(&approved)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return DeviceTokens{}, ErrGrant
	case err != nil:
		return DeviceTokens{}, err
	case !approved:
		return DeviceTokens{}, ErrPairingPending
	}

	var tokens DeviceTokens
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockAccounts(ctx, tx); err != nil {
			return err
		}
		// Recheck approval and expiry while consuming the grant.
		var accountID int64
		var label, platform string
		err := tx.QueryRow(ctx, `DELETE FROM device_pairings WHERE secret_digest=$1 AND proof_digest=$2
			AND expires_at>statement_timestamp() AND approved RETURNING account_id,label,platform`, secretDigest, proofDigest).
			Scan(&accountID, &label, &platform)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrGrant
		}
		if err != nil {
			return err
		}
		tokens, err = enrollDevice(ctx, tx, accountID, label, platform)
		return err
	})
	return tokens, err
}
