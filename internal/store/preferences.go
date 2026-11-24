package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

type Preferences struct {
	Revision int64             `json:"revision"`
	Values   map[string]string `json:"values"`
}

type PreferenceOwner struct {
	AccountID   int64
	DeviceToken string
}

func (o PreferenceOwner) account(ctx context.Context, tx pgx.Tx) (int64, error) {
	if o.AccountID > 0 {
		return o.AccountID, nil
	}
	account, _, err := deviceAccount(ctx, tx, o.DeviceToken)
	return account.ID, err
}

func (s *Store) Preferences(ctx context.Context, owner PreferenceOwner) (Preferences, error) {
	prefs := Preferences{Values: map[string]string{}}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		id, err := owner.account(ctx, tx)
		if err != nil {
			return err
		}
		err = tx.QueryRow(ctx, `SELECT revision,preferences FROM account_preferences WHERE account_id=$1`, id).
			Scan(&prefs.Revision, &prefs.Values)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	return prefs, err
}

func (s *Store) PatchPreferences(ctx context.Context, owner PreferenceOwner, revision int64, edits map[string]*string) (Preferences, bool, error) {
	var prefs Preferences
	var conflict bool
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// The bearer lookup updates last contact and locks the device row.
		// Revocation and a preference write on that device cannot pass each other.
		id, err := owner.account(ctx, tx)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO account_preferences(account_id) VALUES ($1) ON CONFLICT DO NOTHING`, id); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT revision,preferences FROM account_preferences WHERE account_id=$1 FOR UPDATE`, id).
			Scan(&prefs.Revision, &prefs.Values); err != nil {
			return err
		}
		if prefs.Revision != revision {
			conflict = true
			return nil
		}
		changed := false
		for key, value := range edits {
			current, exists := prefs.Values[key]
			if value == nil {
				delete(prefs.Values, key)
				changed = changed || exists
			} else if !exists || *value != current {
				prefs.Values[key] = *value
				changed = true
			}
		}
		if !changed {
			return nil
		}
		prefs.Revision++
		_, err = tx.Exec(ctx, `UPDATE account_preferences SET revision=$2,preferences=$3 WHERE account_id=$1`,
			id, prefs.Revision, prefs.Values)
		return err
	})
	return prefs, conflict, err
}
