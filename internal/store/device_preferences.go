package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

type DevicePreferenceReport struct {
	SyncEnabled      bool              `json:"syncEnabled"`
	ShareLocalValues bool              `json:"shareLocalValues"`
	Modes            map[string]string `json:"modes"`
	LocalValues      map[string]string `json:"localValues"`
}

type DevicePreferences struct {
	Device
	Report     *DevicePreferenceReport
	ReportedAt *time.Time
}

func (s *Store) ReportDevicePreferences(ctx context.Context, token string, report DevicePreferenceReport) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// Device authorization locks the row and serializes this write with revocation.
		_, id, err := deviceAccount(ctx, tx, token)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE devices SET preference_report=$2, preference_reported_at=now() WHERE id=$1`, id, report)
		return err
	})
}

func (s *Store) DevicePreferences(ctx context.Context, accountID int64, id string) (DevicePreferences, error) {
	var device DevicePreferences
	err := s.pool.QueryRow(ctx, `SELECT id,label,platform,enrolled_at,last_contact_at,preference_report,preference_reported_at
		FROM devices WHERE id=$1 AND account_id=$2 AND revoked_at IS NULL`, id, accountID).
		Scan(&device.ID, &device.Label, &device.Platform, &device.Enrolled, &device.LastContact, &device.Report, &device.ReportedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrDevice
	}
	return device, err
}
