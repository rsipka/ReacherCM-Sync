package store

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

var ErrMobileAuthorizationDenied = errors.New("mobile authorization was denied")

const MobileAuthorizationTarget = "urn:reachercm:mobile"

// WebPlatform marks a browser signed in through the web app. Such a device
// keeps working only while its account has two-factor sign-in or a passkey.
const WebPlatform = "Web"

const AccessLifetime = 15 * time.Minute
const refreshLifetime = 30 * 24 * time.Hour

var ErrDevice = errors.New("device not found")
var ErrDeviceToken = errors.New("invalid, expired, or revoked device token")

type Device struct {
	ID          string     `json:"id"`
	Label       string     `json:"label"`
	Platform    string     `json:"platform"`
	Enrolled    time.Time  `json:"enrolled_at"`
	LastContact *time.Time `json:"last_contact_at"`
}

type DeviceTokens struct {
	Access    string `json:"access_token"`
	Refresh   string `json:"refresh_token"`
	DeviceID  string `json:"device_id"`
	ExpiresIn int    `json:"expires_in"`
	TokenType string `json:"token_type"`
}

type Authorization struct {
	ID          string
	RedirectURI string
	State       string
	Challenge   string
	Label       string
	Platform    string
}

func (s *Store) BeginAuthorization(ctx context.Context, a Authorization, browser string) (string, error) {
	a.ID = NewToken()
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM device_authorizations WHERE expires_at <= now()`); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO device_authorizations
			(id, browser_digest, redirect_uri, client_state, challenge, label, platform, expires_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,now() + interval '10 minutes')`,
			a.ID, digest(browser), a.RedirectURI, a.State, a.Challenge, a.Label, a.Platform)
		return err
	})
	return a.ID, err
}

func (s *Store) Authorization(ctx context.Context, id, browser string) (Authorization, error) {
	if !ValidToken(id) || !ValidToken(browser) {
		return Authorization{}, ErrGrant
	}
	a := Authorization{ID: id}
	err := s.pool.QueryRow(ctx, `SELECT redirect_uri, client_state, label, platform FROM device_authorizations
		WHERE id=$1 AND browser_digest=$2 AND code_digest IS NULL AND expires_at > now() AND NOT mobile_denied`,
		id, digest(browser)).Scan(&a.RedirectURI, &a.State, &a.Label, &a.Platform)
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrGrant
	}
	return a, err
}

func (s *Store) DecideAuthorization(ctx context.Context, id, browser, session string, accountID int64, approve bool) (Authorization, string, error) {
	if !ValidToken(id) || !ValidToken(browser) {
		return Authorization{}, "", ErrGrant
	}
	a := Authorization{ID: id}
	var code string
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockAccounts(ctx, tx); err != nil {
			return err
		}
		if err := requireBrowserSession(ctx, tx, accountID, session); err != nil {
			return err
		}
		var row pgx.Row
		if !approve {
			err := tx.QueryRow(ctx, `UPDATE device_authorizations SET mobile_denied=true, expires_at=now()+interval '2 minutes'
				WHERE id=$1 AND browser_digest=$2 AND code_digest IS NULL AND expires_at>now()
					AND redirect_uri=$3 AND NOT mobile_denied
				RETURNING redirect_uri, client_state`, id, digest(browser), MobileAuthorizationTarget).Scan(&a.RedirectURI, &a.State)
			if !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
		}
		if approve {
			code = NewToken()
			row = tx.QueryRow(ctx, `UPDATE device_authorizations SET
				code_digest=$3, account_id=$4, expires_at=now() + interval '2 minutes'
				WHERE id=$1 AND browser_digest=$2 AND code_digest IS NULL AND expires_at > now() AND NOT mobile_denied
				RETURNING redirect_uri, client_state`, id, digest(browser), digest(code), accountID)
		} else {
			row = tx.QueryRow(ctx, `DELETE FROM device_authorizations
				WHERE id=$1 AND browser_digest=$2 AND code_digest IS NULL AND expires_at > now() AND NOT mobile_denied
				RETURNING redirect_uri, client_state`, id, digest(browser))
		}
		err := row.Scan(&a.RedirectURI, &a.State)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrGrant
		}
		return err
	})
	return a, code, err
}

func (s *Store) ExchangeAuthorization(ctx context.Context, code, redirect, challenge string) (DeviceTokens, error) {
	if !ValidToken(code) {
		return DeviceTokens{}, ErrGrant
	}
	if err := s.pruneDeviceTokens(ctx); err != nil {
		return DeviceTokens{}, err
	}
	var tokens DeviceTokens
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockAccounts(ctx, tx); err != nil {
			return err
		}
		var accountID int64
		var label, platform string
		err := tx.QueryRow(ctx, `DELETE FROM device_authorizations WHERE code_digest=$1
			AND redirect_uri=$2 AND challenge=$3 AND expires_at > now()
			RETURNING account_id, label, platform`, digest(code), redirect, challenge).Scan(&accountID, &label, &platform)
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

// Redeem only the browser-approved request bound to this app's verifier.
func (s *Store) RedeemMobileAuthorization(ctx context.Context, state, challenge string) (DeviceTokens, error) {
	const lookup = `SELECT account_id, label, platform, mobile_denied FROM device_authorizations
		WHERE redirect_uri=$1 AND client_state=$2 AND challenge=$3 AND expires_at>statement_timestamp()
			AND (mobile_denied OR account_id IS NOT NULL)
		ORDER BY mobile_denied DESC, id LIMIT 1`
	var label, platform string
	var accountID *int64
	read := func(row pgx.Row) error {
		var denied bool
		err := row.Scan(&accountID, &label, &platform, &denied)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			// The browser may still be opening the approval page.
			return ErrPairingPending
		case err != nil:
			return err
		case denied:
			return ErrMobileAuthorizationDenied
		default:
			return nil
		}
	}
	if err := read(s.pool.QueryRow(ctx, lookup, MobileAuthorizationTarget, state, challenge)); err != nil {
		return DeviceTokens{}, err
	}

	var tokens DeviceTokens
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockAccounts(ctx, tx); err != nil {
			return err
		}
		if err := read(tx.QueryRow(ctx, lookup+" FOR UPDATE", MobileAuthorizationTarget, state, challenge)); err != nil {
			return err
		}
		// Remove duplicate browser opens for this proof as well as the approved row.
		_, err := tx.Exec(ctx, `DELETE FROM device_authorizations
			WHERE redirect_uri=$1 AND client_state=$2 AND challenge=$3`, MobileAuthorizationTarget, state, challenge)
		if err != nil {
			return err
		}
		tokens, err = enrollDevice(ctx, tx, *accountID, label, platform)
		return err
	})
	return tokens, err
}

func enrollDevice(ctx context.Context, tx pgx.Tx, accountID int64, label, platform string) (DeviceTokens, error) {
	device := NewToken()
	if _, err := tx.Exec(ctx, `INSERT INTO devices(id,account_id,label,platform) VALUES ($1,$2,$3,$4)`,
		device, accountID, label, platform); err != nil {
		return DeviceTokens{}, err
	}
	return issueDeviceTokens(ctx, tx, device)
}

func (s *Store) pruneDeviceTokens(ctx context.Context) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM device_tokens WHERE expires_at <= now()`)
	return err
}

func issueDeviceTokens(ctx context.Context, tx pgx.Tx, device string) (DeviceTokens, error) {
	return issueRotatedTokens(ctx, tx, device, NewToken())
}

func issueRotatedTokens(ctx context.Context, tx pgx.Tx, device, refresh string) (DeviceTokens, error) {
	t := DeviceTokens{
		Access: NewToken(), Refresh: refresh, DeviceID: device,
		ExpiresIn: int(AccessLifetime.Seconds()), TokenType: "Bearer",
	}
	now := time.Now()
	_, err := tx.Exec(ctx, `INSERT INTO device_tokens(token_digest,device_id,purpose,expires_at)
		VALUES($1,$3,'access',$4),($2,$3,'refresh',$5)`,
		digest(t.Access), digest(t.Refresh), device, now.Add(AccessLifetime), now.Add(refreshLifetime))
	return t, err
}

func (s *Store) RefreshDevice(ctx context.Context, token string) (DeviceTokens, error) {
	return s.RefreshDeviceWithRetry(ctx, token, "")
}

func (s *Store) RefreshDeviceWithRetry(ctx context.Context, token, retry string) (DeviceTokens, error) {
	if !ValidToken(token) || (retry != "" && !ValidToken(retry)) {
		return DeviceTokens{}, ErrDeviceToken
	}
	if err := s.pruneDeviceTokens(ctx); err != nil {
		return DeviceTokens{}, err
	}
	tokenDigest := digest(token)
	var result DeviceTokens
	var replay bool
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var device string
		err := tx.QueryRow(ctx, `SELECT d.id FROM devices d JOIN device_tokens t ON d.id=t.device_id
			WHERE t.token_digest=$1 AND t.purpose='refresh' AND t.expires_at > now()
			AND d.revoked_at IS NULL AND (d.platform <> $2 OR EXISTS (SELECT 1 FROM accounts a
				WHERE a.id=d.account_id AND `+linkTwoFactor+`)) FOR UPDATE OF d`, tokenDigest, WebPlatform).Scan(&device)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrDeviceToken
		}
		if err != nil {
			return err
		}
		var used bool
		err = tx.QueryRow(ctx, `SELECT used_at IS NOT NULL FROM device_tokens WHERE token_digest=$1 AND expires_at > now()`,
			tokenDigest).Scan(&used)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrDeviceToken
		}
		if err != nil {
			return err
		}
		// Both secrets are needed to recover the same successor after a lost response.
		var successor string
		if retry != "" {
			mac := hmac.New(sha256.New, []byte(retry))
			mac.Write([]byte("reachercm-refresh-v1:" + token))
			successor = base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
		}
		if used && successor != "" {
			result = DeviceTokens{Access: NewToken(), Refresh: successor, DeviceID: device, ExpiresIn: int(AccessLifetime.Seconds()), TokenType: "Bearer"}
			issued, err := tx.Exec(ctx, `INSERT INTO device_tokens(token_digest,device_id,purpose,expires_at)
                SELECT $1,device_id,'access',$4 FROM device_tokens
                WHERE device_id=$2 AND token_digest=$3 AND purpose='refresh' AND used_at IS NULL AND expires_at>now()`,
				digest(result.Access), device, digest(successor), time.Now().Add(AccessLifetime))
			if err != nil || issued.RowsAffected() == 1 {
				return err
			}
		}
		if used {
			replay = true
			_, err := tx.Exec(ctx, `UPDATE devices SET revoked_at=now() WHERE id=$1`, device)
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE device_tokens SET used_at=now() WHERE token_digest=$1`, tokenDigest); err != nil {
			return err
		}
		if successor == "" {
			successor = NewToken()
		}
		result, err = issueRotatedTokens(ctx, tx, device, successor)
		return err
	})
	if err == nil && replay {
		err = ErrDeviceToken
	}
	return result, err
}

func (s *Store) DeviceAccount(ctx context.Context, token string) (Account, string, error) {
	return deviceAccount(ctx, s.pool, token)
}

func deviceAccount(ctx context.Context, db interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, token string) (Account, string, error) {
	if !ValidToken(token) {
		return Account{}, "", ErrDeviceToken
	}
	var account Account
	var device string
	err := db.QueryRow(ctx, `UPDATE devices d SET last_contact_at=now() FROM device_tokens t, accounts a
		WHERE d.id=t.device_id AND a.id=d.account_id AND t.token_digest=$1 AND t.purpose='access'
		AND t.expires_at > now() AND d.revoked_at IS NULL RETURNING a.id, a.username, d.id`,
		digest(token)).Scan(&account.ID, &account.Username, &device)
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrDeviceToken
	}
	return account, device, err
}

func (s *Store) Devices(ctx context.Context, accountID int64) ([]Device, error) {
	rows, err := s.pool.Query(ctx, `SELECT id,label,platform,enrolled_at,last_contact_at
		FROM devices WHERE account_id=$1 AND revoked_at IS NULL ORDER BY enrolled_at DESC,id`, accountID)
	if err != nil {
		return nil, err
	}
	devices := []Device{}
	result, err := pgx.AppendRows(devices, rows, pgx.RowToStructByPos[Device])
	return result, err
}

func (s *Store) RenameDevice(ctx context.Context, accountID int64, device, label string) error {
	result, err := s.pool.Exec(ctx, `UPDATE devices SET label=$3 WHERE id=$1 AND account_id=$2 AND revoked_at IS NULL`,
		device, accountID, label)
	if err == nil && result.RowsAffected() == 0 {
		return ErrDevice
	}
	return err
}

func (s *Store) RevokeDevice(ctx context.Context, accountID int64, device string) error {
	result, err := s.pool.Exec(ctx, `UPDATE devices SET revoked_at=COALESCE(revoked_at,now()) WHERE id=$1 AND account_id=$2`,
		device, accountID)
	if err == nil && result.RowsAffected() == 0 {
		return ErrDevice
	}
	return err
}

func (s *Store) FindDevice(ctx context.Context, accountID int64, id string) (Device, error) {
	var d Device
	err := s.pool.QueryRow(ctx, `SELECT id,label,platform,enrolled_at,last_contact_at FROM devices
		WHERE id=$1 AND account_id=$2 AND revoked_at IS NULL`, id, accountID).
		Scan(&d.ID, &d.Label, &d.Platform, &d.Enrolled, &d.LastContact)
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrDevice
	}
	return d, err
}

func (s *Store) RevokeByToken(ctx context.Context, token string) error {
	if !ValidToken(token) {
		return nil
	}
	_, err := s.pool.Exec(ctx, `UPDATE devices d SET revoked_at=now() FROM device_tokens t
		WHERE d.id=t.device_id AND t.token_digest=$1 AND t.expires_at > now()
		AND t.used_at IS NULL AND d.revoked_at IS NULL`, digest(token))
	return err
}

// HasSecondFactor reports whether an account signs in with two-factor
// authentication or has a passkey.
func (s *Store) HasSecondFactor(ctx context.Context, accountID int64) (bool, error) {
	var ok bool
	err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM accounts a WHERE a.id=$1 AND `+linkTwoFactor+`)`, accountID).Scan(&ok)
	return ok, err
}
