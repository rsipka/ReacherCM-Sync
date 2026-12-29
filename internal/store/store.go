package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const accountLock = 19745031

var (
	ErrGrant         = errors.New("invalid or expired token")
	ErrSetup         = errors.New("first-account setup is closed")
	ErrUninitialized = errors.New("first-account setup is required")
	ErrUsername      = errors.New("username is already in use")
	ErrAccount       = errors.New("account not found")
	ErrResetEmail    = errors.New("account has no verified email for password recovery")
)

//go:embed migrations/001_accounts.sql
var accountsMigration string

//go:embed migrations/002_devices.sql
var devicesMigration string

//go:embed migrations/003_preferences.sql
var preferencesMigration string

//go:embed migrations/004_vault_bundles.sql
var vaultBundlesMigration string

//go:embed migrations/005_organizations.sql
var organizationsMigration string

//go:embed migrations/006_vault_key_rotation.sql
var vaultKeyRotationMigration string

//go:embed migrations/007_audit_and_pairing.sql
var auditAndPairingMigration string

//go:embed migrations/008_vault_sync_status.sql
var vaultSyncStatusMigration string

//go:embed migrations/009_vault_device_receipts.sql
var vaultDeviceReceiptsMigration string

//go:embed migrations/010_account_email.sql
var accountEmailMigration string

//go:embed migrations/011_portal_management.sql
var portalManagementMigration string

//go:embed migrations/012_oidc.sql
var oidcMigration string

//go:embed migrations/013_server_settings.sql
var serverSettingsMigration string

//go:embed migrations/014_backups.sql
var backupsMigration string

//go:embed migrations/015_passkeys.sql
var passkeysMigration string

//go:embed migrations/016_account_access.sql
var accountAccessMigration string

//go:embed migrations/017_managed_vault_access.sql
var managedVaultAccessMigration string

//go:embed migrations/018_personal_vault_history.sql
var personalVaultHistoryMigration string

//go:embed migrations/019_shared_vault_history.sql
var sharedVaultHistoryMigration string

//go:embed migrations/020_portal_organization_admin.sql
var portalOrganizationAdminMigration string

//go:embed migrations/021_account_deletion.sql
var accountDeletionMigration string

//go:embed migrations/022_vault_device_links.sql
var vaultDeviceLinksMigration string

//go:embed migrations/023_device_preferences.sql
var devicePreferencesMigration string

//go:embed migrations/024_browser_mfa.sql
var browserMFAMigration string

//go:embed migrations/025_portal_theme.sql
var portalThemeMigration string

//go:embed migrations/026_verified_account_email.sql
var verifiedAccountEmailMigration string

//go:embed migrations/027_portal_language.sql
var portalLanguageMigration string

//go:embed migrations/028_device_authorization_lookup.sql
var deviceAuthorizationLookupMigration string

//go:embed migrations/029_account_email_links.sql
var accountEmailLinksMigration string

//go:embed migrations/030_terminal_history.sql
var terminalHistoryMigration string

//go:embed migrations/031_terminal_history_cursor.sql
var terminalHistoryCursorMigration string

//go:embed migrations/032_vault_quota.sql
var vaultQuotaMigration string

//go:embed migrations/033_sync_events.sql
var syncEventsMigration string

//go:embed migrations/034_vault_device_link_events.sql
var vaultDeviceLinkEventsMigration string

//go:embed migrations/035_link_agents.sql
var linkAgentsMigration string

//go:embed migrations/036_organization_messages.sql
var organizationMessagesMigration string

type Account struct {
	ID              int64
	Username        string
	Email           string `json:"-"` // Verified address.
	PendingEmail    string `json:"-"`
	EmailCodeActive bool   `json:"-"`
	ServerAdmin     bool   `json:"-"`
	MFAMethod       string `json:"-"`
	PortalTheme     string `json:"-"`
	PortalLanguage  string `json:"-"`
}

type Store struct {
	pool       *pgxpool.Pool
	syncEvents syncEventHub
}

func Open(ctx context.Context, databaseURL string) (*Store, error) {
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		return nil, err
	}
	s := &Store{pool: pool}
	if err := s.migrate(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close()                         { s.pool.Close() }
func (s *Store) Ping(ctx context.Context) error { return s.pool.Ping(ctx) }

func (s *Store) migrate(ctx context.Context) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockAccounts(ctx, tx); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (version integer PRIMARY KEY)`); err != nil {
			return err
		}
		for index, migration := range []string{accountsMigration, devicesMigration, preferencesMigration, vaultBundlesMigration, organizationsMigration, vaultKeyRotationMigration, auditAndPairingMigration, vaultSyncStatusMigration, vaultDeviceReceiptsMigration, accountEmailMigration, portalManagementMigration, oidcMigration, serverSettingsMigration, backupsMigration, passkeysMigration, accountAccessMigration, managedVaultAccessMigration, personalVaultHistoryMigration, sharedVaultHistoryMigration, portalOrganizationAdminMigration, accountDeletionMigration, vaultDeviceLinksMigration, devicePreferencesMigration, browserMFAMigration, portalThemeMigration, verifiedAccountEmailMigration, portalLanguageMigration, deviceAuthorizationLookupMigration, accountEmailLinksMigration, terminalHistoryMigration, terminalHistoryCursorMigration, vaultQuotaMigration, syncEventsMigration, vaultDeviceLinkEventsMigration, linkAgentsMigration, organizationMessagesMigration} {
			version := index + 1
			var applied bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE version = $1)`, version).Scan(&applied); err != nil {
				return err
			}
			if applied {
				continue
			}
			if _, err := tx.Exec(ctx, migration); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO schema_migrations (version) VALUES ($1)`, version); err != nil {
				return err
			}
		}
		return nil
	})
}

func lockAccounts(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, accountLock)
	return err
}

func NewToken() string {
	var random [32]byte
	rand.Read(random[:])
	return base64.RawURLEncoding.EncodeToString(random[:])
}

func ValidToken(token string) bool {
	var bytes [32]byte
	if len(token) != base64.RawURLEncoding.EncodedLen(len(bytes)) {
		return false
	}
	n, err := base64.RawURLEncoding.Strict().Decode(bytes[:], []byte(token))
	return err == nil && n == len(bytes)
}

func digest(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

func initialized(ctx context.Context, db interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}) (bool, error) {
	var ready bool
	err := db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM accounts)`).Scan(&ready)
	return ready, err
}

func (s *Store) Initialized(ctx context.Context) (bool, error) {
	return initialized(ctx, s.pool)
}

func (s *Store) IssueGrant(ctx context.Context, purpose, username string, lifetime time.Duration) (string, error) {
	token, _, err := s.issueGrant(ctx, 0, "", purpose, username, lifetime, false)
	return token, err
}

func (s *Store) IssueAdminGrant(ctx context.Context, actorID int64, session, username string, emailReset bool) (string, string, error) {
	if username == "" {
		return s.issueGrant(ctx, actorID, session, "invite", "", 24*time.Hour, false)
	}
	return s.issueGrant(ctx, actorID, session, "reset", username, 30*time.Minute, emailReset)
}

func (s *Store) issueGrant(ctx context.Context, actorID int64, session, purpose, username string, lifetime time.Duration, emailReset bool) (string, string, error) {
	token := NewToken()
	var recipient string
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockAccounts(ctx, tx); err != nil {
			return err
		}
		if actorID != 0 {
			var admin bool
			if err := tx.QueryRow(ctx, `SELECT server_admin FROM accounts WHERE id=$1 AND suspended_at IS NULL`, actorID).Scan(&admin); err != nil {
				return err
			}
			if !admin {
				return ErrServerAdmin
			}
			if err := requireBrowserSession(ctx, tx, actorID, session); err != nil {
				return err
			}
		}
		ready, err := initialized(ctx, tx)
		if err != nil {
			return err
		}
		var accountID *int64
		switch purpose {
		case "setup":
			if ready {
				return ErrSetup
			}
			if _, err := tx.Exec(ctx, `DELETE FROM account_grants WHERE purpose = 'setup'`); err != nil {
				return err
			}
		case "invite", "reset":
			if !ready {
				return ErrUninitialized
			}
			if purpose == "reset" {
				var id int64
				var email string
				err := tx.QueryRow(ctx, `SELECT id, COALESCE(email,'') FROM accounts
					WHERE username=$1 AND suspended_at IS NULL AND ($2::bigint=0 OR NOT server_admin)`, username, actorID).Scan(&id, &email)
				if errors.Is(err, pgx.ErrNoRows) {
					return ErrAccount
				}
				if err != nil {
					return err
				}
				if emailReset {
					if email == "" {
						return ErrResetEmail
					}
					recipient = email
				}
				accountID = &id
				if _, err := tx.Exec(ctx, `DELETE FROM account_grants WHERE purpose = 'reset' AND account_id = $1`, id); err != nil {
					return err
				}
			}
		default:
			return fmt.Errorf("unknown account grant purpose")
		}
		if _, err := tx.Exec(ctx, `DELETE FROM account_grants WHERE expires_at <= now()`); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO account_grants (token_digest, purpose, account_id, expires_at, email_delivery)
			VALUES ($1, $2, $3, $4, $5)`, digest(token), purpose, accountID, time.Now().Add(lifetime), emailReset)
		return err
	})
	if err != nil {
		return "", "", err
	}
	return token, recipient, nil
}

func consumeGrant(ctx context.Context, tx pgx.Tx, purpose, token string) (*int64, error) {
	if !ValidToken(token) {
		return nil, ErrGrant
	}
	var accountID *int64
	err := tx.QueryRow(ctx, `DELETE FROM account_grants
		WHERE token_digest = $1 AND purpose = $2 AND expires_at > now() RETURNING account_id`,
		digest(token), purpose).Scan(&accountID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrGrant
	}
	return accountID, err
}

func (s *Store) CreateAccount(ctx context.Context, username, email, hash, purpose, token string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockAccounts(ctx, tx); err != nil {
			return err
		}
		ready, err := initialized(ctx, tx)
		if err != nil {
			return err
		}
		switch purpose {
		case "setup":
			if ready {
				return ErrSetup
			}
		case "invite", "open":
			if !ready {
				return ErrUninitialized
			}
		default:
			return fmt.Errorf("unknown registration purpose")
		}
		if purpose != "open" {
			if _, err := consumeGrant(ctx, tx, purpose, token); err != nil {
				return err
			}
		}
		_, err = tx.Exec(ctx, `INSERT INTO accounts (username, pending_email, password_hash, server_admin) VALUES ($1, NULLIF($2, ''), $3, $4)`, username, email, hash, purpose == "setup")
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return ErrUsername
		}
		return err
	})
}

func (s *Store) ResetPassword(ctx context.Context, token, hash string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockAccounts(ctx, tx); err != nil {
			return err
		}
		accountID, err := consumeGrant(ctx, tx, "reset", token)
		if err != nil {
			return err
		}
		return updatePassword(ctx, tx, *accountID, hash)
	})
}

func (s *Store) ChangePassword(ctx context.Context, accountID int64, previousHash, hash string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockAccounts(ctx, tx); err != nil {
			return err
		}
		var currentHash string
		err := tx.QueryRow(ctx, `SELECT password_hash FROM accounts WHERE id = $1 AND suspended_at IS NULL`, accountID).Scan(&currentHash)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrAccount
		}
		if err != nil {
			return err
		}
		if currentHash != previousHash {
			return ErrAccount
		}
		return updatePassword(ctx, tx, accountID, hash)
	})
}

func updatePassword(ctx context.Context, tx pgx.Tx, accountID int64, hash string) error {
	if _, err := tx.Exec(ctx, `UPDATE accounts SET password_hash = $2,
		email_verification_digest=NULL, email_verification_expires_at=NULL WHERE id = $1`, accountID, hash); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM account_grants WHERE account_id = $1`, accountID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM browser_sessions WHERE account_id = $1`, accountID); err != nil {
		return err
	}
	for _, query := range []string{
		`DELETE FROM device_pairings WHERE account_id=$1`,
		`DELETE FROM device_authorizations WHERE account_id=$1`,
		`DELETE FROM vault_device_links USING devices WHERE recipient=devices.id AND devices.account_id=$1`,
	} {
		if _, err := tx.Exec(ctx, query, accountID); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) Credentials(ctx context.Context, username string) (Account, string, error) {
	var account Account
	var hash string
	err := s.pool.QueryRow(ctx, `SELECT id, username, password_hash FROM accounts WHERE username = $1 AND suspended_at IS NULL`, username).
		Scan(&account.ID, &account.Username, &hash)
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrAccount
	}
	return account, hash, err
}

func (s *Store) StartSession(ctx context.Context, account Account, verifiedHash string, expires time.Time) (string, error) {
	token := NewToken()
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockAccounts(ctx, tx); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM browser_sessions WHERE account_id = $1 AND expires_at <= now()`, account.ID); err != nil {
			return err
		}
		result, err := tx.Exec(ctx, `INSERT INTO browser_sessions (token_digest, account_id, expires_at, primary_at)
			SELECT $1, id, $3, now() FROM accounts WHERE id = $2 AND password_hash = $4 AND suspended_at IS NULL`, digest(token), account.ID, expires, verifiedHash)
		if err == nil && result.RowsAffected() == 0 {
			return ErrAccount
		}
		return err
	})
	if err != nil {
		return "", err
	}
	return token, nil
}

func (s *Store) Session(ctx context.Context, token string) (Account, error) {
	if !ValidToken(token) {
		return Account{}, ErrAccount
	}
	var account Account
	err := s.pool.QueryRow(ctx, `SELECT a.id, a.username, COALESCE(a.email, ''), a.server_admin, a.mfa_method, a.portal_theme, a.portal_language,
		COALESCE(a.pending_email, ''), COALESCE(a.email_verification_expires_at > now(), false) FROM browser_sessions AS s
		JOIN accounts AS a ON a.id = s.account_id WHERE s.token_digest = $1 AND s.expires_at > now() AND a.suspended_at IS NULL AND `+browserMFAAllowed,
		digest(token)).Scan(&account.ID, &account.Username, &account.Email, &account.ServerAdmin, &account.MFAMethod, &account.PortalTheme, &account.PortalLanguage, &account.PendingEmail, &account.EmailCodeActive)
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrAccount
	}
	return account, err
}

func (s *Store) UpdatePortalTheme(ctx context.Context, accountID int64, theme string) error {
	result, err := s.pool.Exec(ctx, `UPDATE accounts SET portal_theme=$2 WHERE id=$1 AND suspended_at IS NULL`, accountID, theme)
	if err == nil && result.RowsAffected() == 0 {
		return ErrAccount
	}
	return err
}

func (s *Store) UpdatePortalLanguage(ctx context.Context, accountID int64, locale string) error {
	result, err := s.pool.Exec(ctx, `UPDATE accounts SET portal_language=$2 WHERE id=$1 AND suspended_at IS NULL`, accountID, locale)
	if err == nil && result.RowsAffected() == 0 {
		return ErrAccount
	}
	return err
}

func (s *Store) EndSession(ctx context.Context, token string) error {
	if !ValidToken(token) {
		return nil
	}
	_, err := s.pool.Exec(ctx, `DELETE FROM browser_sessions WHERE token_digest = $1`, digest(token))
	return err
}
