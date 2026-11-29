package portal

import (
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

func TestAccountEmailVerification(t *testing.T) {
	db, databaseURL := testStore(t)
	ctx := t.Context()
	conn, err := pgx.Connect(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}

	hash := setupEmailTestAdmin(t, db)
	must(db.CreateAccount(ctx, "member", "", hash, "open", ""))
	must(db.CreateAccount(ctx, "other-member", "", hash, "open", ""))
	member, _, err := db.Credentials(ctx, "member")
	must(err)
	other, _, err := db.Credentials(ctx, "other-member")
	must(err)
	session := testBrowserSession(t, db, member)
	const first = "member@example.test"
	const replacement = "replacement@example.test"
	assertEmail := func(want string) {
		t.Helper()
		account, err := db.AdminAccount(ctx, "member")
		if err != nil || account.Email != want {
			t.Fatalf("account email = %q, want %q (error %v)", account.Email, want, err)
		}
	}
	code := store.NewToken()
	must(db.BeginAccountEmailVerification(ctx, member.ID, session, first, code))
	assertEmail("")
	if err := db.VerifyAccountEmail(ctx, other.ID, code); !errors.Is(err, store.ErrEmailVerificationCode) {
		t.Fatalf("verification code accepted for another account: %v", err)
	}
	if err := db.BeginAccountEmailVerification(ctx, member.ID, session, replacement, store.NewToken()); !errors.Is(err, store.ErrEmailVerificationRate) {
		t.Fatalf("immediate resend was not throttled: %v", err)
	}
	must(db.VerifyAccountEmail(ctx, member.ID, code))
	assertEmail(first)

	allowResend := func() {
		t.Helper()
		_, err := conn.Exec(ctx, `UPDATE accounts SET email_verification_sent_at=now()-interval '2 minutes' WHERE id=$1`, member.ID)
		must(err)
	}
	allowResend()
	expiringCode := store.NewToken()
	must(db.BeginAccountEmailVerification(ctx, member.ID, session, replacement, expiringCode))
	assertEmail(first)
	_, err = conn.Exec(ctx, `UPDATE accounts SET email_verification_expires_at=now()-interval '1 minute' WHERE id=$1`, member.ID)
	must(err)
	if err := db.VerifyAccountEmail(ctx, member.ID, expiringCode); !errors.Is(err, store.ErrEmailVerificationCode) {
		t.Fatalf("expired code was accepted: %v", err)
	}
	assertEmail(first)

	allowResend()
	staleCode := store.NewToken()
	must(db.BeginAccountEmailVerification(ctx, member.ID, session, replacement, staleCode))
	allowResend()
	lastCode := store.NewToken()
	must(db.BeginAccountEmailVerification(ctx, member.ID, session, "new@example.test", lastCode))
	if err := db.VerifyAccountEmail(ctx, member.ID, staleCode); !errors.Is(err, store.ErrEmailVerificationCode) {
		t.Fatalf("replaced code was accepted: %v", err)
	}
	must(db.RemoveAccountEmail(ctx, member.ID, session))
	assertEmail("")
	if err := db.VerifyAccountEmail(ctx, member.ID, lastCode); !errors.Is(err, store.ErrEmailVerificationCode) {
		t.Fatalf("code was accepted after removing the address: %v", err)
	}
}

func TestLegacyEmailMigration(t *testing.T) {
	db, databaseURL := testStore(t)
	ctx := t.Context()
	conn, err := pgx.Connect(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	hash := setupEmailTestAdmin(t, db)
	for _, username := range []string{"legacy", "email-mfa"} {
		if err := db.CreateAccount(ctx, username, "", hash, "open", ""); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := conn.Exec(ctx, `ALTER TABLE accounts DROP COLUMN pending_email, DROP COLUMN email_verification_digest,
		DROP COLUMN email_verification_expires_at, DROP COLUMN email_verification_sent_at;
		ALTER TABLE account_grants DROP COLUMN email_delivery;
		DELETE FROM schema_migrations WHERE version IN (26, 29);
		UPDATE accounts SET email=username||'@example.test';
		UPDATE accounts SET mfa_method='email' WHERE username='email-mfa';`); err != nil {
		t.Fatal(err)
	}
	migrated, err := store.Open(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer migrated.Close()
	member, _, err := migrated.Credentials(ctx, "legacy")
	if err != nil {
		t.Fatal(err)
	}
	session, err := migrated.StartSession(ctx, member, hash, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	member, err = migrated.Session(ctx, session)
	if err != nil || member.Email != "" || member.PendingEmail != "legacy@example.test" || member.EmailCodeActive {
		t.Fatalf("legacy email was not moved to pending verification: %+v, %v", member, err)
	}
	enrolled, err := migrated.AdminAccount(ctx, "email-mfa")
	if err != nil || enrolled.Email != "email-mfa@example.test" {
		t.Fatalf("previously verified MFA email was not retained: %+v, %v", enrolled, err)
	}
}

func setupEmailTestAdmin(t *testing.T, db *store.Store) string {
	t.Helper()
	hash := hashPassword(testPassword)
	token, err := db.IssueGrant(t.Context(), "setup", "", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.CreateAccount(t.Context(), "operator", "", hash, "setup", token); err != nil {
		t.Fatal(err)
	}
	return hash
}
