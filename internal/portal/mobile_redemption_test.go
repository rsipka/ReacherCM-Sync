package portal

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

func TestMobileRedemptionPollsWithoutAccountLock(t *testing.T) {
	db, databaseURL := testStore(t)
	ctx := t.Context()
	setup, err := db.IssueGrant(ctx, "setup", "", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.CreateAccount(ctx, "operator", "", "unused", "setup", setup); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateAccount(ctx, "member", "", "unused", "open", ""); err != nil {
		t.Fatal(err)
	}
	account, hash, err := db.Credentials(ctx, "member")
	if err != nil {
		t.Fatal(err)
	}
	session, err := db.StartSession(ctx, account, hash, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}

	_, secret, err := db.BeginDevicePairing(ctx, account.ID, session)
	if err != nil {
		t.Fatal(err)
	}
	proof := store.NewToken()
	if _, err := db.ClaimDevicePairing(ctx, secret, proof, "Phone", "Android"); err != nil {
		t.Fatal(err)
	}

	browser, state, challenge := store.NewToken(), store.NewToken(), store.NewToken()
	authorization := store.Authorization{RedirectURI: store.MobileAuthorizationTarget,
		State: state, Challenge: challenge, Label: "Phone", Platform: "Android"}
	if _, err := db.BeginAuthorization(ctx, authorization, browser); err != nil {
		t.Fatal(err)
	}
	deniedState := store.NewToken()
	authorization.State = deniedState
	deniedID, err := db.BeginAuthorization(ctx, authorization, browser)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.DecideAuthorization(ctx, deniedID, browser, session, account.ID, false); err != nil {
		t.Fatal(err)
	}

	conn, err := pgx.Connect(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	// Hold the same advisory lock as account writes while these read-only polls run.
	const accountLock = 19745031
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", accountLock); err != nil {
		t.Fatal(err)
	}

	poll, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	for _, tc := range []struct {
		name  string
		check func() (store.DeviceTokens, error)
		want  error
	}{
		{"pending pairing", func() (store.DeviceTokens, error) {
			return db.RedeemDevicePairing(poll, secret, proof)
		}, store.ErrPairingPending},
		{"unknown pairing", func() (store.DeviceTokens, error) {
			return db.RedeemDevicePairing(poll, secret, store.NewToken())
		}, store.ErrGrant},
		{"pending browser approval", func() (store.DeviceTokens, error) {
			return db.RedeemMobileAuthorization(poll, state, challenge)
		}, store.ErrPairingPending},
		{"browser has not opened", func() (store.DeviceTokens, error) {
			return db.RedeemMobileAuthorization(poll, store.NewToken(), challenge)
		}, store.ErrPairingPending},
		{"denied browser approval", func() (store.DeviceTokens, error) {
			return db.RedeemMobileAuthorization(poll, deniedState, challenge)
		}, store.ErrMobileAuthorizationDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := tc.check(); !errors.Is(err, tc.want) {
				t.Fatalf("redemption returned %v, want %v while the account lock is held", err, tc.want)
			}
		})
	}
}

func TestMobileRedemptionSharesRateAndConcurrencyLimits(t *testing.T) {
	p := &Portal{settings: &serverSettings{}, mobileRedeemSlots: make(chan struct{}, 2),
		mobileRedeemAttempts: attemptLimiter{perSource: 180}}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /oauth/mobile/redeem", p.redeemMobileAuthorization)
	mux.HandleFunc("POST /api/v1/device-pairing/{step}", p.mobilePairing)

	post := func(path string, form url.Values, status int, retryAfter string) {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
		r.RemoteAddr = "192.0.2.1:23456"
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != status || w.Header().Get("Retry-After") != retryAfter {
			t.Fatalf("%s returned %d with Retry-After %q, want %d and %q", path, w.Code, w.Header().Get("Retry-After"), status, retryAfter)
		}
	}
	browser := url.Values{"state": {store.NewToken()}, "code_verifier": {store.NewToken()}}
	pairing := url.Values{"secret": {store.NewToken()}, "proof": {store.NewToken()}}
	for range cap(p.mobileRedeemSlots) {
		p.mobileRedeemSlots <- struct{}{}
	}
	post("/oauth/mobile/redeem", browser, http.StatusAccepted, "3")
	post("/api/v1/device-pairing/redeem", pairing, http.StatusAccepted, "3")
	for range 178 {
		if !p.mobileRedeemAttempts.allow("192.0.2.1", "") {
			t.Fatal("mobile polling allowance filled before its limit")
		}
	}
	for range cap(p.mobileRedeemSlots) {
		<-p.mobileRedeemSlots
	}
	post("/oauth/mobile/redeem", browser, http.StatusTooManyRequests, "60")
	post("/api/v1/device-pairing/redeem", pairing, http.StatusTooManyRequests, "60")
	signIn := httptest.NewRequest(http.MethodGet, "/sign-in", nil)
	signIn.RemoteAddr = "192.0.2.1:23456"
	if !p.allowAttempt(signIn, "member") {
		t.Fatal("mobile polling exhausted the sign-in allowance")
	}
}
