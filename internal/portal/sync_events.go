package portal

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

func (p *Portal) syncEvents(w http.ResponseWriter, r *http.Request) {
	// GET routes also match HEAD in net/http. HEAD must not start a stream.
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	token := deviceBearer(r)
	check := func() (int64, error) {
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		return p.store.SyncEventAccount(ctx, token)
	}
	account, err := check()
	if errors.Is(err, store.ErrDeviceToken) {
		vaultUnauthorized(w)
		return
	}
	if err != nil {
		fail(w, err)
		return
	}
	updates, release, ok := p.store.SubscribeSyncEvents(account)
	if !ok {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	defer release()

	response := http.NewResponseController(w)
	send := func(frame string) bool {
		// The stream has its own per-frame write deadline. Keep the Go
		// server's normal write deadline for other routes.
		if err := response.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil &&
			!errors.Is(err, http.ErrNotSupported) {
			return false
		}
		if _, err := io.WriteString(w, frame); err != nil {
			return false
		}
		if err := response.Flush(); err != nil {
			return false
		}
		err := response.SetWriteDeadline(time.Time{})
		return err == nil || errors.Is(err, http.ErrNotSupported)
	}
	// The subscription is installed first. A client starts an authoritative
	// catch-up on ready, including after any database listener interruption.
	id, err := check()
	if err != nil && !errors.Is(err, store.ErrDeviceToken) {
		fail(w, err)
		return
	}
	if errors.Is(err, store.ErrDeviceToken) || id != account {
		vaultUnauthorized(w)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store, no-transform")
	w.Header().Set("X-Accel-Buffering", "no")
	if !send("event: ready\ndata: {}\n\n") {
		return
	}
	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()
	for {
		var frame string
		var change store.SyncEvent
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			frame = ": keepalive\n\n"
		case pending, open := <-updates:
			if !open {
				return
			}
			change = pending
		}
		if id, err := check(); err != nil || id != account {
			return
		}
		if change.Vault != "" {
			ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
			allowed, err := p.store.CanReceiveVaultEvent(ctx, account, change)
			cancel()
			if err != nil {
				return
			}
			if !allowed {
				change.Org, change.Vault = "", ""
			}
		}
		if names := change.Names(); len(names) != 0 {
			frame = "event: sync\ndata: " + strings.Join(names, " ") + "\n\n"
		}
		if frame != "" && !send(frame) {
			return
		}
	}
}
