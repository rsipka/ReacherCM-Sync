package store

import (
	"context"
	"errors"
	"log"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

type SyncChanges uint8

const (
	SyncPreferences SyncChanges = 1 << iota
	SyncPersonalVaults
	SyncOrganizationVaults
	SyncTerminalHistory
	syncReauthenticate
)

var syncChangeNames = []struct {
	name string
	flag SyncChanges
}{
	{"preferences", SyncPreferences},
	{"personal_vaults", SyncPersonalVaults},
	{"organization_vaults", SyncOrganizationVaults},
	{"terminal_history", SyncTerminalHistory},
	{"reauth", syncReauthenticate},
}

func (c SyncChanges) Names() []string {
	var names []string
	for _, item := range syncChangeNames {
		if item.flag != syncReauthenticate && c&item.flag != 0 {
			names = append(names, item.name)
		}
	}
	return names
}

type syncEventHub struct {
	mu          sync.Mutex
	listening   bool
	total       int
	subscribers map[int64]map[chan SyncChanges]struct{}
}

func (s *Store) SubscribeSyncEvents(account int64) (<-chan SyncChanges, func(), bool) {
	hub := &s.syncEvents
	hub.mu.Lock()
	defer hub.mu.Unlock()
	if !hub.listening || hub.total >= 1024 || len(hub.subscribers[account]) >= 16 {
		return nil, nil, false
	}
	ch := make(chan SyncChanges, 1)
	if hub.subscribers[account] == nil {
		hub.subscribers[account] = make(map[chan SyncChanges]struct{})
	}
	hub.subscribers[account][ch] = struct{}{}
	hub.total++
	return ch, func() {
		hub.mu.Lock()
		defer hub.mu.Unlock()
		if _, ok := hub.subscribers[account][ch]; !ok {
			return
		}
		delete(hub.subscribers[account], ch)
		hub.total--
		if len(hub.subscribers[account]) == 0 {
			delete(hub.subscribers, account)
		}
	}, true
}

func (h *syncEventHub) publish(account int64, change SyncChanges) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch := range h.subscribers[account] {
		pending := change
		select {
		case old := <-ch:
			pending |= old
		default:
		}
		ch <- pending
	}
}

func (h *syncEventHub) setListening(active bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.listening = active
	if active {
		h.subscribers = make(map[int64]map[chan SyncChanges]struct{})
		return
	}
	for _, streams := range h.subscribers {
		for ch := range streams {
			close(ch)
		}
	}
	h.subscribers = nil
	h.total = 0
}

// ListenSyncEvents runs once per server process. Use a dedicated connection
// so idle streams never reserve a query pool slot or a database transaction.
func (s *Store) ListenSyncEvents(ctx context.Context) {
	for ctx.Err() == nil {
		if err := s.listenSyncEvents(ctx); err != nil && ctx.Err() == nil {
			log.Printf("sync event listener disconnected (%T)", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(2 * time.Second):
		}
	}
}

func (s *Store) listenSyncEvents(ctx context.Context) error {
	connect, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := pgx.ConnectConfig(connect, s.pool.Config().ConnConfig)
	if err != nil {
		return err
	}
	defer func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = conn.Close(closeCtx)
	}()
	var channel string
	if err := conn.QueryRow(connect, `SELECT 'reachercm_sync_' || md5(current_schema()::text)`).Scan(&channel); err != nil {
		return err
	}
	if _, err := conn.Exec(connect, "LISTEN "+pgx.Identifier{channel}.Sanitize()); err != nil {
		return err
	}
	s.syncEvents.setListening(true)
	defer s.syncEvents.setListening(false)
	for {
		note, err := conn.WaitForNotification(ctx)
		if err != nil {
			return err
		}
		account, name, _ := strings.Cut(note.Payload, ":")
		id, err := strconv.ParseInt(account, 10, 64)
		if err != nil || id <= 0 {
			continue
		}
		for _, item := range syncChangeNames {
			if name == item.name {
				s.syncEvents.publish(id, item.flag)
				break
			}
		}
	}
}

// Check the same device access token throughout a stream without turning
// each heartbeat into a last-contact write.
func (s *Store) SyncEventAccount(ctx context.Context, token string) (int64, error) {
	if !ValidToken(token) {
		return 0, ErrDeviceToken
	}
	var id int64
	err := s.pool.QueryRow(ctx, `SELECT d.account_id FROM devices d
		JOIN device_tokens t ON t.device_id=d.id JOIN accounts a ON a.id=d.account_id
		WHERE t.token_digest=$1 AND t.purpose='access' AND t.expires_at>now()
		AND d.revoked_at IS NULL AND a.suspended_at IS NULL`, digest(token)).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, ErrDeviceToken
	}
	return id, err
}
