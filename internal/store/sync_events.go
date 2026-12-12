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
	"github.com/jackc/pgx/v5/pgtype"
)

type SyncChanges uint8

const (
	SyncPreferences SyncChanges = 1 << iota
	SyncPersonalVaults
	SyncOrganizationVaults
	SyncTerminalHistory
	SyncDeviceLinks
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
	{"device_links", SyncDeviceLinks},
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

// Keep at most one exact vault per buffered notification. A burst across
// several vaults collapses into an organization catch-up.
type SyncEvent struct {
	Changes SyncChanges
	Org     string
	Vault   string
}

func (e SyncEvent) merge(other SyncEvent) SyncEvent {
	e.Changes |= other.Changes
	if e.Changes&SyncOrganizationVaults != 0 ||
		(e.Vault != "" && other.Vault != "" && (e.Org != other.Org || e.Vault != other.Vault)) {
		e.Changes |= SyncOrganizationVaults
		e.Org, e.Vault = "", ""
	} else if e.Vault == "" {
		e.Org, e.Vault = other.Org, other.Vault
	}
	return e
}

func (e SyncEvent) Names() []string {
	names := e.Changes.Names()
	if e.Vault != "" {
		names = append(names, "organization_vault:"+e.Org+"/"+e.Vault)
	}
	return names
}

// The grant may have changed between the database commit and delivery.
func (s *Store) CanReceiveVaultEvent(ctx context.Context, account int64, e SyncEvent) (bool, error) {
	var allowed bool
	err := s.pool.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM organization_vaults v JOIN organization_members m
		ON m.organization_id=v.organization_id AND m.account_id=$3
		LEFT JOIN organization_vault_grants g ON g.organization_id=v.organization_id
		AND g.vault_id=v.vault_id AND g.account_id=$3
		WHERE v.organization_id=$1 AND v.vault_id=$2
		AND (v.owner_account_id=$3 OR g.account_id IS NOT NULL))`, e.Org, e.Vault, account).Scan(&allowed)
	return allowed, err
}

type syncEventHub struct {
	mu          sync.Mutex
	listening   bool
	total       int
	subscribers map[int64]map[chan SyncEvent]struct{}
}

func (s *Store) SubscribeSyncEvents(account int64) (<-chan SyncEvent, func(), bool) {
	hub := &s.syncEvents
	hub.mu.Lock()
	defer hub.mu.Unlock()
	if !hub.listening || hub.total >= 1024 || len(hub.subscribers[account]) >= 16 {
		return nil, nil, false
	}
	ch := make(chan SyncEvent, 1)
	if hub.subscribers[account] == nil {
		hub.subscribers[account] = make(map[chan SyncEvent]struct{})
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

func (h *syncEventHub) publish(account int64, change SyncEvent) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch := range h.subscribers[account] {
		pending := change
		select {
		case old := <-ch:
			pending = pending.merge(old)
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
		h.subscribers = make(map[int64]map[chan SyncEvent]struct{})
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
		if target, ok := strings.CutPrefix(name, "organization_vault:"); ok {
			org, vault, _ := strings.Cut(target, "/")
			var orgID, vaultID pgtype.UUID
			if orgID.Scan(org) == nil && vaultID.Scan(vault) == nil && orgID.Valid && vaultID.Valid {
				s.syncEvents.publish(id, SyncEvent{Org: orgID.String(), Vault: vaultID.String()})
			}
			continue
		}
		for _, item := range syncChangeNames {
			if name == item.name {
				s.syncEvents.publish(id, SyncEvent{Changes: item.flag})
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
