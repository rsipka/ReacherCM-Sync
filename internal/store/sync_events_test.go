package store

import (
	"slices"
	"testing"
)

func TestSyncEventHubCoalescesAndIsolatesAccounts(t *testing.T) {
	s := &Store{}
	if _, _, ok := s.SubscribeSyncEvents(1); ok {
		t.Fatal("event subscriptions must wait for the database listener")
	}
	s.syncEvents.setListening(true)
	first, releaseFirst, _ := s.SubscribeSyncEvents(1)
	defer releaseFirst()
	peer, releasePeer, _ := s.SubscribeSyncEvents(1)
	defer releasePeer()
	other, releaseOther, _ := s.SubscribeSyncEvents(2)
	defer releaseOther()
	for _, change := range []SyncChanges{SyncPreferences, SyncPersonalVaults, SyncOrganizationVaults, SyncTerminalHistory, syncReauthenticate} {
		s.syncEvents.publish(1, SyncEvent{Changes: change})
	}
	for _, ch := range []<-chan SyncEvent{first, peer} {
		select {
		case got := <-ch:
			if !slices.Equal(got.Names(), []string{"preferences", "personal_vaults", "organization_vaults", "terminal_history"}) {
				t.Fatalf("wrong coalesced wire hints: %v", got.Names())
			}
		default:
			t.Fatal("account peer did not receive any hints")
		}
	}
	select {
	case <-other:
		t.Fatal("change crossed the account boundary")
	default:
	}
	s.syncEvents.publish(1, SyncEvent{Org: "org", Vault: "first"})
	s.syncEvents.publish(1, SyncEvent{Changes: SyncPreferences})
	if got := (<-first).Names(); !slices.Equal(got, []string{"preferences", "organization_vault:org/first"}) {
		t.Fatalf("single vault should stay targeted: %v", got)
	}
	s.syncEvents.publish(1, SyncEvent{Org: "org", Vault: "first"})
	s.syncEvents.publish(1, SyncEvent{Org: "org", Vault: "second"})
	if got := (<-first).Names(); !slices.Equal(got, []string{"organization_vaults"}) {
		t.Fatalf("several vaults should fold into a catch-up: %v", got)
	}

	s.syncEvents.setListening(false)
	if _, open := <-other; open {
		t.Fatal("database listener disconnect must close active streams")
	}
}
