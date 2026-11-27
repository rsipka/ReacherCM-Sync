package store

import (
	"testing"
	"time"
)

func TestNextBackupTimeUsesUTCAndSkipsElapsedSlot(t *testing.T) {
	local := time.FixedZone("local", 2*60*60)
	now := time.Date(2026, 11, 27, 4, 0, 0, 0, local)
	for _, test := range []struct {
		minute int
		want   string
	}{
		{minute: 121, want: "2026-11-27T02:01:00Z"},
		{minute: 120, want: "2026-11-28T02:00:00Z"},
		{minute: 0, want: "2026-11-28T00:00:00Z"},
		{minute: 1439, want: "2026-11-27T23:59:00Z"},
	} {
		if got := nextBackupTime(now, test.minute).Format(time.RFC3339); got != test.want {
			t.Errorf("minute %d: got %s, want %s", test.minute, got, test.want)
		}
	}
}
