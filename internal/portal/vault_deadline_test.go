package portal

import (
	"net/http/httptest"
	"testing"
	"time"
)

type transferRecorder struct {
	*httptest.ResponseRecorder
	read, write time.Time
}

func (r *transferRecorder) SetReadDeadline(t time.Time) error  { r.read = t; return nil }
func (r *transferRecorder) SetWriteDeadline(t time.Time) error { r.write = t; return nil }

func TestBundleDeadline(t *testing.T) {
	for _, tc := range []struct {
		size int64
		want time.Duration
	}{
		{0, 15 * time.Second}, {16 << 20, 143 * time.Second}, {-1, 5 * time.Minute}, {64 << 20, 5 * time.Minute},
	} {
		for _, upload := range []bool{false, true} {
			w := &transferRecorder{ResponseRecorder: httptest.NewRecorder()}
			before := time.Now()
			bundleDeadline(w, upload, tc.size)
			if w.write.Before(before.Add(tc.want)) || w.write.After(time.Now().Add(tc.want)) || upload != (!w.read.IsZero()) {
				t.Fatalf("incorrect transfer deadlines for size %d upload %t", tc.size, upload)
			}
		}
	}
}
