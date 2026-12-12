package link

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"time"
)

// Inside the TLS session with the agent the client first sends one JSON line
// with its pass and the agent answers with one JSON line before raw bytes flow.

type openRequest struct {
	Pass string `json:"pass"`
}

type openResponse struct {
	OK    bool   `json:"ok,omitempty"`
	Error string `json:"error,omitempty"`
}

// Error codes an agent returns when it refuses a connection.
const (
	RefusePass    = "pass_rejected"
	RefuseTarget  = "target_not_allowed"
	RefuseAccount = "account_not_allowed"
	RefuseDial    = "target_unreachable"
)

// RefusedError is a connection the agent refused, with its code.
type RefusedError struct{ Code string }

func (e *RefusedError) Error() string { return "agent refused the connection: " + e.Code }

const maxLine = 8 << 10

func writeLine(w io.Writer, value any) error {
	line, err := json.Marshal(value)
	if err != nil {
		return err
	}
	_, err = w.Write(append(line, '\n'))
	return err
}

// readLine reads one line byte by byte so no data after it is buffered away.
func readLine(r io.Reader, value any) error {
	var line []byte
	var b [1]byte
	for len(line) < maxLine {
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return err
		}
		if b[0] == '\n' {
			return json.Unmarshal(line, value)
		}
		line = append(line, b[0])
	}
	return errors.New("line too long")
}

// splice copies both ways until either side closes.
func splice(a, b net.Conn) {
	done := make(chan struct{}, 2)
	pipe := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		if c, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = c.CloseWrite()
		} else {
			_ = dst.SetDeadline(time.Now())
		}
		done <- struct{}{}
	}
	go pipe(a, b)
	go pipe(b, a)
	<-done
	// Give the other direction a moment to drain, then close both.
	select {
	case <-done:
	case <-time.After(5 * time.Second):
	}
	_ = a.Close()
	_ = b.Close()
}
