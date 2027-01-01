package module

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"

	"github.com/evalab/honeyport/internal/event"
)

type Session struct {
	ID, Name, Listener string
	SourceIP           string
	SourcePort         int
	Emit               func(event.Event) (err error)
}

const maxDetailLength = 256

func (s *Session) Event(kind, outcome, detail string) {
	if len(detail) > maxDetailLength {
		detail = detail[:maxDetailLength]
	}

	err := s.Emit(event.Event{
		SessionID:  s.ID,
		Module:     s.Name,
		Event:      kind,
		SourceIP:   s.SourceIP,
		SourcePort: s.SourcePort,
		Listener:   s.Listener,
		Outcome:    outcome,
		Detail:     detail,
	})
	if err != nil && !errors.Is(err, event.ErrQueueFull) {
		fmt.Fprintln(os.Stderr, "event write failed:", err)
	}
}

func Source(a net.Addr) (sourceIP string, sourcePort int) {
	host, port, err := net.SplitHostPort(a.String())
	if err != nil {
		return a.String(), 0
	}

	sourcePort, err = strconv.Atoi(port)
	if err != nil {
		return host, 0
	}

	return host, sourcePort
}

type TCP interface {
	ServeConn(ctx context.Context, conn net.Conn, session *Session) (err error)
}
type UDP interface {
	ServePacket(ctx context.Context, packet []byte, addr net.Addr, session *Session) (resultBytes []byte)
}
