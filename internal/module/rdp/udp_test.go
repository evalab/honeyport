package rdp_test

import (
	"context"
	"encoding/binary"
	"net"
	"testing"

	"github.com/evalab/honeyport/internal/config"
	"github.com/evalab/honeyport/internal/event"
	"github.com/evalab/honeyport/internal/module"
	"github.com/evalab/honeyport/internal/module/rdp"
)

func TestUDPHandshake(t *testing.T) {
	t.Parallel()

	value, err := rdp.New(config.Listener{Transport: "udp"})
	if err != nil {
		t.Fatal(err)
	}

	handler, ok := value.(module.UDP)
	if !ok {
		t.Fatal("RDP UDP handler missing")
	}

	events := make(chan event.Event, 2)
	session := &module.Session{ID: "first", Emit: func(entry event.Event) (err error) {
		events <- entry

		return nil
	}}

	peer := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 50000}
	if reply := handler.ServePacket(
		context.Background(),
		make([]byte, 8),
		peer,
		session,
	); reply != nil {
		t.Fatal("short packet received a reply")
	}

	syn := make([]byte, 1132)
	binary.LittleEndian.PutUint32(syn[:4], ^uint32(0))
	binary.LittleEndian.PutUint16(syn[6:8], 1)
	binary.LittleEndian.PutUint32(syn[8:12], 1234)
	binary.LittleEndian.PutUint16(syn[12:14], 1132)
	binary.LittleEndian.PutUint16(syn[14:16], 1132)

	reply := handler.ServePacket(
		context.Background(),
		syn,
		peer,
		session,
	)
	if len(reply) != len(syn) || binary.LittleEndian.Uint16(reply[6:8]) != 5 {
		t.Fatalf("invalid SYN+ACK: %x", reply[:8])
	}

	if binary.LittleEndian.Uint32(reply[:4]) != 1234 {
		t.Fatal("client sequence was not acknowledged")
	}

	ack := make([]byte, 12)
	binary.LittleEndian.PutUint32(ack[:4], binary.LittleEndian.Uint32(reply[12:16]))
	binary.LittleEndian.PutUint16(ack[6:8], 4)
	handler.ServePacket(
		context.Background(),
		ack,
		peer,
		session,
	)

	first := <-events

	second := <-events
	if first.Event != "udp_syn" || second.Event != "udp_handshake" || second.SessionID != "first" {
		t.Fatalf("unexpected events: %+v %+v", first, second)
	}
}
