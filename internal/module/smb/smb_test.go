package smb_test

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/evalab/honeyport/internal/event"
	"github.com/evalab/honeyport/internal/module"
	"github.com/evalab/honeyport/internal/module/smb"
	"github.com/evalab/honeyport/internal/testutil"
)

func TestNegotiateThenSessionSetup(t *testing.T) {
	t.Parallel()

	client, server := net.Pipe()
	defer testutil.Close(t, client)

	testutil.SetDeadline(t, client, time.Now().Add(2*time.Second))

	events := make(chan event.Event, 2)

	handler := smb.Handler{}

	serverDone := testutil.Serve(server, func() (err error) {
		return handler.ServeConn(context.Background(), server, &module.Session{Emit: func(e event.Event) (err error) {
			events <- e

			return nil
		}})
	})

	negotiateBody := make([]byte, 38)
	binary.LittleEndian.PutUint16(negotiateBody[:2], 36)
	binary.LittleEndian.PutUint16(negotiateBody[2:4], 1)
	binary.LittleEndian.PutUint16(negotiateBody[36:38], 0x0202)
	negotiate := request(0, negotiateBody)
	send(t, client, negotiate)

	reply := receive(t, client)
	if binary.LittleEndian.Uint16(reply[64:66]) != 65 {
		t.Fatal("invalid negotiate response")
	}

	send(t, client, request(1, nil))

	reply = receive(t, client)
	if binary.LittleEndian.Uint32(reply[8:12]) != 0xc000006d {
		t.Fatal("expected logon failure")
	}

	select {
	case e := <-events:
		if e.Event != "auth_attempt" {
			t.Fatalf("unexpected event %s", e.Event)
		}
	case <-time.After(time.Second):
		t.Fatal("no auth event")
	}

	testutil.Close(t, client)
	testutil.Wait(t, serverDone)
}

func request(command uint16, body []byte) (resultBytes []byte) {
	packet := make([]byte, 64, 64+len(body))
	copy(packet[:4], []byte{0xfe, 'S', 'M', 'B'})
	binary.LittleEndian.PutUint16(packet[4:6], 64)
	binary.LittleEndian.PutUint16(packet[12:14], command)

	return append(packet, body...)
}
func send(t *testing.T, conn net.Conn, packet []byte) {
	t.Helper()

	header := make([]byte, 4, 4+len(packet))
	binary.BigEndian.PutUint32(header, uint32(len(packet)))

	_, err := conn.Write(append(header, packet...))
	if err != nil {
		t.Fatal(err)
	}
}
func receive(t *testing.T, conn net.Conn) (resultBytes []byte) {
	t.Helper()

	header := make([]byte, 4)

	_, err := io.ReadFull(conn, header)
	if err != nil {
		t.Fatal(err)
	}

	packet := make([]byte, binary.BigEndian.Uint32(header))

	_, err = io.ReadFull(conn, packet)
	if err != nil {
		t.Fatal(err)
	}

	return packet
}
