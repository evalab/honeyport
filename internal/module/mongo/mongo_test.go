package mongo_test

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/evalab/honeyport/internal/event"
	"github.com/evalab/honeyport/internal/module"
	"github.com/evalab/honeyport/internal/module/mongo"
	"github.com/evalab/honeyport/internal/testutil"
)

func TestHelloAndAuthentication(t *testing.T) {
	t.Parallel()

	client, server := net.Pipe()
	defer testutil.Close(t, client)

	testutil.SetDeadline(t, client, time.Now().Add(2*time.Second))

	events := make(chan event.Event, 4)
	session := &module.Session{Name: "mongo", Emit: func(e event.Event) (err error) {
		events <- e

		return nil
	}}

	serverDone := testutil.Serve(server, func() (err error) {
		return (mongo.Handler{}).ServeConn(context.Background(), server, session)
	})

	for _, command := range []string{"hello", "saslStart"} {
		exchange(t, client, command)
	}

	select {
	case e := <-events:
		if e.Event != "auth_attempt" {
			t.Fatalf("unexpected event: %s", e.Event)
		}
	case <-time.After(time.Second):
		t.Fatal("missing auth event")
	}

	testutil.Close(t, client)
	testutil.Wait(t, serverDone)
}

func exchange(t *testing.T, client net.Conn, command string) {
	t.Helper()

	request := bsonCommand(command)
	header := make([]byte, 16, 16+5+len(request))
	binary.LittleEndian.PutUint32(header[:4], uint32(16+5+len(request)))
	binary.LittleEndian.PutUint32(header[4:8], 7)
	binary.LittleEndian.PutUint32(header[12:16], 2013)
	header = append(header, 0, 0, 0, 0, 0)

	header = append(header, request...)

	_, err := client.Write(header)
	if err != nil {
		t.Fatal(err)
	}

	responseHeader := make([]byte, 16)

	_, err = io.ReadFull(client, responseHeader)
	if err != nil {
		t.Fatal(err)
	}

	if binary.LittleEndian.Uint32(responseHeader[8:12]) != 7 {
		t.Fatal("wrong response id")
	}

	size := binary.LittleEndian.Uint32(responseHeader[:4])

	body := make([]byte, int(size)-16)

	_, err = io.ReadFull(client, body)
	if err != nil {
		t.Fatal(err)
	}
}

func bsonCommand(name string) (resultBytes []byte) {
	fields := []byte{16}
	fields = append(fields, name...)
	fields = append(fields, 0)
	fields = binary.LittleEndian.AppendUint32(fields, 1)
	doc := make([]byte, 4, 4+len(fields)+1)
	doc = append(doc, fields...)
	doc = append(doc, 0)
	binary.LittleEndian.PutUint32(doc[:4], uint32(len(doc)))

	return doc
}
