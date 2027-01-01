package rdp_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/evalab/honeyport/internal/config"
	"github.com/evalab/honeyport/internal/event"
	"github.com/evalab/honeyport/internal/module"
	"github.com/evalab/honeyport/internal/module/rdp"
	"github.com/evalab/honeyport/internal/testcert"
)

func TestCredSSPStart(t *testing.T) {
	t.Parallel()

	certificate, err := testcert.Create(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	var value any

	value, err = rdp.New(config.Listener{StartTLS: &certificate})
	if err != nil {
		t.Fatal(err)
	}

	handler, ok := value.(rdp.Handler)
	if !ok {
		t.Fatal("unexpected handler")
	}

	client, server := net.Pipe()
	defer client.Close()

	_ = client.SetDeadline(time.Now().Add(3 * time.Second))

	events := make(chan event.Event, 1)
	go serveTestConn(handler, server, events)

	_ = exchangeCredSSP(
		t,
		client,
		certificate.Cert,
		[]byte{0x30, 0x05, 0xa0, 0x03, 0x02, 0x01, 0x06},
	)

	select {
	case e := <-events:
		if e.Event != "auth_attempt" {
			t.Fatalf("unexpected event %s", e.Event)
		}
	case <-time.After(time.Second):
		t.Fatal("no auth event")
	}
}

func serveTestConn(handler rdp.Handler, conn net.Conn, events chan<- event.Event) {
	defer conn.Close()

	_ = handler.ServeConn(context.Background(), conn, &module.Session{Emit: func(e event.Event) (err error) {
		events <- e

		return nil
	}})
}

func exchangeCredSSP(t *testing.T, conn net.Conn, certPath string, first []byte) (resultConn *tls.Conn) {
	t.Helper()

	request := []byte{3, 0, 0, 19, 14, 0xe0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 2, 0, 0, 0}

	_, err := conn.Write(request)
	if err != nil {
		t.Fatal(err)
	}

	response := make([]byte, len(request))

	_, err = io.ReadFull(conn, response)
	if err != nil {
		t.Fatal(err)
	}

	if response[len(response)-4] != 2 {
		t.Fatal("CredSSP was not selected")
	}

	roots := x509.NewCertPool()

	var certPEM []byte

	certPEM, err = os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}

	roots.AppendCertsFromPEM(certPEM)

	secure := tls.Client(conn, &tls.Config{RootCAs: roots, ServerName: "honeyport.invalid", MinVersion: tls.VersionTLS12})

	err = secure.HandshakeContext(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	_, err = secure.Write(first)
	if err != nil {
		t.Fatal(err)
	}

	return secure
}
