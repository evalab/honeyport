package registry_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/evalab/honeyport/internal/config"
	"github.com/evalab/honeyport/internal/event"
	"github.com/evalab/honeyport/internal/module"
	"github.com/evalab/honeyport/internal/module/registry"
	"github.com/evalab/honeyport/internal/testcert"
	"github.com/evalab/honeyport/internal/testutil"
)

func TestSMTPStartTLSAndAuth(t *testing.T) {
	t.Parallel()

	certificate, err := testcert.Create(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	value, err := registry.All()["smtp"](config.Listener{StartTLS: &certificate})
	if err != nil {
		t.Fatal(err)
	}

	handler, ok := value.(module.TCP)
	if !ok {
		t.Fatal("unexpected handler")
	}

	client, server := net.Pipe()
	defer testutil.Close(t, client)

	testutil.SetDeadline(t, client, time.Now().Add(3*time.Second))

	events := make(chan event.Event, 1)
	serverDone := serveSMTP(handler, server, events)

	reader := bufio.NewReader(client)
	readLine(t, reader, "220")
	writeLine(t, client, "EHLO client\r\n")
	readLine(t, reader, "250-")
	readLine(t, reader, "250-STARTTLS")
	readLine(t, reader, "250 AUTH")
	writeLine(t, client, "STARTTLS\r\n")
	readLine(t, reader, "220")

	secure := clientTLS(t, client, certificate.Cert)
	writeLine(t, secure, "AUTH PLAIN dGVzdA==\r\n")
	readLine(t, bufio.NewReader(secure), "535")

	select {
	case e := <-events:
		if e.Event != "auth_attempt" {
			t.Fatalf("unexpected event %s", e.Event)
		}
	case <-time.After(time.Second):
		t.Fatal("missing auth event")
	}

	testutil.Close(t, client)
	testutil.Wait(t, serverDone)
}

func serveSMTP(handler module.TCP, conn net.Conn, events chan<- event.Event) (done <-chan testutil.ServeResult) {
	return testutil.Serve(conn, func() (err error) {
		return handler.ServeConn(context.Background(), conn, &module.Session{Emit: func(e event.Event) (err error) {
			events <- e

			return nil
		}})
	})
}

func clientTLS(t *testing.T, conn net.Conn, path string) (resultConn *tls.Conn) {
	t.Helper()

	encoded, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(encoded) {
		t.Fatal("invalid test certificate")
	}

	secure := tls.Client(conn, &tls.Config{RootCAs: roots, ServerName: "honeyport.invalid", MinVersion: tls.VersionTLS12})

	err = secure.HandshakeContext(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	return secure
}

func readLine(t *testing.T, reader *bufio.Reader, prefix string) {
	t.Helper()

	line, err := reader.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}

	if !strings.HasPrefix(line, prefix) {
		t.Fatalf("expected %q, got %q", prefix, line)
	}
}

func writeLine(t *testing.T, conn io.Writer, line string) {
	t.Helper()

	_, err := io.WriteString(conn, line)
	if err != nil {
		t.Fatal(err)
	}
}
