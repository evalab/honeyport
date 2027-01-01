package standard_test

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/evalab/portdome/internal/config"
	"github.com/evalab/portdome/internal/event"
	"github.com/evalab/portdome/internal/module"
	"github.com/evalab/portdome/internal/module/standard"
)

func serve(t *testing.T, name string) (net.Conn, <-chan event.Event) {
	t.Helper()

	handler, err := standard.Registry()[name](config.Listener{})
	if err != nil {
		t.Fatal(err)
	}

	tcpHandler, ok := handler.(module.TCP)
	if !ok {
		t.Fatal("module does not support TCP")
	}

	client, server := net.Pipe()

	err = client.SetDeadline(time.Now().Add(3 * time.Second))
	if err != nil {
		t.Fatal(err)
	}

	events := make(chan event.Event, 16)
	session := &module.Session{
		Name: name,
		Emit: func(e event.Event) error {
			events <- e

			return nil
		},
	}

	go func() {
		defer server.Close()

		_ = tcpHandler.ServeConn(context.Background(), server, session)

		close(events)
	}()

	return client, events
}

func hasAuth(t *testing.T, events <-chan event.Event) {
	t.Helper()

	for e := range events {
		if e.Event == "auth_attempt" {
			return
		}
	}

	t.Fatal("no auth_attempt event")
}

func TestFTPLogin(t *testing.T) {
	t.Parallel()
	conn, events := serve(t, "ftp")
	reader := bufio.NewReader(conn)

	_, err := reader.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}

	_, _ = io.WriteString(conn, "USER demo\r\nPASS secret\r\n")
	a, _ := reader.ReadString('\n')

	buffer, _ := reader.ReadString('\n')
	if !strings.HasPrefix(a, "331") || !strings.HasPrefix(buffer, "530") {
		t.Fatalf("%q %q", a, buffer)
	}

	_ = conn.Close()

	hasAuth(t, events)
}

func TestRedisAuth(t *testing.T) {
	t.Parallel()
	conn, events := serve(t, "redis")
	_, _ = io.WriteString(conn, "*2\r\n$4\r\nAUTH\r\n$6\r\nsecret\r\n")

	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "-WRONGPASS") {
		t.Fatalf("%q %v", line, err)
	}

	_ = conn.Close()

	hasAuth(t, events)
}

func TestHTTPLogin(t *testing.T) {
	t.Parallel()
	conn, events := serve(t, "wordpress")
	_, _ = io.WriteString(conn, "POST /wp-login.php HTTP/1.1\r\nHost: example.org\r\nContent-Length: 0\r\n\r\n")

	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil || !strings.Contains(line, "403") {
		t.Fatalf("%q %v", line, err)
	}

	_ = conn.Close()

	hasAuth(t, events)
}

func TestVNCAuth(t *testing.T) {
	t.Parallel()
	conn, events := serve(t, "vnc")
	buffer := make([]byte, 16)

	_, err := io.ReadFull(conn, buffer[:12])
	if err != nil {
		t.Fatal(err)
	}

	_, _ = conn.Write(buffer[:12])

	_, err = io.ReadFull(conn, buffer[:2])
	if err != nil {
		t.Fatal(err)
	}

	_, _ = conn.Write([]byte{2})

	_, err = io.ReadFull(conn, buffer)
	if err != nil {
		t.Fatal(err)
	}

	_, _ = conn.Write(buffer)

	_, err = io.ReadFull(conn, buffer[:4])
	if err != nil {
		t.Fatal(err)
	}

	if binary.BigEndian.Uint32(buffer[:4]) != 1 {
		t.Fatalf("unexpected status %d", binary.BigEndian.Uint32(buffer[:4]))
	}

	_ = conn.Close()

	hasAuth(t, events)
}
