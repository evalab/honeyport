package registry_test

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/evalab/honeyport/internal/config"
	"github.com/evalab/honeyport/internal/event"
	"github.com/evalab/honeyport/internal/module"
	"github.com/evalab/honeyport/internal/module/registry"
	"golang.org/x/crypto/ssh"
)

func serve(t *testing.T, name string) (clientConn net.Conn, eventStream <-chan event.Event) {
	t.Helper()

	handler, err := registry.All()[name](config.Listener{})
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
		Emit: func(e event.Event) (err error) {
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

func TestSSHClientAuth(t *testing.T) {
	t.Parallel()

	value, err := registry.All()["ssh"](config.Listener{})
	if err != nil {
		t.Fatal(err)
	}

	handler, ok := value.(module.TCP)
	if !ok {
		t.Fatal("module does not support TCP")
	}

	clientPipe, serverPipe := net.Pipe()
	client := newBufferedConn(clientPipe)
	server := newBufferedConn(serverPipe)

	defer client.Close()
	defer server.Close()

	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	_ = server.SetDeadline(time.Now().Add(3 * time.Second))

	events := make(chan event.Event, 1)
	go func() {
		defer close(events)

		_ = handler.ServeConn(context.Background(), server, &module.Session{Emit: func(e event.Event) (err error) {
			events <- e

			return nil
		}})
	}()

	clientConfig := &ssh.ClientConfig{
		User:            "demo",
		Auth:            []ssh.AuthMethod{ssh.Password("secret")},
		HostKeyCallback: func(_ string, _ net.Addr, _ ssh.PublicKey) (err error) { return nil },
	}

	var sshConn ssh.Conn

	sshConn, _, _, err = ssh.NewClientConn(client, "honeyport.invalid:22", clientConfig)
	if err == nil {
		_ = sshConn.Close()

		t.Fatal("login unexpectedly succeeded")
	}

	hasAuth(t, events)
}

type bufferedConn struct {
	net.Conn

	writes chan []byte
	done   chan struct{}
	once   sync.Once
}

func newBufferedConn(conn net.Conn) (resultBufferedConn *bufferedConn) {
	wrapped := &bufferedConn{Conn: conn, writes: make(chan []byte, 16), done: make(chan struct{})}

	go func() {
		for {
			select {
			case data := <-wrapped.writes:
				_, _ = wrapped.Conn.Write(data)
			case <-wrapped.done:
				return
			}
		}
	}()

	return wrapped
}

func (conn *bufferedConn) Write(data []byte) (resultCount int, err error) {
	select {
	case conn.writes <- append([]byte(nil), data...):
		return len(data), nil
	case <-conn.done:
		return 0, net.ErrClosed
	}
}

func (conn *bufferedConn) Close() (err error) {
	conn.once.Do(func() { close(conn.done) })

	return conn.Conn.Close()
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

func TestHTTPScenarios(t *testing.T) {
	t.Parallel()

	handler, err := registry.All()["http"](config.Listener{Scenarios: []string{"api"}})
	if err != nil {
		t.Fatal(err)
	}

	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	_ = client.SetDeadline(time.Now().Add(3 * time.Second))

	tcpHandler, ok := handler.(module.TCP)
	if !ok {
		t.Fatal("module does not support TCP")
	}

	go func() {
		_ = tcpHandler.ServeConn(context.Background(), server, &module.Session{Emit: func(event.Event) (err error) { return nil }})
	}()

	_, err = io.WriteString(client, "POST /wp-login.php HTTP/1.1\r\nHost: example.org\r\nContent-Length: 0\r\n\r\n")
	if err != nil {
		t.Fatal(err)
	}

	var line string

	line, err = bufio.NewReader(client).ReadString('\n')
	if err != nil || !strings.Contains(line, "404") {
		t.Fatalf("disabled scenario returned %q: %v", line, err)
	}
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
