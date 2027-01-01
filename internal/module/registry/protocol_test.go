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
	"github.com/evalab/honeyport/internal/testutil"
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

	testutil.SetDeadline(t, client, time.Now().Add(3*time.Second))

	events := make(chan event.Event, 16)
	session := &module.Session{
		Name: name,
		Emit: func(e event.Event) (err error) {
			events <- e

			return nil
		},
	}

	serverDone := testutil.Serve(server, func() (err error) {
		defer close(events)

		return tcpHandler.ServeConn(context.Background(), server, session)
	})

	t.Cleanup(func() {
		testutil.Close(t, client)
		testutil.Wait(t, serverDone)
	})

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

	testutil.Write(t, conn, []byte("USER demo\r\nPASS secret\r\n"))

	userReply, err := reader.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}

	buffer, err := reader.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}

	if !strings.HasPrefix(userReply, "331") || !strings.HasPrefix(buffer, "530") {
		t.Fatalf("%q %q", userReply, buffer)
	}

	testutil.Close(t, conn)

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

	defer testutil.Close(t, client)
	defer testutil.Close(t, server)

	testutil.SetDeadline(t, client, time.Now().Add(3*time.Second))
	testutil.SetDeadline(t, server, time.Now().Add(3*time.Second))

	events := make(chan event.Event, 1)
	serverDone := testutil.Serve(server, func() (err error) {
		defer close(events)

		return handler.ServeConn(context.Background(), server, &module.Session{Emit: func(e event.Event) (err error) {
			events <- e

			return nil
		}})
	})

	clientConfig := &ssh.ClientConfig{
		User:            "demo",
		Auth:            []ssh.AuthMethod{ssh.Password("secret")},
		HostKeyCallback: func(_ string, _ net.Addr, _ ssh.PublicKey) (err error) { return nil },
	}

	sshConn, _, _, err := ssh.NewClientConn(client, "honeyport.invalid:22", clientConfig)
	if err == nil {
		testutil.Close(t, sshConn)

		t.Fatal("login unexpectedly succeeded")
	}

	hasAuth(t, events)

	select {
	case result := <-serverDone:
		if result.HandlerErr == nil || result.CloseErr != nil {
			t.Fatalf("unexpected SSH result: %+v", result)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("SSH handler did not stop")
	}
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
				_, err := wrapped.Conn.Write(data)
				if err != nil {
					return
				}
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
	testutil.Write(t, conn, []byte("*2\r\n$4\r\nAUTH\r\n$6\r\nsecret\r\n"))

	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "-WRONGPASS") {
		t.Fatalf("%q %v", line, err)
	}

	testutil.Close(t, conn)

	hasAuth(t, events)
}

func TestHTTPLogin(t *testing.T) {
	t.Parallel()
	conn, events := serve(t, "wordpress")
	testutil.Write(t, conn, []byte("POST /wp-login.php HTTP/1.1\r\nHost: example.org\r\nContent-Length: 0\r\n\r\n"))

	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil || !strings.Contains(line, "403") {
		t.Fatalf("%q %v", line, err)
	}

	testutil.Close(t, conn)

	hasAuth(t, events)
}

func TestHTTPScenarios(t *testing.T) {
	t.Parallel()

	handler, err := registry.All()["http"](config.Listener{Scenarios: []string{"api"}})
	if err != nil {
		t.Fatal(err)
	}

	client, server := net.Pipe()
	defer testutil.Close(t, client)
	defer testutil.Close(t, server)

	testutil.SetDeadline(t, client, time.Now().Add(3*time.Second))

	tcpHandler, ok := handler.(module.TCP)
	if !ok {
		t.Fatal("module does not support TCP")
	}

	serverDone := testutil.Serve(server, func() (err error) {
		return tcpHandler.ServeConn(context.Background(), server, &module.Session{
			Emit: func(event.Event) (err error) { return nil },
		})
	})

	_, err = io.WriteString(client, "POST /wp-login.php HTTP/1.1\r\nHost: example.org\r\nContent-Length: 0\r\n\r\n")
	if err != nil {
		t.Fatal(err)
	}

	line, err := bufio.NewReader(client).ReadString('\n')
	if err != nil || !strings.Contains(line, "404") {
		t.Fatalf("disabled scenario returned %q: %v", line, err)
	}

	testutil.Close(t, client)

	testutil.Wait(t, serverDone)
}

func TestVNCAuth(t *testing.T) {
	t.Parallel()
	conn, events := serve(t, "vnc")
	buffer := make([]byte, 16)

	_, err := io.ReadFull(conn, buffer[:12])
	if err != nil {
		t.Fatal(err)
	}

	testutil.Write(t, conn, buffer[:12])

	_, err = io.ReadFull(conn, buffer[:2])
	if err != nil {
		t.Fatal(err)
	}

	testutil.Write(t, conn, []byte{2})

	_, err = io.ReadFull(conn, buffer)
	if err != nil {
		t.Fatal(err)
	}

	testutil.Write(t, conn, buffer)

	_, err = io.ReadFull(conn, buffer[:4])
	if err != nil {
		t.Fatal(err)
	}

	if binary.BigEndian.Uint32(buffer[:4]) != 1 {
		t.Fatalf("unexpected status %d", binary.BigEndian.Uint32(buffer[:4]))
	}

	testutil.Close(t, conn)

	hasAuth(t, events)
}
