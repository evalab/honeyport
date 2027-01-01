package core_test

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/evalab/honeyport/internal/config"
	"github.com/evalab/honeyport/internal/core"
	"github.com/evalab/honeyport/internal/event"
	"github.com/evalab/honeyport/internal/module"
	"github.com/evalab/honeyport/internal/testutil"
)

var errHandler = errors.New("handler failed")

type failingHandler struct{ called chan struct{} }

func (handler failingHandler) ServeConn(_ context.Context, _ net.Conn, _ *module.Session) (err error) {
	close(handler.called)

	return errHandler
}

func TestUnknownModule(t *testing.T) {
	t.Parallel()

	var cfg config.Config

	cfg.ListenIP = "127.0.0.1"
	cfg.Listeners = []config.Listener{{Module: "missing", Port: 2222}}

	server := core.New(cfg, nil, nil)

	err := server.Run(context.Background())
	if !errors.Is(err, core.ErrUnknownModule) {
		t.Fatalf("got %v, want unknown module", err)
	}
}

func TestHandlerErrorRecorded(t *testing.T) {
	t.Parallel()

	port := freePort(t)
	path := filepath.Join(t.TempDir(), "events.jsonl")

	writer, err := event.New(path, 16)
	if err != nil {
		t.Fatal(err)
	}

	var cfg config.Config

	cfg.ListenIP = "127.0.0.1"
	cfg.Listeners = []config.Listener{{Module: "failing", Port: port}}
	cfg.Limits.Connections = 2
	cfg.Limits.PerSource = 2
	cfg.Limits.SessionTimeout = time.Second

	called := make(chan struct{})
	registry := map[string]core.Factory{
		"failing": func(config.Listener) (resultValue any, err error) {
			return failingHandler{called: called}, nil
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	runDone := make(chan error, 1)
	go func() { runDone <- core.New(cfg, writer, registry).Run(ctx) }()

	conn := dialReady(t, port)
	testutil.Close(t, conn)

	select {
	case <-called:
	case <-time.After(3 * time.Second):
		t.Fatal("handler was not called")
	}

	cancel()

	err = <-runDone
	if err != nil {
		t.Fatal(err)
	}

	err = writer.Close()
	if err != nil {
		t.Fatal(err)
	}

	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(string(content), `"event":"handler_error"`) ||
		!strings.Contains(string(content), errHandler.Error()) {
		t.Fatalf("handler error not recorded: %s", content)
	}
}

func freePort(t *testing.T) (port int) {
	t.Helper()

	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	address, ok := listener.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatal("unexpected listener address")
	}

	port = address.Port

	err = listener.Close()
	if err != nil {
		t.Fatal(err)
	}

	return port
}

func dialReady(t *testing.T, port int) (conn net.Conn) {
	t.Helper()

	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	deadline := time.Now().Add(3 * time.Second)

	for time.Now().Before(deadline) {
		var err error

		conn, err = (&net.Dialer{Timeout: time.Second}).DialContext(context.Background(), "tcp", address)
		if err == nil {
			return conn
		}

		time.Sleep(10 * time.Millisecond)
	}

	t.Fatal("server did not start")

	return nil
}
