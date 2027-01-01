package registry_test

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/evalab/honeyport/internal/config"
	"github.com/evalab/honeyport/internal/event"
	"github.com/evalab/honeyport/internal/module"
	"github.com/evalab/honeyport/internal/module/registry"
	"github.com/evalab/honeyport/internal/testutil"
)

func TestDockerHTTPClient(t *testing.T) {
	t.Parallel()

	value, err := registry.All()["docker"](config.Listener{})
	if err != nil {
		t.Fatal(err)
	}

	handler, ok := value.(module.TCP)
	if !ok {
		t.Fatal("missing TCP handler")
	}

	clientConn, serverConn := net.Pipe()
	testutil.SetDeadline(t, clientConn, time.Now().Add(3*time.Second))

	events := make(chan event.Event, 2)

	serverDone := testutil.Serve(serverConn, func() (err error) {
		return handler.ServeConn(context.Background(), serverConn, &module.Session{Emit: func(entry event.Event) (err error) {
			events <- entry

			return nil
		}})
	})

	transport := &http.Transport{DialContext: func(context.Context, string, string) (resultConn net.Conn, err error) {
		return clientConn, nil
	}}
	defer transport.CloseIdleConnections()

	client := &http.Client{Transport: transport, Timeout: 3 * time.Second}

	body := strings.NewReader("{}")

	request, err := http.NewRequestWithContext(
		context.Background(),
		http.MethodPost,
		"http://decoy/v1.50/containers/create",
		body,
	)
	if err != nil {
		t.Fatal(err)
	}

	request.Header.Set("Content-Type", "application/json")

	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		err := response.Body.Close()
		if err != nil {
			t.Error(err)
		}
	}()

	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("unexpected status %d", response.StatusCode)
	}

	_, err = io.Copy(io.Discard, response.Body)
	if err != nil {
		t.Fatal(err)
	}

	requireProtectedRequest(t, events)

	testutil.Wait(t, serverDone)
	testutil.Close(t, clientConn)
}

func requireProtectedRequest(t *testing.T, events <-chan event.Event) {
	t.Helper()

	select {
	case entry := <-events:
		if entry.Event != "protected_request" {
			t.Fatalf("unexpected event: %+v", entry)
		}
	case <-time.After(time.Second):
		t.Fatal("no protected request event")
	}
}

func TestDockerVersionedPaths(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		path string
		body string
	}{
		{path: "/v1.57/version", body: `"ApiVersion"`},
		{path: "/v1.57/containers/json", body: "[]"},
	} {
		status, body := dockerGET(t, test.path)
		if status != http.StatusOK || !strings.Contains(body, test.body) {
			t.Fatalf("path %s returned %d %s", test.path, status, body)
		}
	}
}

func dockerGET(t *testing.T, path string) (statusCode int, body string) {
	t.Helper()

	value, err := registry.All()["docker"](config.Listener{})
	if err != nil {
		t.Fatal(err)
	}

	handler, ok := value.(module.TCP)
	if !ok {
		t.Fatal("missing TCP handler")
	}

	clientConn, serverConn := net.Pipe()
	testutil.SetDeadline(t, clientConn, time.Now().Add(3*time.Second))

	serverDone := testutil.Serve(serverConn, func() (err error) {
		return handler.ServeConn(context.Background(), serverConn, &module.Session{})
	})

	transport := &http.Transport{DialContext: func(context.Context, string, string) (resultConn net.Conn, err error) {
		return clientConn, nil
	}}
	defer transport.CloseIdleConnections()

	client := &http.Client{Transport: transport, Timeout: 3 * time.Second}

	request, err := http.NewRequestWithContext(
		context.Background(),
		http.MethodGet,
		"http://decoy"+path,
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}

	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		err := response.Body.Close()
		if err != nil {
			t.Error(err)
		}
	}()

	buffer, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}

	testutil.Wait(t, serverDone)
	testutil.Close(t, clientConn)

	return response.StatusCode, string(buffer)
}
