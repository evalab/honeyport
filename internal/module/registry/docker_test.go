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
	_ = clientConn.SetDeadline(time.Now().Add(3 * time.Second))
	events := make(chan event.Event, 2)

	go func() {
		defer serverConn.Close()

		_ = handler.ServeConn(context.Background(), serverConn, &module.Session{Emit: func(entry event.Event) (err error) {
			events <- entry

			return nil
		}})
	}()

	transport := &http.Transport{DialContext: func(context.Context, string, string) (resultConn net.Conn, err error) {
		return clientConn, nil
	}}
	defer transport.CloseIdleConnections()

	client := &http.Client{Transport: transport, Timeout: 3 * time.Second}

	body := strings.NewReader("{}")

	var request *http.Request

	request, err = http.NewRequestWithContext(
		context.Background(),
		http.MethodPost,
		"http://decoy/v1.50/containers/create",
		body,
	)
	if err != nil {
		t.Fatal(err)
	}

	request.Header.Set("Content-Type", "application/json")

	var response *http.Response

	response, err = client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()

	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("unexpected status %d", response.StatusCode)
	}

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
	_ = clientConn.SetDeadline(time.Now().Add(3 * time.Second))

	go func() {
		defer serverConn.Close()

		_ = handler.ServeConn(context.Background(), serverConn, &module.Session{})
	}()

	transport := &http.Transport{DialContext: func(context.Context, string, string) (resultConn net.Conn, err error) {
		return clientConn, nil
	}}
	defer transport.CloseIdleConnections()

	client := &http.Client{Transport: transport, Timeout: 3 * time.Second}

	var request *http.Request

	request, err = http.NewRequestWithContext(
		context.Background(),
		http.MethodGet,
		"http://decoy"+path,
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}

	var response *http.Response

	response, err = client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()

	var buffer []byte

	buffer, err = io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}

	return response.StatusCode, string(buffer)
}
