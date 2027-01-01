package web

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"

	"github.com/evalab/honeyport/internal/cleanup"
	"github.com/evalab/honeyport/internal/config"
	"github.com/evalab/honeyport/internal/core"

	"github.com/evalab/honeyport/internal/module"
)

func (h Handler) ServeConn(_ context.Context, conn net.Conn, session *module.Session) (err error) {
	reader := bufio.NewReader(io.LimitReader(conn, maxRequestInput))

	req, err := http.ReadRequest(reader)
	if err != nil {
		return err
	}
	defer func() {
		err = cleanup.CloseAll(err, req.Body.Close)
	}()

	code, body := h.httpResponse(req, session)

	h.recordHTTPRequest(req, session)

	resp := &http.Response{
		StatusCode: code,
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header: http.Header{
			"Content-Type": {"text/plain; charset=utf-8"},
			"Connection":   {"close"},
		},
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)),
		Close:         true,
	}

	return resp.Write(conn)
}

func (h Handler) recordHTTPRequest(req *http.Request, session *module.Session) {
	if req.Header.Get("Authorization") != "" {
		session.Event("auth_attempt", "denied", "authorization header")
	}

	if h.name == "docker" && req.Method != http.MethodGet {
		session.Event("protected_request", "denied", req.URL.Path)
	}
}

func (h Handler) httpResponse(req *http.Request, session *module.Session) (statusCode int, body string) {
	if h.name == "docker" {
		return dockerResponse(req)
	}

	switch {
	case h.isWordPress() && req.URL.Path == "/wp-login.php":
		return wordpressResponse(req, session)
	case h.isAPI() && req.URL.Path == "/api/login":
		session.Event("auth_attempt", "denied", "api")

		return http.StatusUnauthorized, `{"error":"unauthorized"}`
	default:
		return http.StatusNotFound, "Not Found\n"
	}
}

func dockerResponse(req *http.Request) (statusCode int, body string) {
	path := dockerPath(req.URL.Path)

	switch {
	case path == "/_ping":
		return http.StatusOK, "OK\n"
	case path == "/version":
		return http.StatusOK, `{"Version":"28.0.0","ApiVersion":"1.50","MinAPIVersion":"1.24","Os":"linux","Arch":"amd64"}`
	case path == "/containers/json" && req.Method == http.MethodGet:
		return http.StatusOK, `[]`
	case req.Method != http.MethodGet:
		return http.StatusForbidden, `{"message":"access denied"}`
	default:
		return http.StatusNotFound, "Not Found\n"
	}
}

func dockerPath(path string) (resultText string) {
	version, ok := strings.CutPrefix(path, "/v")
	if !ok {
		return path
	}

	separator := strings.IndexByte(version, '/')
	if separator < 0 {
		return path
	}

	major, minor, ok := strings.Cut(version[:separator], ".")
	if !ok || !decimal(major) || !decimal(minor) {
		return path
	}

	return version[separator:]
}

func decimal(part string) (resultOK bool) {
	if part == "" {
		return false
	}

	for _, digit := range part {
		if digit < '0' || digit > '9' {
			return false
		}
	}

	return true
}

func (h Handler) isWordPress() (resultOK bool) {
	if h.name == "wordpress" {
		return true
	}

	return h.name == "http" && (len(h.scenarios) == 0 || slices.Contains(h.scenarios, "wordpress"))
}

func (h Handler) isAPI() (resultOK bool) {
	return h.name == "api" || (h.name == "http" && (len(h.scenarios) == 0 || slices.Contains(h.scenarios, "api")))
}

func wordpressResponse(req *http.Request, session *module.Session) (statusCode int, body string) {
	if req.Method != http.MethodPost {
		return http.StatusOK, "<html><form method=post><input name=log><input name=pwd type=password></form></html>"
	}

	session.Event("auth_attempt", "denied", "wordpress")

	return http.StatusForbidden, "Login failed\n"
}

const maxRequestInput = 65536

type Handler struct {
	name      string
	scenarios []string
}

func Registry() (factories map[string]core.Factory) {
	factories = make(map[string]core.Factory)
	for _, name := range []string{"http", "wordpress", "api", "docker"} {
		factories[name] = func(listener config.Listener) (resultValue any, err error) {
			return Handler{name: name, scenarios: listener.Scenarios}, nil
		}
	}

	return factories
}
