package standard

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"

	"github.com/evalab/portdome/internal/module"
)

func (h *Handler) http(conn net.Conn, session *module.Session) error {
	reader := bufio.NewReader(io.LimitReader(conn, maxRequestInput))

	req, err := http.ReadRequest(reader)
	if err != nil {
		return err
	}
	defer req.Body.Close()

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

func (h *Handler) recordHTTPRequest(req *http.Request, session *module.Session) {
	if req.Header.Get("Authorization") != "" {
		session.Event("auth_attempt", "denied", "authorization header")
	}

	if h.name == "docker" && req.Method != http.MethodGet {
		session.Event("protected_request", "denied", req.URL.Path)
	}
}

func (h *Handler) httpResponse(req *http.Request, session *module.Session) (int, string) {
	path := req.URL.Path
	switch {
	case h.name == "docker" && path == "/_ping":
		return http.StatusOK, "OK\n"
	case h.name == "docker" && path == "/version":
		return http.StatusOK, `{"Version":"0.0.0"}`
	case h.isWordPress() && path == "/wp-login.php":
		return wordpressResponse(req, session)
	case h.isAPI() && path == "/api/login":
		session.Event("auth_attempt", "denied", "api")

		return http.StatusUnauthorized, `{"error":"unauthorized"}`
	default:
		return http.StatusNotFound, "Not Found\n"
	}
}

func (h *Handler) isWordPress() bool {
	return h.name == "wordpress" || (h.name == "http" && (len(h.scenarios) == 0 || slices.Contains(h.scenarios, "wordpress")))
}
func (h *Handler) isAPI() bool {
	return h.name == "api" || (h.name == "http" && (len(h.scenarios) == 0 || slices.Contains(h.scenarios, "api")))
}

func wordpressResponse(req *http.Request, session *module.Session) (int, string) {
	if req.Method != http.MethodPost {
		return http.StatusOK, "<html><form method=post><input name=log><input name=pwd type=password></form></html>"
	}

	session.Event("auth_attempt", "denied", "wordpress")

	return http.StatusForbidden, "Login failed\n"
}
