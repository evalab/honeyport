package standard

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"

	"github.com/evalab/portdome/internal/config"
	"github.com/evalab/portdome/internal/core"
	"github.com/evalab/portdome/internal/module"
	"golang.org/x/crypto/ssh"
)

type Handler struct {
	name      string
	scenarios []string
	ssh       *ssh.ServerConfig
}

const (
	sshKeyBits             = 2048
	imapCommandFields      = 2
	maxLineInput           = 16384
	maxRequestInput        = 65536
	maxPacketInput         = 8192
	postgresSSLRequest     = 80877103
	postgresProtocol3      = 196608
	postgresMessageHeader  = 5
	mysqlCapabilityMask    = 0xff
	mysqlCharset           = 33
	mysqlHandshakeCapacity = 128
	mysqlProtocolVersion   = 10
	mysqlStatusFlags       = 2
	mysqlAuthDataLength    = 21
	mysqlReservedBytes     = 10
	mysqlPacketLengthShift = 8
	mysqlPacketHighShift   = 16
	mysqlHeaderSize        = 4
	vncChallengeSize       = 16
	vncPasswordType        = 2
	rdpPacketSize          = 1024
	smbMinimumPacketSize   = 8
	mongoHeaderSize        = 16
	redisLineEndingSize    = 2
	maxRedisParts          = 32
	maxRedisPartSize       = 4096
	postgresStartupMin     = 8
)

var errAuthenticationFailed = errors.New("authentication failed")
var errInvalidRedisPacket = errors.New("invalid Redis packet")
var errInvalidPostgresPacket = errors.New("invalid PostgreSQL packet")

func Registry() map[string]core.Factory {
	names := []string{
		"http", "wordpress", "api", "docker", "ssh", "ftp", "smtp", "imap",
		"redis", "mysql", "postgres", "mongo", "vnc", "rdp", "smb",
	}

	registry := make(map[string]core.Factory, len(names))
	for _, name := range names {
		registry[name] = func(listener config.Listener) (any, error) { return newHandler(name, listener) }
	}

	return registry
}

func newHandler(name string, listener config.Listener) (*Handler, error) {
	handler := &Handler{name: name, scenarios: listener.Scenarios}
	if name != "ssh" {
		return handler, nil
	}

	key, err := rsa.GenerateKey(rand.Reader, sshKeyBits)
	if err != nil {
		return nil, err
	}

	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		return nil, err
	}

	serverConfig := &ssh.ServerConfig{}
	serverConfig.AddHostKey(signer)
	handler.ssh = serverConfig

	return handler, nil
}

type serveFunc func(net.Conn, *module.Session) error

func (h *Handler) ServeConn(_ context.Context, conn net.Conn, session *module.Session) error {
	handlers := map[string]serveFunc{
		"http": h.http, "wordpress": h.http, "api": h.http, "docker": h.http,
		"ssh": h.serveSSH, "ftp": h.ftp, "smtp": h.smtp, "imap": h.imap,
		"redis": h.redis, "postgres": h.postgres, "mysql": h.mysql,
		"vnc": h.vnc, "rdp": h.rdp, "smb": h.smb, "mongo": h.mongo,
	}

	return handlers[h.name](conn, session)
}

func (h *Handler) ftp(conn net.Conn, session *module.Session) error {
	return h.lines(conn, "220 FTP ready\r\n", func(line string) string {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			return "500 Invalid command\r\n"
		}

		switch strings.ToUpper(fields[0]) {
		case "USER":
			session.Event("auth_attempt", "user", "")

			return "331 Password required\r\n"
		case "PASS":
			session.Event("auth_attempt", "denied", "")

			return "530 Login incorrect\r\n"
		case "QUIT":
			return "221 Goodbye\r\n"
		default:
			return "502 Command not implemented\r\n"
		}
	})
}

func (h *Handler) smtp(conn net.Conn, session *module.Session) error {
	return h.lines(conn, "220 mail.example ESMTP\r\n", func(line string) string {
		upper := strings.ToUpper(line)
		if strings.HasPrefix(upper, "EHLO") {
			return "250-mail.example\r\n250 AUTH PLAIN LOGIN\r\n"
		}

		if strings.HasPrefix(upper, "AUTH ") {
			session.Event("auth_attempt", "denied", "")

			return "535 Authentication failed\r\n"
		}

		return "502 Command not implemented\r\n"
	})
}

func (h *Handler) imap(conn net.Conn, session *module.Session) error {
	return h.lines(conn, "* OK IMAP4rev1 ready\r\n", func(line string) string {
		fields := strings.Fields(line)
		if len(fields) < imapCommandFields {
			return "* BAD invalid command\r\n"
		}

		tag := fields[0]
		switch strings.ToUpper(fields[1]) {
		case "CAPABILITY":
			return "* CAPABILITY IMAP4rev1 AUTH=PLAIN\r\n" + tag + " OK CAPABILITY completed\r\n"
		case "LOGIN", "AUTHENTICATE":
			session.Event("auth_attempt", "denied", "")

			return tag + " NO authentication failed\r\n"
		default:
			return tag + " BAD unsupported\r\n"
		}
	})
}

func (h *Handler) lines(conn net.Conn, banner string, respond func(string) string) error {
	_, err := io.WriteString(conn, banner)
	if err != nil {
		return err
	}

	reader := bufio.NewReader(io.LimitReader(conn, maxLineInput))
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return err
		}

		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		_, err = io.WriteString(conn, respond(line))
		if err != nil {
			return err
		}
	}
}

func (h *Handler) http(conn net.Conn, session *module.Session) error {
	reader := bufio.NewReader(io.LimitReader(conn, maxRequestInput))

	req, err := http.ReadRequest(reader)
	if err != nil {
		return err
	}
	defer req.Body.Close()

	code, body := h.httpResponse(req, session)

	if req.Header.Get("Authorization") != "" {
		session.Event("auth_attempt", "denied", "authorization header")
	}

	if h.name == "docker" && req.Method != http.MethodGet {
		session.Event("protected_request", "denied", req.URL.Path)
	}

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

func (h *Handler) isWordPress() bool { return h.name == "wordpress" || h.name == "http" }
func (h *Handler) isAPI() bool       { return h.name == "api" || h.name == "http" }

func wordpressResponse(req *http.Request, session *module.Session) (int, string) {
	if req.Method != http.MethodPost {
		return http.StatusOK, "<html><form method=post><input name=log><input name=pwd type=password></form></html>"
	}

	session.Event("auth_attempt", "denied", "wordpress")

	return http.StatusForbidden, "Login failed\n"
}

func (h *Handler) serveSSH(conn net.Conn, session *module.Session) error {
	serverConfig := *h.ssh
	serverConfig.PasswordCallback = func(meta ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
		session.Event("auth_attempt", "denied", meta.User())

		return nil, errAuthenticationFailed
	}
	serverConn, channels, requests, err := ssh.NewServerConn(conn, &serverConfig)
	_ = serverConn
	_ = channels
	_ = requests

	return err
}
func (h *Handler) redis(conn net.Conn, session *module.Session) error {
	reader := bufio.NewReader(io.LimitReader(conn, maxRequestInput))
	for {
		parts, err := readRedisArray(reader)
		if err != nil {
			return err
		}

		response := "-NOAUTH Authentication required.\r\n"

		switch strings.ToUpper(parts[0]) {
		case "PING":
			response = "+PONG\r\n"
		case "AUTH":
			session.Event("auth_attempt", "denied", "")

			response = "-WRONGPASS invalid username-password pair\r\n"
		}

		_, err = io.WriteString(conn, response)
		if err != nil {
			return err
		}
	}
}

func readRedisArray(reader *bufio.Reader) ([]string, error) {
	line, err := reader.ReadString('\n')
	if err != nil {
		return nil, err
	}

	if !strings.HasPrefix(line, "*") {
		return nil, errInvalidRedisPacket
	}

	var count int

	_, err = fmt.Sscanf(line, "*%d", &count)
	if err != nil {
		return nil, err
	}

	if count < 1 || count > maxRedisParts {
		return nil, errInvalidRedisPacket
	}

	parts := make([]string, count)
	for index := range parts {
		part, err := readRedisPart(reader)
		if err != nil {
			return nil, err
		}

		parts[index] = part
	}

	return parts, nil
}

func readRedisPart(reader *bufio.Reader) (string, error) {
	header, err := reader.ReadString('\n')
	if err != nil {
		return "", err
	}

	var size int

	_, err = fmt.Sscanf(header, "$%d", &size)
	if err != nil {
		return "", err
	}

	if size < 0 || size > maxRedisPartSize {
		return "", errInvalidRedisPacket
	}

	packet := make([]byte, size+redisLineEndingSize)

	_, err = io.ReadFull(reader, packet)
	if err != nil {
		return "", err
	}

	if string(packet[size:]) != "\r\n" {
		return "", errInvalidRedisPacket
	}

	return string(packet[:size]), nil
}

func (h *Handler) postgres(conn net.Conn, session *module.Session) error {
	code, err := readPostgresStartup(conn)
	if err != nil {
		return err
	}

	if code == postgresSSLRequest {
		_, err = conn.Write([]byte("N"))
		if err != nil {
			return err
		}

		code, err = readPostgresStartup(conn)
		if err != nil {
			return err
		}
	}

	if code != postgresProtocol3 {
		return errInvalidPostgresPacket
	}

	return postgresLogin(conn, session)
}

func postgresLogin(conn net.Conn, session *module.Session) error {
	session.Event("auth_attempt", "startup", "")

	_, err := conn.Write([]byte{0, 0, 0, 8, 0, 0, 0, 3})
	if err != nil {
		return err
	}

	header := make([]byte, postgresMessageHeader)

	_, err = io.ReadFull(conn, header)
	if err != nil {
		return err
	}

	size := int(binary.BigEndian.Uint32(header[1:]))
	if header[0] != 'p' || size < mysqlHeaderSize || size > maxPacketInput {
		return errInvalidPostgresPacket
	}

	_, err = io.CopyN(io.Discard, conn, int64(size-mysqlHeaderSize))
	if err != nil {
		return err
	}

	session.Event("auth_attempt", "denied", "")

	_, err = io.WriteString(conn, "E\x00\x00\x00\x1cSFATAL\x00C28P01\x00Mdenied\x00\x00")

	return err
}

func readPostgresStartup(conn net.Conn) (uint32, error) {
	header := make([]byte, postgresStartupMin)

	_, err := io.ReadFull(conn, header)
	if err != nil {
		return 0, err
	}

	size := int(binary.BigEndian.Uint32(header[:mysqlHeaderSize]))
	if size < postgresStartupMin || size > maxPacketInput {
		return 0, errInvalidPostgresPacket
	}

	_, err = io.CopyN(io.Discard, conn, int64(size-postgresStartupMin))
	if err != nil {
		return 0, err
	}

	return binary.BigEndian.Uint32(header[mysqlHeaderSize:]), nil
}

func (h *Handler) mysql(conn net.Conn, session *module.Session) error {
	payload := make([]byte, 0, mysqlHandshakeCapacity)
	payload = append(payload, mysqlProtocolVersion)
	payload = append(payload, []byte("5.7.0-portdome\x00")...)
	payload = append(payload, 1, 0, 0, 0)
	payload = append(payload, []byte("abcdefgh\x00")...)
	payload = append(payload,
		mysqlCapabilityMask, mysqlCapabilityMask, mysqlCharset, mysqlStatusFlags,
		0, mysqlCapabilityMask, mysqlCapabilityMask, mysqlAuthDataLength,
	)
	payload = append(payload, make([]byte, mysqlReservedBytes)...)
	payload = append(payload, []byte("ijklmnopqrst\x00mysql_native_password\x00")...)

	head := []byte{byte(len(payload)), byte(len(payload) >> mysqlPacketLengthShift), byte(len(payload) >> mysqlPacketHighShift), 0}

	_, err := conn.Write(append(head, payload...))
	if err != nil {
		return err
	}

	hdr := make([]byte, mysqlHeaderSize)

	_, err = io.ReadFull(conn, hdr)
	if err != nil {
		return err
	}

	count := int(hdr[0]) | int(hdr[1])<<mysqlPacketLengthShift | int(hdr[2])<<mysqlPacketHighShift
	if count < 1 || count > maxPacketInput {
		return nil
	}

	_, err = io.CopyN(io.Discard, conn, int64(count))
	if err != nil {
		return err
	}

	session.Event("auth_attempt", "denied", "")

	msg := []byte("\xff\x15\x04#28000Access denied")
	_, err = conn.Write(append([]byte{byte(len(msg)), 0, 0, 2}, msg...))

	return err
}
func (h *Handler) vnc(conn net.Conn, session *module.Session) error {
	_, err := io.WriteString(conn, "RFB 003.008\n")
	if err != nil {
		return err
	}

	packet := make([]byte, vncChallengeSize)

	_, err = io.ReadFull(conn, packet[:12])
	if err != nil {
		return err
	}

	_, err = conn.Write([]byte{1, 2})
	if err != nil {
		return err
	}

	_, err = io.ReadFull(conn, packet[:1])
	if err != nil {
		return err
	}

	session.Event("auth_attempt", "selected", "")

	if packet[0] != vncPasswordType {
		return nil
	}

	return vncPassword(conn, session, packet)
}

func vncPassword(conn net.Conn, session *module.Session, packet []byte) error {
	challenge := make([]byte, vncChallengeSize)

	_, err := rand.Read(challenge)
	if err != nil {
		return err
	}

	_, err = conn.Write(challenge)
	if err != nil {
		return err
	}

	_, err = io.ReadFull(conn, packet)
	if err != nil {
		return err
	}

	session.Event("auth_attempt", "denied", "")

	_, err = conn.Write([]byte{0, 0, 0, 1})

	return err
}
func (h *Handler) rdp(conn net.Conn, session *module.Session) error {
	packet := make([]byte, rdpPacketSize)

	count, e := conn.Read(packet)
	if e != nil {
		return e
	}

	if count < 7 || packet[0] != 3 {
		return nil
	}

	session.Event("connect", "negotiation", "")

	_, e = conn.Write([]byte{3, 0, 0, 19, 14, 208, 0, 0, 0, 0, 0, 2, 0, 8, 0, 0, 0, 0, 0})

	return e
}
func (h *Handler) smb(conn net.Conn, session *module.Session) error {
	packet := make([]byte, maxPacketInput)

	count, e := conn.Read(packet)
	if e != nil {
		return e
	}

	if count < smbMinimumPacketSize {
		return nil
	}

	session.Event("connect", "negotiation", "")

	return nil
}
func (h *Handler) mongo(conn net.Conn, session *module.Session) error {
	packet := make([]byte, maxPacketInput)

	_, err := io.ReadFull(conn, packet[:mongoHeaderSize])
	if err != nil {
		return err
	}

	count := int(binary.LittleEndian.Uint32(packet[:4]))
	if count < mongoHeaderSize || count > len(packet) {
		return nil
	}

	_, e := io.ReadFull(conn, packet[mongoHeaderSize:count])
	if e != nil {
		return e
	}

	session.Event("protected_request", "observed", fmt.Sprintf("opcode %d", binary.LittleEndian.Uint32(packet[12:mongoHeaderSize])))

	return nil
}
