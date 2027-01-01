package standard

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"errors"
	"net"

	"github.com/evalab/portdome/internal/config"
	"github.com/evalab/portdome/internal/core"
	"github.com/evalab/portdome/internal/module"
	"golang.org/x/crypto/ssh"
)

type Handler struct {
	name      string
	scenarios []string
	ssh       *ssh.ServerConfig
	startTLS  *tls.Config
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
		"redis", "mysql", "postgres", "vnc",
	}

	registry := make(map[string]core.Factory, len(names))
	for _, name := range names {
		registry[name] = func(listener config.Listener) (any, error) { return newHandler(name, listener) }
	}

	return registry
}

func newHandler(name string, listener config.Listener) (*Handler, error) {
	handler := &Handler{name: name, scenarios: listener.Scenarios}
	if listener.StartTLS != nil {
		cert, err := tls.LoadX509KeyPair(listener.StartTLS.Cert, listener.StartTLS.Key)
		if err != nil {
			return nil, err
		}

		handler.startTLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	}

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
		"vnc": h.vnc,
	}

	return handlers[h.name](conn, session)
}
