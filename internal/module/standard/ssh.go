package standard

import (
	"net"

	"github.com/evalab/portdome/internal/module"
	"golang.org/x/crypto/ssh"
)

func (h *Handler) serveSSH(conn net.Conn, session *module.Session) error {
	serverConfig := *h.ssh
	serverConfig.PasswordCallback = func(meta ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
		session.Event("auth_attempt", "denied", meta.User())

		return nil, errAuthenticationFailed
	}
	serverConfig.PublicKeyCallback = func(meta ssh.ConnMetadata, _ ssh.PublicKey) (*ssh.Permissions, error) {
		session.Event("auth_attempt", "denied", meta.User())

		return nil, errAuthenticationFailed
	}
	serverConfig.KeyboardInteractiveCallback = func(meta ssh.ConnMetadata, _ ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
		session.Event("auth_attempt", "denied", meta.User())

		return nil, errAuthenticationFailed
	}
	serverConn, channels, requests, err := ssh.NewServerConn(conn, &serverConfig)
	_ = serverConn
	_ = channels
	_ = requests

	return err
}
