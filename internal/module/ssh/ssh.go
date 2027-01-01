package ssh

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"net"

	"github.com/evalab/honeyport/internal/config"
	"github.com/evalab/honeyport/internal/core"

	"github.com/evalab/honeyport/internal/module"
	gossh "golang.org/x/crypto/ssh"
)

func (h Handler) ServeConn(_ context.Context, conn net.Conn, session *module.Session) (err error) {
	serverConfig := *h.server
	serverConfig.PasswordCallback = func(meta gossh.ConnMetadata, password []byte) (resultPermissions *gossh.Permissions, err error) {
		session.Event("auth_attempt", "denied", meta.User())

		return nil, errAuthenticationFailed
	}
	serverConfig.PublicKeyCallback = func(meta gossh.ConnMetadata, _ gossh.PublicKey) (resultPermissions *gossh.Permissions, err error) {
		session.Event("auth_attempt", "denied", meta.User())

		return nil, errAuthenticationFailed
	}
	serverConfig.KeyboardInteractiveCallback = func(
		meta gossh.ConnMetadata, _ gossh.KeyboardInteractiveChallenge,
	) (resultPermissions *gossh.Permissions, err error) {
		session.Event("auth_attempt", "denied", meta.User())

		return nil, errAuthenticationFailed
	}

	var serverConn *gossh.ServerConn

	serverConn, _, _, err = gossh.NewServerConn(conn, &serverConfig)
	if err != nil {
		return err
	}

	return errors.Join(errUnexpectedAuthentication, serverConn.Close())
}

const sshKeyBits = 2048

var errAuthenticationFailed = errors.New("authentication failed")
var errUnexpectedAuthentication = errors.New("SSH authentication unexpectedly succeeded")

type Handler struct{ server *gossh.ServerConfig }

func New(_ config.Listener) (resultValue any, err error) {
	key, err := rsa.GenerateKey(rand.Reader, sshKeyBits)
	if err != nil {
		return nil, err
	}

	signer, err := gossh.NewSignerFromKey(key)
	if err != nil {
		return nil, err
	}

	serverConfig := &gossh.ServerConfig{}
	serverConfig.AddHostKey(signer)

	return Handler{server: serverConfig}, nil
}
func Registry() (resultMap map[string]core.Factory) { return map[string]core.Factory{"ssh": New} }
