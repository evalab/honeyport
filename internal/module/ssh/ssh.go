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
	serverConn, channels, requests, localErr := gossh.NewServerConn(conn, &serverConfig)
	_ = serverConn
	_ = channels
	_ = requests

	return localErr
}

const sshKeyBits = 2048

var errAuthenticationFailed = errors.New("authentication failed")

type Handler struct{ server *gossh.ServerConfig }

func New(_ config.Listener) (resultValue any, err error) {
	key, localErr := rsa.GenerateKey(rand.Reader, sshKeyBits)
	if localErr != nil {
		return nil, localErr
	}

	var signer gossh.Signer

	signer, localErr = gossh.NewSignerFromKey(key)
	if localErr != nil {
		return nil, localErr
	}

	serverConfig := &gossh.ServerConfig{}
	serverConfig.AddHostKey(signer)

	return Handler{server: serverConfig}, nil
}
func Registry() (resultMap map[string]core.Factory) { return map[string]core.Factory{"ssh": New} }
