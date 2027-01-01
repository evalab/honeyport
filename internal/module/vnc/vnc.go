package vnc

import (
	"context"
	"crypto/rand"
	"io"
	"net"

	"github.com/evalab/honeyport/internal/config"
	"github.com/evalab/honeyport/internal/core"

	"github.com/evalab/honeyport/internal/module"
)

func (h Handler) ServeConn(_ context.Context, conn net.Conn, session *module.Session) (err error) {
	_, localErr := io.WriteString(conn, "RFB 003.008\n")
	if localErr != nil {
		return localErr
	}

	packet := make([]byte, vncChallengeSize)

	_, localErr = io.ReadFull(conn, packet[:12])
	if localErr != nil {
		return localErr
	}

	_, localErr = conn.Write([]byte{1, 2})
	if localErr != nil {
		return localErr
	}

	_, localErr = io.ReadFull(conn, packet[:1])
	if localErr != nil {
		return localErr
	}

	session.Event("auth_attempt", "selected", "")

	if packet[0] != vncPasswordType {
		return nil
	}

	return vncPassword(conn, session, packet)
}

func vncPassword(conn net.Conn, session *module.Session, packet []byte) (err error) {
	challenge := make([]byte, vncChallengeSize)

	_, localErr := rand.Read(challenge)
	if localErr != nil {
		return localErr
	}

	_, localErr = conn.Write(challenge)
	if localErr != nil {
		return localErr
	}

	_, localErr = io.ReadFull(conn, packet)
	if localErr != nil {
		return localErr
	}

	session.Event("auth_attempt", "denied", "")

	_, localErr = conn.Write([]byte{0, 0, 0, 1})

	return localErr
}

const (
	vncChallengeSize = 16
	vncPasswordType  = 2
)

type Handler struct{}

func New(_ config.Listener) (resultValue any, err error) { return Handler{}, nil }
func Registry() (resultMap map[string]core.Factory)      { return map[string]core.Factory{"vnc": New} }
