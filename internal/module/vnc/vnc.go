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
	_, err = io.WriteString(conn, "RFB 003.008\n")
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

func vncPassword(conn net.Conn, session *module.Session, packet []byte) (err error) {
	challenge := make([]byte, vncChallengeSize)

	_, err = rand.Read(challenge)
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

const (
	vncChallengeSize = 16
	vncPasswordType  = 2
)

type Handler struct{}

func New(_ config.Listener) (resultValue any, err error) { return Handler{}, nil }
func Registry() (resultMap map[string]core.Factory)      { return map[string]core.Factory{"vnc": New} }
