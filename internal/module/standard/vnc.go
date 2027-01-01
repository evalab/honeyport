package standard

import (
	"crypto/rand"
	"io"
	"net"

	"github.com/evalab/portdome/internal/module"
)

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
