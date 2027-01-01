package standard

import (
	"encoding/binary"
	"io"
	"net"

	"github.com/evalab/portdome/internal/module"
)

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
