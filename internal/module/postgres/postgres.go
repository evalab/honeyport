package postgres

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"

	"github.com/evalab/honeyport/internal/config"
	"github.com/evalab/honeyport/internal/core"

	"github.com/evalab/honeyport/internal/module"
)

func (h Handler) ServeConn(_ context.Context, conn net.Conn, session *module.Session) (err error) {
	code, localErr := readPostgresStartup(conn)
	if localErr != nil {
		return localErr
	}

	if code == postgresSSLRequest {
		_, localErr = conn.Write([]byte("N"))
		if localErr != nil {
			return localErr
		}

		code, localErr = readPostgresStartup(conn)
		if localErr != nil {
			return localErr
		}
	}

	if code != postgresProtocol3 {
		return errInvalidPostgresPacket
	}

	return postgresLogin(conn, session)
}

func postgresLogin(conn net.Conn, session *module.Session) (err error) {
	session.Event("auth_attempt", "startup", "")

	_, localErr := conn.Write([]byte{'R', 0, 0, 0, 8, 0, 0, 0, 3})
	if localErr != nil {
		return localErr
	}

	header := make([]byte, postgresMessageHeader)

	_, localErr = io.ReadFull(conn, header)
	if localErr != nil {
		return localErr
	}

	size := int(binary.BigEndian.Uint32(header[1:]))
	if header[0] != 'p' || size < packetHeaderSize || size > maxPacketInput {
		return errInvalidPostgresPacket
	}

	_, localErr = io.CopyN(io.Discard, conn, int64(size-packetHeaderSize))
	if localErr != nil {
		return localErr
	}

	session.Event("auth_attempt", "denied", "")

	return postgresDenial(conn)
}

func postgresDenial(conn net.Conn) (err error) {
	fields := []byte("SFATAL\x00C28P01\x00Mpassword authentication failed\x00\x00")
	packet := make([]byte, postgresMessageHeader, postgresMessageHeader+len(fields))
	packet[0] = 'E'
	binary.BigEndian.PutUint32(packet[1:], uint32(packetHeaderSize+len(fields)))
	packet = append(packet, fields...)

	_, localErr := conn.Write(packet)

	return localErr
}

func readPostgresStartup(conn net.Conn) (startupCode uint32, err error) {
	header := make([]byte, postgresStartupMin)

	_, localErr := io.ReadFull(conn, header)
	if localErr != nil {
		return 0, localErr
	}

	size := int(binary.BigEndian.Uint32(header[:packetHeaderSize]))
	if size < postgresStartupMin || size > maxPacketInput {
		return 0, errInvalidPostgresPacket
	}

	_, localErr = io.CopyN(io.Discard, conn, int64(size-postgresStartupMin))
	if localErr != nil {
		return 0, localErr
	}

	return binary.BigEndian.Uint32(header[packetHeaderSize:]), nil
}

const (
	postgresSSLRequest    = 80877103
	postgresProtocol3     = 196608
	postgresMessageHeader = 5
	postgresStartupMin    = 8
	maxPacketInput        = 8192
	packetHeaderSize      = 4
)

var errInvalidPostgresPacket = errors.New("invalid PostgreSQL packet")

type Handler struct{}

func New(_ config.Listener) (resultValue any, err error) { return Handler{}, nil }
func Registry() (resultMap map[string]core.Factory)      { return map[string]core.Factory{"postgres": New} }
