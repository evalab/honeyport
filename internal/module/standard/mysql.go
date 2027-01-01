package standard

import (
	"io"
	"net"

	"github.com/evalab/portdome/internal/module"
)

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
