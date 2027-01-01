package mysql

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"

	"github.com/evalab/honeyport/internal/config"
	"github.com/evalab/honeyport/internal/core"

	"github.com/evalab/honeyport/internal/module"
)

func (h Handler) ServeConn(_ context.Context, conn net.Conn, session *module.Session) (err error) {
	challenge := make([]byte, mysqlChallengeSize)

	_, err = rand.Read(challenge)
	if err != nil {
		return err
	}

	payload := make([]byte, 0, mysqlHandshakeCapacity)
	payload = append(payload, mysqlProtocolVersion)
	payload = append(payload, []byte("5.7.0-honeyport\x00")...)
	payload = append(payload, 1, 0, 0, 0)
	payload = append(payload, challenge[:mysqlChallengeFirst]...)
	payload = append(payload, 0)
	payload = binary.LittleEndian.AppendUint16(payload, uint16(mysqlCapabilities&mysqlCapabilityMask))
	payload = append(payload, mysqlCharset)
	payload = binary.LittleEndian.AppendUint16(payload, mysqlStatusFlags)
	payload = binary.LittleEndian.AppendUint16(payload, uint16(mysqlCapabilities>>mysqlPacketHighShift))
	payload = append(payload, mysqlAuthDataLength)
	payload = append(payload, make([]byte, mysqlReservedBytes)...)
	payload = append(payload, challenge[mysqlChallengeFirst:]...)
	payload = append(payload, []byte("\x00mysql_native_password\x00")...)

	head := []byte{
		byte(len(payload)),
		byte(len(payload) >> mysqlPacketLengthShift),
		byte(len(payload) >> mysqlPacketHighShift),
		0,
	}

	_, err = conn.Write(append(head, payload...))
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

const (
	mysqlHandshakeCapacity = 128
	mysqlProtocolVersion   = 10
	mysqlCapabilities      = 0x00088201
	mysqlCapabilityMask    = 0xffff
	mysqlChallengeSize     = 20
	mysqlChallengeFirst    = 8
	mysqlCharset           = 33
	mysqlStatusFlags       = 2
	mysqlAuthDataLength    = 21
	mysqlReservedBytes     = 10
	mysqlPacketLengthShift = 8
	mysqlPacketHighShift   = 16
	mysqlHeaderSize        = 4
	maxPacketInput         = 8192
)

type Handler struct{}

func New(_ config.Listener) (resultValue any, err error) { return Handler{}, nil }
func Registry() (resultMap map[string]core.Factory)      { return map[string]core.Factory{"mysql": New} }
