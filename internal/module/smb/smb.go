package smb

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"time"

	"github.com/evalab/honeyport/internal/config"
	"github.com/evalab/honeyport/internal/core"
	"github.com/evalab/honeyport/internal/module"
)

const (
	headerSize              = 64
	maxFrame                = 1 << 20
	commandNegotiate        = 0
	commandSessionSetup     = 1
	dialect202              = 0x0202
	dialect210              = 0x0210
	statusLogonFailure      = 0xc000006d
	netbiosSessionRequest   = 0x81
	netbiosPositiveResponse = 0x82
	netbiosHeaderSize       = 4
	netbiosLengthMask       = 0x00ffffff
	netbiosPort             = 139
	negotiateSize           = 36
	negotiateReplySize      = 64
	negotiateReplyStructure = 65
	sessionReplySize        = 8
	sessionReplyStructure   = 9
	maxTransactionSize      = 1 << 16
	filetimeOffset          = 116444736000000000
	nanosecondsPerTick      = 100
)

var errFrame = errors.New("invalid SMB frame")

type Handler struct{ netbios bool }

func New(listener config.Listener) (resultValue any, err error) {
	return Handler{netbios: listener.Port == netbiosPort}, nil
}
func Registry() (resultMap map[string]core.Factory) { return map[string]core.Factory{"smb": New} }

func (h Handler) ServeConn(_ context.Context, conn net.Conn, session *module.Session) (err error) {
	if h.netbios {
		err = acceptNetbios(conn)
		if err != nil {
			return err
		}
	}

	for {
		err = handleFrame(conn, session)
		if err != nil {
			return err
		}
	}
}

func acceptNetbios(conn net.Conn) (err error) {
	header := make([]byte, netbiosHeaderSize)

	_, err = io.ReadFull(conn, header)
	if err != nil {
		return err
	}

	if header[0] != netbiosSessionRequest {
		return errFrame
	}

	size := int(binary.BigEndian.Uint32(header) & netbiosLengthMask)
	if size < 1 || size > maxFrame {
		return errFrame
	}

	_, err = io.CopyN(io.Discard, conn, int64(size))
	if err != nil {
		return err
	}

	_, err = conn.Write([]byte{netbiosPositiveResponse, 0, 0, 0})

	return err
}

func handleFrame(conn net.Conn, session *module.Session) (err error) {
	request, err := readFrame(conn)
	if err != nil {
		return err
	}

	if len(request) < headerSize || string(request[:4]) != "\xfeSMB" {
		return errFrame
	}

	command := binary.LittleEndian.Uint16(request[12:14])
	switch command {
	case commandNegotiate:
		return handleNegotiate(conn, request)
	case commandSessionSetup:
		session.Event("auth_attempt", "denied", "SMB2 session setup")

		return writeFrame(conn, sessionFailure(request))
	default:
		return errFrame
	}
}

func handleNegotiate(conn net.Conn, request []byte) (err error) {
	dialect, err := chooseDialect(request[headerSize:])
	if err != nil {
		return err
	}

	response, err := negotiateResponse(request, dialect)
	if err != nil {
		return err
	}

	return writeFrame(conn, response)
}

func chooseDialect(request []byte) (selectedDialect uint16, err error) {
	if len(request) < negotiateSize {
		return 0, errFrame
	}

	count := int(binary.LittleEndian.Uint16(request[2:4]))
	if count < 1 || negotiateSize+count*2 > len(request) {
		return 0, errFrame
	}

	var chosen uint16

	for index := range count {
		dialect := binary.LittleEndian.Uint16(request[negotiateSize+index*2:])
		if dialect == dialect210 {
			return dialect210, nil
		}

		if dialect == dialect202 {
			chosen = dialect202
		}
	}

	if chosen == 0 {
		return 0, errFrame
	}

	return chosen, nil
}

func negotiateResponse(request []byte, dialect uint16) (resultBytes []byte, err error) {
	body := make([]byte, negotiateReplySize)
	binary.LittleEndian.PutUint16(body[:2], negotiateReplyStructure)
	binary.LittleEndian.PutUint16(body[2:4], 1)
	binary.LittleEndian.PutUint16(body[4:6], dialect)

	_, err = rand.Read(body[8:24])
	if err != nil {
		return nil, err
	}

	for _, offset := range []int{28, 32, 36} {
		binary.LittleEndian.PutUint32(body[offset:offset+4], maxTransactionSize)
	}

	now := uint64(time.Now().UnixNano()/nanosecondsPerTick + filetimeOffset)
	binary.LittleEndian.PutUint64(body[40:48], now)

	response := responseHeader(request, 0)

	return append(response, body...), nil
}

func sessionFailure(request []byte) (resultBytes []byte) {
	body := make([]byte, sessionReplySize)
	binary.LittleEndian.PutUint16(body[:2], sessionReplyStructure)

	return append(responseHeader(request, statusLogonFailure), body...)
}

func responseHeader(request []byte, status uint32) (resultBytes []byte) {
	response := make([]byte, headerSize)
	copy(response[:4], []byte{0xfe, 'S', 'M', 'B'})
	binary.LittleEndian.PutUint16(response[4:6], headerSize)
	binary.LittleEndian.PutUint32(response[8:12], status)
	copy(response[12:14], request[12:14])
	binary.LittleEndian.PutUint16(response[14:16], 1)
	binary.LittleEndian.PutUint32(response[16:20], 1)
	copy(response[24:32], request[24:32])
	copy(response[40:48], request[40:48])

	return response
}

func readFrame(conn net.Conn) (resultBytes []byte, err error) {
	header := make([]byte, netbiosHeaderSize)

	_, err = io.ReadFull(conn, header)
	if err != nil {
		return nil, err
	}

	if header[0] != 0 {
		return nil, errFrame
	}

	size := int(binary.BigEndian.Uint32(header) & netbiosLengthMask)
	if size < headerSize || size > maxFrame {
		return nil, errFrame
	}

	frame := make([]byte, size)
	_, err = io.ReadFull(conn, frame)

	return frame, err
}

func writeFrame(conn net.Conn, frame []byte) (err error) {
	header := make([]byte, netbiosHeaderSize, netbiosHeaderSize+len(frame))
	binary.BigEndian.PutUint32(header, uint32(len(frame)))

	_, err = conn.Write(append(header, frame...))

	return err
}
