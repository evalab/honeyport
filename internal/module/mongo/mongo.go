package mongo

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"

	"github.com/evalab/honeyport/internal/config"
	"github.com/evalab/honeyport/internal/core"
	"github.com/evalab/honeyport/internal/module"
)

const (
	headerSize     = 16
	maxMessageSize = 1 << 20
	opReply        = 1
	opQuery        = 2004
	opMsg          = 2013
	opMsgMinSize   = 6
	opQueryMinSize = 5
	minDocument    = 7
	opReplySize    = 20
	maxBSONSize    = 1 << 24
	maxWireVersion = 17
	maxBatchSize   = 1000
	sessionMinutes = 30
	authErrorCode  = 18
	bsonHeaderSize = 4
	bsonBool       = 8
	bsonInt        = 16
	bsonString     = 2
	helloCapacity  = 136
	errorCapacity  = 128
)

var errPacket = errors.New("invalid MongoDB message")

type Handler struct{}

func New(_ config.Listener) (resultValue any, err error) { return Handler{}, nil }
func Registry() (resultMap map[string]core.Factory)      { return map[string]core.Factory{"mongo": New} }

func (Handler) ServeConn(_ context.Context, conn net.Conn, session *module.Session) (err error) {
	for {
		packet, opcode, requestID, localErr := readMessage(conn)
		if localErr != nil {
			return localErr
		}

		var command string

		command, localErr = commandName(packet, opcode)
		if localErr != nil {
			return localErr
		}

		response := errorDocument()

		switch strings.ToLower(command) {
		case "hello", "ismaster":
			response = helloDocument()
		case "saslstart", "saslcontinue", "authenticate", "getnonce":
			session.Event("auth_attempt", "denied", command)
		default:
			session.Event("protected_request", "denied", command)
		}

		localErr = writeMessage(
			conn,
			opcode,
			requestID,
			response,
		)
		if localErr != nil {
			return localErr
		}
	}
}

func readMessage(conn net.Conn) (messageBody []byte, messageOpcode int32, messageID int32, err error) {
	header := make([]byte, headerSize)

	_, localErr := io.ReadFull(conn, header)
	if localErr != nil {
		return nil, 0, 0, localErr
	}

	size := int(binary.LittleEndian.Uint32(header[:4]))
	if size < headerSize || size > maxMessageSize {
		return nil, 0, 0, errPacket
	}

	packet := make([]byte, size-headerSize)

	_, localErr = io.ReadFull(conn, packet)
	if localErr != nil {
		return nil, 0, 0, localErr
	}

	return packet, int32(binary.LittleEndian.Uint32(header[12:16])), int32(binary.LittleEndian.Uint32(header[4:8])), nil
}

func commandName(packet []byte, opcode int32) (resultText string, err error) {
	document, localErr := commandDocument(packet, opcode)
	if localErr != nil {
		return "", localErr
	}

	if len(document) < minDocument {
		return "", errPacket
	}

	size := int(binary.LittleEndian.Uint32(document[:4]))
	if size < minDocument || size > len(document) {
		return "", errPacket
	}

	key := document[5:size]
	end := bytes.IndexByte(key, 0)

	if end <= 0 {
		return "", errPacket
	}

	return string(key[:end]), nil
}

func commandDocument(packet []byte, opcode int32) (resultBytes []byte, err error) {
	switch opcode {
	case opMsg:
		if len(packet) < opMsgMinSize || packet[4] != 0 {
			return nil, errPacket
		}

		return packet[5:], nil
	case opQuery:
		if len(packet) < opQueryMinSize {
			return nil, errPacket
		}

		end := bytes.IndexByte(packet[4:], 0)
		if end < 0 || end+13 > len(packet) {
			return nil, errPacket
		}

		return packet[end+13:], nil
	default:
		return nil, errPacket
	}
}

func writeMessage(conn net.Conn, requestOpcode, requestID int32, document []byte) (err error) {
	var body []byte

	opcode := int32(opMsg)
	if requestOpcode == opQuery {
		opcode = opReply
		body = make([]byte, opReplySize, opReplySize+len(document))
		binary.LittleEndian.PutUint32(body[16:20], 1)
		body = append(body, document...)
	} else {
		body = append([]byte{0, 0, 0, 0, 0}, document...)
	}

	header := make([]byte, headerSize, headerSize+len(body))
	binary.LittleEndian.PutUint32(header[:4], uint32(headerSize+len(body)))
	binary.LittleEndian.PutUint32(header[4:8], 1)
	binary.LittleEndian.PutUint32(header[8:12], uint32(requestID))
	binary.LittleEndian.PutUint32(header[12:16], uint32(opcode))
	_, localErr := conn.Write(append(header, body...))

	return localErr
}

func helloDocument() (resultBytes []byte) {
	fields := make([]byte, 0, helloCapacity)
	fields = appendBool(fields, "isWritablePrimary", true)
	fields = appendBool(fields, "ismaster", true)
	fields = appendBool(fields, "helloOk", true)
	fields = appendInt(fields, "minWireVersion", 0)
	fields = appendInt(fields, "maxWireVersion", maxWireVersion)
	fields = appendInt(fields, "maxBsonObjectSize", maxBSONSize)
	fields = appendInt(fields, "maxMessageSizeBytes", maxMessageSize)
	fields = appendInt(fields, "maxWriteBatchSize", maxBatchSize)
	fields = appendInt(fields, "logicalSessionTimeoutMinutes", sessionMinutes)
	fields = appendInt(fields, "ok", 1)

	return document(fields)
}

func errorDocument() (resultBytes []byte) {
	fields := make([]byte, 0, errorCapacity)
	fields = appendString(fields, "errmsg", "Authentication failed")
	fields = appendString(fields, "codeName", "AuthenticationFailed")
	fields = appendInt(fields, "code", authErrorCode)
	fields = appendInt(fields, "ok", 0)

	return document(fields)
}

func document(fields []byte) (resultBytes []byte) {
	result := make([]byte, bsonHeaderSize, len(fields)+bsonHeaderSize+1)
	result = append(result, fields...)
	result = append(result, 0)
	binary.LittleEndian.PutUint32(result[:4], uint32(len(result)))

	return result
}

func appendBool(fields []byte, key string, value bool) (resultBytes []byte) {
	fields = append(fields, bsonBool)
	fields = append(fields, key...)

	fields = append(fields, 0)
	if value {
		return append(fields, 1)
	}

	return append(fields, 0)
}

func appendInt(fields []byte, key string, value int32) (resultBytes []byte) {
	fields = append(fields, bsonInt)
	fields = append(fields, key...)
	fields = append(fields, 0)

	return binary.LittleEndian.AppendUint32(fields, uint32(value))
}

func appendString(fields []byte, key, value string) (resultBytes []byte) {
	fields = append(fields, bsonString)
	fields = append(fields, key...)
	fields = append(fields, 0)
	fields = binary.LittleEndian.AppendUint32(fields, uint32(len(value)+1))
	fields = append(fields, value...)

	return append(fields, 0)
}
