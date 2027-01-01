package redis

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"

	"github.com/evalab/honeyport/internal/config"
	"github.com/evalab/honeyport/internal/core"

	"github.com/evalab/honeyport/internal/module"
)

func (h Handler) ServeConn(_ context.Context, conn net.Conn, session *module.Session) (err error) {
	reader := bufio.NewReader(io.LimitReader(conn, maxRequestInput))
	for {
		parts, localErr := readRedisArray(reader)
		if localErr != nil {
			return localErr
		}

		response := "-NOAUTH Authentication required.\r\n"

		switch strings.ToUpper(parts[0]) {
		case "PING":
			response = "+PONG\r\n"
		case "AUTH":
			session.Event("auth_attempt", "denied", "")

			response = "-WRONGPASS invalid username-password pair\r\n"
		}

		_, localErr = io.WriteString(conn, response)
		if localErr != nil {
			return localErr
		}
	}
}

func readRedisArray(reader *bufio.Reader) (resultItems []string, err error) {
	line, localErr := reader.ReadString('\n')
	if localErr != nil {
		return nil, localErr
	}

	if !strings.HasPrefix(line, "*") {
		return nil, errInvalidRedisPacket
	}

	var count int

	_, localErr = fmt.Sscanf(line, "*%d", &count)
	if localErr != nil {
		return nil, localErr
	}

	if count < 1 || count > maxRedisParts {
		return nil, errInvalidRedisPacket
	}

	parts := make([]string, count)
	for index := range parts {
		part, localErr := readRedisPart(reader)
		if localErr != nil {
			return nil, localErr
		}

		parts[index] = part
	}

	return parts, nil
}

func readRedisPart(reader *bufio.Reader) (resultText string, err error) {
	header, localErr := reader.ReadString('\n')
	if localErr != nil {
		return "", localErr
	}

	var size int

	_, localErr = fmt.Sscanf(header, "$%d", &size)
	if localErr != nil {
		return "", localErr
	}

	if size < 0 || size > maxRedisPartSize {
		return "", errInvalidRedisPacket
	}

	packet := make([]byte, size+redisLineEndingSize)

	_, localErr = io.ReadFull(reader, packet)
	if localErr != nil {
		return "", localErr
	}

	if string(packet[size:]) != "\r\n" {
		return "", errInvalidRedisPacket
	}

	return string(packet[:size]), nil
}

const (
	maxRequestInput     = 65536
	redisLineEndingSize = 2
	maxRedisParts       = 32
	maxRedisPartSize    = 4096
)

var errInvalidRedisPacket = errors.New("invalid Redis packet")

type Handler struct{}

func New(_ config.Listener) (resultValue any, err error) { return Handler{}, nil }
func Registry() (resultMap map[string]core.Factory)      { return map[string]core.Factory{"redis": New} }
