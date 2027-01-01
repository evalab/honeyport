package standard

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"strings"

	"github.com/evalab/portdome/internal/module"
)

func (h *Handler) redis(conn net.Conn, session *module.Session) error {
	reader := bufio.NewReader(io.LimitReader(conn, maxRequestInput))
	for {
		parts, err := readRedisArray(reader)
		if err != nil {
			return err
		}

		response := "-NOAUTH Authentication required.\r\n"

		switch strings.ToUpper(parts[0]) {
		case "PING":
			response = "+PONG\r\n"
		case "AUTH":
			session.Event("auth_attempt", "denied", "")

			response = "-WRONGPASS invalid username-password pair\r\n"
		}

		_, err = io.WriteString(conn, response)
		if err != nil {
			return err
		}
	}
}

func readRedisArray(reader *bufio.Reader) ([]string, error) {
	line, err := reader.ReadString('\n')
	if err != nil {
		return nil, err
	}

	if !strings.HasPrefix(line, "*") {
		return nil, errInvalidRedisPacket
	}

	var count int

	_, err = fmt.Sscanf(line, "*%d", &count)
	if err != nil {
		return nil, err
	}

	if count < 1 || count > maxRedisParts {
		return nil, errInvalidRedisPacket
	}

	parts := make([]string, count)
	for index := range parts {
		part, err := readRedisPart(reader)
		if err != nil {
			return nil, err
		}

		parts[index] = part
	}

	return parts, nil
}

func readRedisPart(reader *bufio.Reader) (string, error) {
	header, err := reader.ReadString('\n')
	if err != nil {
		return "", err
	}

	var size int

	_, err = fmt.Sscanf(header, "$%d", &size)
	if err != nil {
		return "", err
	}

	if size < 0 || size > maxRedisPartSize {
		return "", errInvalidRedisPacket
	}

	packet := make([]byte, size+redisLineEndingSize)

	_, err = io.ReadFull(reader, packet)
	if err != nil {
		return "", err
	}

	if string(packet[size:]) != "\r\n" {
		return "", errInvalidRedisPacket
	}

	return string(packet[:size]), nil
}
