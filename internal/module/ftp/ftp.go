package ftp

import (
	"bufio"
	"context"
	"io"
	"net"
	"strings"

	"github.com/evalab/honeyport/internal/config"
	"github.com/evalab/honeyport/internal/core"

	"github.com/evalab/honeyport/internal/module"
)

func (h Handler) ServeConn(_ context.Context, conn net.Conn, session *module.Session) (err error) {
	return h.lines(conn, "220 FTP ready\r\n", func(line string) (resultText string) {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			return "500 Invalid command\r\n"
		}

		switch strings.ToUpper(fields[0]) {
		case "USER":
			session.Event("auth_attempt", "user", "")

			return "331 Password required\r\n"
		case "PASS":
			session.Event("auth_attempt", "denied", "")

			return "530 Login incorrect\r\n"
		case "QUIT":
			return "221 Goodbye\r\n"
		default:
			return "502 Command not implemented\r\n"
		}
	})
}

func (h Handler) lines(conn net.Conn, banner string, respond func(string) (resultText string)) (err error) {
	_, localErr := io.WriteString(conn, banner)
	if localErr != nil {
		return localErr
	}

	reader := bufio.NewReader(io.LimitReader(conn, maxLineInput))
	for {
		line, localErr := reader.ReadString('\n')
		if localErr != nil {
			return localErr
		}

		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		_, localErr = io.WriteString(conn, respond(line))
		if localErr != nil {
			return localErr
		}
	}
}

const maxLineInput = 16384

type Handler struct{}

func New(_ config.Listener) (resultValue any, err error) { return Handler{}, nil }
func Registry() (resultMap map[string]core.Factory)      { return map[string]core.Factory{"ftp": New} }
