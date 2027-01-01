package standard

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"strings"

	"github.com/evalab/portdome/internal/module"
)

type mailSession struct {
	conn   net.Conn
	reader *bufio.Reader
	secure bool
}

func newMailSession(conn net.Conn) *mailSession {
	return &mailSession{conn: conn, reader: bufio.NewReader(io.LimitReader(conn, maxLineInput))}
}

func (h *Handler) smtp(conn net.Conn, session *module.Session) error {
	mail := newMailSession(conn)

	err := mail.write("220 mail.example ESMTP\r\n")
	if err != nil {
		return err
	}

	for {
		line, err := mail.reader.ReadString('\n')
		if err != nil {
			return err
		}

		err = h.smtpCommand(mail, session, strings.ToUpper(strings.TrimSpace(line)))
		if err != nil {
			return err
		}
	}
}

func (h *Handler) smtpCommand(mail *mailSession, session *module.Session, command string) error {
	switch {
	case strings.HasPrefix(command, "EHLO"):
		reply := "250-mail.example\r\n250 AUTH PLAIN LOGIN\r\n"
		if h.startTLS != nil && !mail.secure {
			reply = "250-mail.example\r\n250-STARTTLS\r\n250 AUTH PLAIN LOGIN\r\n"
		}

		return mail.write(reply)
	case command == "STARTTLS" && h.startTLS != nil && !mail.secure:
		err := mail.write("220 Ready to start TLS\r\n")
		if err != nil {
			return err
		}

		return mail.upgrade(h.startTLS)
	case strings.HasPrefix(command, "AUTH "):
		session.Event("auth_attempt", "denied", "")

		return mail.write("535 Authentication failed\r\n")
	default:
		return mail.write("502 Command not implemented\r\n")
	}
}

func (h *Handler) imap(conn net.Conn, session *module.Session) error {
	mail := newMailSession(conn)

	err := mail.write("* OK IMAP4rev1 ready\r\n")
	if err != nil {
		return err
	}

	for {
		line, err := mail.reader.ReadString('\n')
		if err != nil {
			return err
		}

		err = h.imapLine(mail, session, line)
		if err != nil {
			return err
		}
	}
}

func (h *Handler) imapLine(mail *mailSession, session *module.Session, line string) error {
	fields := strings.Fields(line)
	if len(fields) < imapCommandFields {
		return mail.write("* BAD invalid command\r\n")
	}

	return h.imapCommand(mail, session, fields[0], strings.ToUpper(fields[1]))
}

func (h *Handler) imapCommand(mail *mailSession, session *module.Session, tag, command string) error {
	switch command {
	case "CAPABILITY":
		capability := "* CAPABILITY IMAP4rev1 AUTH=PLAIN\r\n"
		if h.startTLS != nil && !mail.secure {
			capability = "* CAPABILITY IMAP4rev1 STARTTLS AUTH=PLAIN\r\n"
		}

		return mail.write(capability + tag + " OK CAPABILITY completed\r\n")
	case "STARTTLS":
		if h.startTLS == nil || mail.secure {
			return mail.write(tag + " BAD STARTTLS unavailable\r\n")
		}

		err := mail.write(tag + " OK Begin TLS negotiation\r\n")
		if err != nil {
			return err
		}

		return mail.upgrade(h.startTLS)
	case "LOGIN", "AUTHENTICATE":
		session.Event("auth_attempt", "denied", "")

		return mail.write(tag + " NO authentication failed\r\n")
	default:
		return mail.write(tag + " BAD unsupported\r\n")
	}
}

func (mail *mailSession) write(reply string) error {
	_, err := io.WriteString(mail.conn, reply)

	return err
}

func (mail *mailSession) upgrade(config *tls.Config) error {
	secure := tls.Server(mail.conn, config)

	err := secure.HandshakeContext(context.Background())
	if err != nil {
		return err
	}

	mail.conn = secure
	mail.reader = bufio.NewReader(io.LimitReader(secure, maxLineInput))
	mail.secure = true

	return nil
}
