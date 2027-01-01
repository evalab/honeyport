package mail

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"strings"

	"github.com/evalab/honeyport/internal/config"
	"github.com/evalab/honeyport/internal/core"

	"github.com/evalab/honeyport/internal/module"
)

type mailSession struct {
	conn   net.Conn
	reader *bufio.Reader
	secure bool
}

func newMailSession(conn net.Conn) (resultMailSession *mailSession) {
	return &mailSession{conn: conn, reader: bufio.NewReader(io.LimitReader(conn, maxLineInput))}
}

const maxLineInput = 16384
const imapCommandFields = 2

type Handler struct {
	name     string
	startTLS *tls.Config
}

func Registry() (resultMap map[string]core.Factory) {
	factories := make(map[string]core.Factory)
	for _, name := range []string{"smtp", "imap"} {
		factories[name] = func(listener config.Listener) (resultValue any, err error) {
			return New(name, listener)
		}
	}

	return factories
}

func New(name string, listener config.Listener) (resultValue any, err error) {
	handler := Handler{name: name}

	if listener.StartTLS != nil {
		cert, localErr := tls.LoadX509KeyPair(listener.StartTLS.Cert, listener.StartTLS.Key)
		if localErr != nil {
			return nil, localErr
		}

		handler.startTLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	}

	return handler, nil
}

func (h Handler) ServeConn(ctx context.Context, conn net.Conn, session *module.Session) (err error) {
	if h.name == "smtp" {
		return h.smtp(ctx, conn, session)
	}

	return h.imap(ctx, conn, session)
}

func (h Handler) smtp(ctx context.Context, conn net.Conn, session *module.Session) (err error) {
	mail := newMailSession(conn)

	localErr := mail.write("220 mail.example ESMTP\r\n")
	if localErr != nil {
		return localErr
	}

	for {
		line, localErr := mail.reader.ReadString('\n')
		if localErr != nil {
			return localErr
		}

		localErr = h.smtpCommand(
			ctx,
			mail,
			session,
			strings.ToUpper(strings.TrimSpace(line)),
		)
		if localErr != nil {
			return localErr
		}
	}
}

func (h Handler) smtpCommand(ctx context.Context, mail *mailSession, session *module.Session, command string) (err error) {
	switch {
	case strings.HasPrefix(command, "EHLO"):
		reply := "250-mail.example\r\n250 AUTH PLAIN LOGIN\r\n"
		if h.startTLS != nil && !mail.secure {
			reply = "250-mail.example\r\n250-STARTTLS\r\n250 AUTH PLAIN LOGIN\r\n"
		}

		return mail.write(reply)
	case command == "STARTTLS" && h.startTLS != nil && !mail.secure:
		localErr := mail.write("220 Ready to start TLS\r\n")
		if localErr != nil {
			return localErr
		}

		return mail.upgrade(ctx, h.startTLS)
	case strings.HasPrefix(command, "AUTH "):
		session.Event("auth_attempt", "denied", "")

		return mail.write("535 Authentication failed\r\n")
	default:
		return mail.write("502 Command not implemented\r\n")
	}
}

func (h Handler) imap(ctx context.Context, conn net.Conn, session *module.Session) (err error) {
	mail := newMailSession(conn)

	localErr := mail.write("* OK IMAP4rev1 ready\r\n")
	if localErr != nil {
		return localErr
	}

	for {
		line, localErr := mail.reader.ReadString('\n')
		if localErr != nil {
			return localErr
		}

		localErr = h.imapLine(
			ctx,
			mail,
			session,
			line,
		)
		if localErr != nil {
			return localErr
		}
	}
}

func (h Handler) imapLine(ctx context.Context, mail *mailSession, session *module.Session, line string) (err error) {
	fields := strings.Fields(line)
	if len(fields) < imapCommandFields {
		return mail.write("* BAD invalid command\r\n")
	}

	return h.imapCommand(
		ctx,
		mail,
		session,
		fields[0],
		strings.ToUpper(fields[1]),
	)
}

func (h Handler) imapCommand(
	ctx context.Context,
	mail *mailSession,
	session *module.Session,
	tag, command string,
) (err error) {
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

		localErr := mail.write(tag + " OK Begin TLS negotiation\r\n")
		if localErr != nil {
			return localErr
		}

		return mail.upgrade(ctx, h.startTLS)
	case "LOGIN", "AUTHENTICATE":
		session.Event("auth_attempt", "denied", "")

		return mail.write(tag + " NO authentication failed\r\n")
	default:
		return mail.write(tag + " BAD unsupported\r\n")
	}
}

func (mail *mailSession) write(reply string) (err error) {
	_, localErr := io.WriteString(mail.conn, reply)

	return localErr
}

func (mail *mailSession) upgrade(ctx context.Context, config *tls.Config) (err error) {
	secure := tls.Server(mail.conn, config)

	localErr := secure.HandshakeContext(ctx)
	if localErr != nil {
		return localErr
	}

	mail.conn = secure
	mail.reader = bufio.NewReader(io.LimitReader(secure, maxLineInput))
	mail.secure = true

	return nil
}
