package core

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/evalab/honeyport/internal/cleanup"
	"github.com/evalab/honeyport/internal/config"
	"github.com/evalab/honeyport/internal/event"
	"github.com/evalab/honeyport/internal/module"
)

const maxPacketSize = 4096

var (
	ErrUnknownModule  = errors.New("unknown module")
	ErrUnsupportedUDP = errors.New("module does not support UDP")
	ErrUnsupportedTCP = errors.New("module does not support TCP")
)

type Factory func(config.Listener) (resultValue any, err error)

type Server struct {
	Config   config.Config
	Events   *event.Writer
	Registry map[string]Factory
	next     atomic.Uint64
	mu       sync.Mutex
	active   map[string]int
	total    int
	wg       sync.WaitGroup
}

func New(cfg config.Config, events *event.Writer, registry map[string]Factory) (resultServer *Server) {
	return &Server{Config: cfg, Events: events, Registry: registry, active: make(map[string]int)}
}

func (s *Server) Run(ctx context.Context) (err error) {
	runCtx, cancel := context.WithCancel(ctx)
	runtimeErr := make(chan error, len(s.Config.Listeners))

	var (
		closers []func() (err error)
		starts  []func(chan<- error)
	)

	defer func() {
		cancel()

		err = cleanup.CloseAll(err, closers...)

		s.wg.Wait()
	}()

	var (
		closeFn       func() error
		startListener func(chan<- error)
	)

	for _, listener := range s.Config.Listeners {
		closeFn, startListener, err = s.prepareListener(runCtx, listener)
		if err != nil {
			return err
		}

		closers = append(closers, closeFn)
		starts = append(starts, startListener)
	}

	for _, start := range starts {
		start(runtimeErr)
	}

	select {
	case <-ctx.Done():
		return nil
	case err = <-runtimeErr:
		return err
	}
}

func (s *Server) prepareListener(
	ctx context.Context,
	listener config.Listener,
) (
	closeListener func() (err error),
	startListener func(chan<- error),
	err error,
) {
	factory, ok := s.Registry[listener.Module]
	if !ok {
		return nil, nil, fmt.Errorf("%w: %s", ErrUnknownModule, listener.Module)
	}

	handler, err := factory(listener)
	if err != nil {
		return nil, nil, err
	}

	addr := net.JoinHostPort(s.Config.ListenIP, strconv.Itoa(listener.Port))

	if listener.Transport == "udp" {
		return s.prepareUDP(
			ctx,
			listener.Module,
			addr,
			handler,
		)
	}

	return s.prepareTCP(
		ctx,
		listener,
		addr,
		handler,
	)
}

func (s *Server) prepareUDP(
	ctx context.Context,
	name, addr string,
	handler any,
) (
	closeListener func() (err error),
	startListener func(chan<- error),
	err error,
) {
	udpHandler, ok := handler.(module.UDP)
	if !ok {
		return nil, nil, fmt.Errorf("%w: %s", ErrUnsupportedUDP, name)
	}

	packetConn, err := (&net.ListenConfig{}).ListenPacket(ctx, "udp", addr)
	if err != nil {
		return nil, nil, err
	}

	start := func(runtimeErr chan<- error) {
		s.wg.Go(func() {
			err := s.udp(
				ctx,
				packetConn,
				udpHandler,
				name,
				addr,
			)
			if err != nil && ctx.Err() == nil {
				runtimeErr <- fmt.Errorf("%s %s: %w", name, addr, err)
			}
		})
	}

	return packetConn.Close, start, nil
}

func (s *Server) prepareTCP(
	ctx context.Context,
	listener config.Listener,
	addr string,
	handler any,
) (
	closeListener func() (err error),
	startListener func(chan<- error),
	err error,
) {
	tcpHandler, ok := handler.(module.TCP)
	if !ok {
		return nil, nil, fmt.Errorf("%w: %s", ErrUnsupportedTCP, listener.Module)
	}

	var tlsConfig *tls.Config

	if listener.TLS != nil {
		var cert tls.Certificate

		cert, err = tls.LoadX509KeyPair(listener.TLS.Cert, listener.TLS.Key)
		if err != nil {
			return nil, nil, err
		}

		tlsConfig = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	}

	conn, err := (&net.ListenConfig{}).Listen(ctx, "tcp", addr)
	if err != nil {
		return nil, nil, err
	}

	if tlsConfig != nil {
		conn = tls.NewListener(conn, tlsConfig)
	}

	start := func(runtimeErr chan<- error) {
		s.wg.Go(func() {
			err := s.tcp(
				ctx,
				conn,
				tcpHandler,
				listener.Module,
				addr,
			)
			if err != nil && ctx.Err() == nil {
				runtimeErr <- fmt.Errorf("%s %s: %w", listener.Module, addr, err)
			}
		})
	}

	return conn.Close, start, nil
}

func (s *Server) session(name, listener string, addr net.Addr) (resultSession *module.Session) {
	sourceIP, sourcePort := module.Source(addr)
	id := strconv.FormatUint(s.next.Add(1), 10)

	return &module.Session{
		ID:         id,
		Name:       name,
		Listener:   listener,
		SourceIP:   sourceIP,
		SourcePort: sourcePort,
		Emit:       s.Events.Write,
	}
}

func (s *Server) acquire(sourceIP string) (resultOK bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.total >= s.Config.Limits.Connections || s.active[sourceIP] >= s.Config.Limits.PerSource {
		return false
	}

	s.total++
	s.active[sourceIP]++

	return true
}

func (s *Server) release(sourceIP string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.total--

	s.active[sourceIP]--
	if s.active[sourceIP] == 0 {
		delete(s.active, sourceIP)
	}
}

func (s *Server) tcp(ctx context.Context, listener net.Listener, handler module.TCP, name, addr string) (err error) {
	for {
		var conn net.Conn

		conn, err = listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}

			return fmt.Errorf("accept: %w", err)
		}

		s.accept(
			ctx,
			conn,
			handler,
			name,
			addr,
		)
	}
}

func (s *Server) accept(ctx context.Context, conn net.Conn, handler module.TCP, name, addr string) {
	session := s.session(name, addr, conn.RemoteAddr())
	if !s.acquire(session.SourceIP) {
		session.Event("limit", "denied", "")

		closeConnection(conn, session)

		return
	}

	s.wg.Go(func() {
		s.serveConn(ctx, conn, handler, session)
	})
}

func (s *Server) serveConn(ctx context.Context, conn net.Conn, handler module.TCP, session *module.Session) {
	defer s.release(session.SourceIP)
	defer session.Event("close", "closed", "")
	defer closeConnection(conn, session)

	session.Event("connect", "accepted", "")

	err := conn.SetDeadline(time.Now().Add(s.Config.Limits.SessionTimeout))
	if err != nil {
		session.Event("deadline_error", "failed", err.Error())

		return
	}

	done := make(chan struct{})
	watchDone := make(chan struct{})

	defer func() {
		close(done)
		<-watchDone
	}()

	go func() {
		defer close(watchDone)

		closeOnCancel(ctx, done, conn, session)
	}()

	err = handler.ServeConn(ctx, conn, session)
	if err != nil && !expectedDisconnect(err) {
		session.Event("handler_error", "failed", err.Error())
	}
}

func closeOnCancel(ctx context.Context, done <-chan struct{}, conn net.Conn, session *module.Session) {
	select {
	case <-ctx.Done():
		closeConnection(conn, session)
	case <-done:
	}
}

func closeConnection(conn net.Conn, session *module.Session) {
	err := conn.Close()
	if err != nil && !errors.Is(err, net.ErrClosed) {
		session.Event("close_error", "failed", err.Error())
	}
}

func expectedDisconnect(err error) (resultExpected bool) {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, net.ErrClosed) || errors.Is(err, context.Canceled) {
		return true
	}

	var netErr net.Error

	return errors.As(err, &netErr) && netErr.Timeout()
}

func (s *Server) udp(ctx context.Context, packetConn net.PacketConn, handler module.UDP, name, addr string) (err error) {
	buf := make([]byte, maxPacketSize)

	for {
		var (
			size int
			peer net.Addr
		)

		size, peer, err = readPacket(packetConn, buf)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}

			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				continue
			}

			return err
		}

		session := s.session(name, addr, peer)
		session.Event("connect", "accepted", "")

		servePacket(ctx, packetConn, handler, buf[:size], peer, session)
	}
}

func readPacket(conn net.PacketConn, buf []byte) (size int, peer net.Addr, err error) {
	err = conn.SetReadDeadline(time.Now().Add(time.Second))
	if err != nil {
		return 0, nil, fmt.Errorf("set read deadline: %w", err)
	}

	size, peer, err = conn.ReadFrom(buf)
	if err != nil {
		return 0, nil, fmt.Errorf("read packet: %w", err)
	}

	return size, peer, nil
}

func servePacket(
	ctx context.Context,
	conn net.PacketConn,
	handler module.UDP,
	packet []byte,
	peer net.Addr,
	session *module.Session,
) {
	reply := handler.ServePacket(ctx, packet, peer, session)
	if len(reply) == 0 || len(reply) > len(packet) {
		return
	}

	_, err := conn.WriteTo(reply, peer)
	if err != nil && ctx.Err() == nil {
		session.Event("write_error", "failed", err.Error())
	}
}
