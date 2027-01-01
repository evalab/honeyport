package core

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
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
	var (
		closers []func() (err error)
		starts  []func()
	)

	defer func() {
		err = cleanup.CloseAll(err, closers...)

		s.wg.Wait()
	}()

	var (
		closeFn       func() error
		startListener func()
	)

	for _, listener := range s.Config.Listeners {
		closeFn, startListener, err = s.prepareListener(ctx, listener)
		if err != nil {
			return err
		}

		closers = append(closers, closeFn)
		starts = append(starts, startListener)
	}

	for _, start := range starts {
		start()
	}

	<-ctx.Done()

	return nil
}

func (s *Server) prepareListener(
	ctx context.Context,
	listener config.Listener,
) (
	closeListener func() (err error),
	startListener func(),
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
	startListener func(),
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

	start := func() {
		s.wg.Go(func() {
			s.udp(
				ctx,
				packetConn,
				udpHandler,
				name,
				addr,
			)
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
	startListener func(),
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

	start := func() {
		s.wg.Go(func() {
			s.tcp(
				ctx,
				conn,
				tcpHandler,
				listener.Module,
				addr,
			)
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

func (s *Server) tcp(ctx context.Context, listener net.Listener, handler module.TCP, name, addr string) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}

			continue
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

		_ = conn.Close()

		return
	}

	s.wg.Go(func() {
		defer s.release(session.SourceIP)
		defer conn.Close()

		session.Event("connect", "accepted", "")

		_ = conn.SetDeadline(time.Now().Add(s.Config.Limits.SessionTimeout))
		done := make(chan struct{})

		go func() {
			select {
			case <-ctx.Done():
				_ = conn.Close()
			case <-done:
			}
		}()

		_ = handler.ServeConn(ctx, conn, session)

		close(done)
		session.Event("close", "closed", "")
	})
}

func (s *Server) udp(ctx context.Context, packetConn net.PacketConn, handler module.UDP, name, addr string) {
	buf := make([]byte, maxPacketSize)

	for {
		_ = packetConn.SetReadDeadline(time.Now().Add(time.Second))

		size, peer, err := packetConn.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return
			}

			continue
		}

		session := s.session(name, addr, peer)
		session.Event("connect", "accepted", "")

		reply := handler.ServePacket(
			ctx,
			buf[:size],
			peer,
			session,
		)
		if len(reply) > 0 && len(reply) <= size {
			_, _ = packetConn.WriteTo(reply, peer)
		}
	}
}
