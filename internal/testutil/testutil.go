package testutil

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

const handlerStopTimeout = 3 * time.Second

type ServeResult struct {
	HandlerErr error
	CloseErr   error
}

func SetDeadline(t *testing.T, conn net.Conn, deadline time.Time) {
	t.Helper()

	err := conn.SetDeadline(deadline)
	if err != nil {
		t.Fatal(err)
	}
}

func Write(t *testing.T, writer io.Writer, data []byte) {
	t.Helper()

	count, err := writer.Write(data)
	if err != nil {
		t.Fatal(err)
	}

	if count != len(data) {
		t.Fatal(io.ErrShortWrite)
	}
}

func Close(t *testing.T, closer io.Closer) {
	t.Helper()

	err := closer.Close()
	if err != nil && !errors.Is(err, net.ErrClosed) {
		t.Errorf("close: %v", err)
	}
}

func Serve(conn io.Closer, run func() (err error)) (done <-chan ServeResult) {
	result := make(chan ServeResult, 1)

	go func() {
		handlerErr := run()

		closeErr := conn.Close()
		result <- ServeResult{HandlerErr: handlerErr, CloseErr: closeErr}
	}()

	return result
}

func Wait(t *testing.T, done <-chan ServeResult) {
	t.Helper()

	select {
	case result := <-done:
		if result.CloseErr != nil && !errors.Is(result.CloseErr, net.ErrClosed) {
			t.Errorf("close: %v", result.CloseErr)
		}

		if result.HandlerErr != nil && !errors.Is(result.HandlerErr, io.EOF) &&
			!errors.Is(result.HandlerErr, io.ErrUnexpectedEOF) &&
			!errors.Is(result.HandlerErr, io.ErrClosedPipe) && !errors.Is(result.HandlerErr, net.ErrClosed) {
			t.Errorf("handler: %v", result.HandlerErr)
		}
	case <-time.After(handlerStopTimeout):
		t.Error("handler did not stop")
	}
}
