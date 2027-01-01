package cleanup_test

import (
	"errors"
	"testing"

	"github.com/evalab/honeyport/internal/cleanup"
)

var (
	errOperation = errors.New("operation failed")
	errClose     = errors.New("close failed")
)

func TestCloseAllPreservesBothErrors(t *testing.T) {
	t.Parallel()

	called := 0
	closers := []func() (err error){
		func() (err error) {
			called++

			return errClose
		},
		func() (err error) {
			called++

			return nil
		},
	}

	err := cleanup.CloseAll(errOperation, closers...)
	if !errors.Is(err, errOperation) || !errors.Is(err, errClose) {
		t.Fatalf("got %v, want operation and close errors", err)
	}

	if called != len(closers) {
		t.Fatalf("called %d closers, want %d", called, len(closers))
	}
}

func TestCloseAllPreservesOperationError(t *testing.T) {
	t.Parallel()

	err := cleanup.CloseAll(errOperation, func() (err error) { return nil })
	if !errors.Is(err, errOperation) {
		t.Fatalf("got %v, want operation error after successful close", err)
	}
}

func TestCloseAllReturnsCloseError(t *testing.T) {
	t.Parallel()

	err := cleanup.CloseAll(nil, func() (err error) { return errClose })
	if !errors.Is(err, errClose) {
		t.Fatalf("got %v, want close error after successful operation", err)
	}
}

func TestCloseAllReturnsNil(t *testing.T) {
	t.Parallel()

	err := cleanup.CloseAll(nil, func() (err error) { return nil })
	if err != nil {
		t.Fatalf("got %v, want no error", err)
	}
}
