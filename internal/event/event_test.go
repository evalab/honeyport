package event_test

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/evalab/honeyport/internal/event"
)

func TestReopenAfterRotation(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "events.jsonl")

	writer, err := event.New(path, 4)
	if err != nil {
		t.Fatal(err)
	}

	writeEvent(t, writer, "before")

	rotated := path + ".1"

	err = os.Rename(path, rotated)
	if err != nil {
		t.Fatal(err)
	}

	err = writer.Reopen()
	if err != nil {
		t.Fatal(err)
	}

	writeEvent(t, writer, "after")

	err = writer.Close()
	if err != nil {
		t.Fatal(err)
	}

	assertOnlyEvent(
		t,
		rotated,
		"before",
		"after",
	)
	assertOnlyEvent(
		t,
		path,
		"after",
		"before",
	)

	if !errors.Is(writer.Write(event.Event{}), event.ErrClosed) {
		t.Fatal("write after close must fail")
	}
}

func TestCloseReturnsWriteError(t *testing.T) {
	t.Parallel()

	if runtime.GOOS != "linux" {
		t.Skip("requires /dev/full")
	}

	writer, err := event.New("/dev/full", 4)
	if err != nil {
		t.Fatal(err)
	}

	err = writer.Write(event.Event{Event: "write_failure"})
	if err != nil {
		t.Fatal(err)
	}

	err = writer.Close()
	if !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("got %v, want write error", err)
	}
}

func writeEvent(t *testing.T, writer *event.Writer, name string) {
	t.Helper()

	err := writer.Write(event.Event{Event: name})
	if err != nil {
		t.Fatal(err)
	}
}

func assertOnlyEvent(t *testing.T, path, want, absent string) {
	t.Helper()

	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	wantEvent := `"event":"` + want + `"`
	absentEvent := `"event":"` + absent + `"`

	if !strings.Contains(string(content), wantEvent) || strings.Contains(string(content), absentEvent) {
		t.Fatalf("unexpected log at %s: %s", path, content)
	}
}
