package event

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

const logFileMode = 0o600
const reportInterval = 30 * time.Second

var ErrQueueFull = errors.New("event queue full")
var ErrInvalidQueueSize = errors.New("invalid event queue size")
var ErrClosed = errors.New("event writer closed")

type Event struct {
	Time       time.Time `json:"time"`
	SessionID  string    `json:"session_id"`
	Module     string    `json:"module"`
	Event      string    `json:"event"`
	SourceIP   string    `json:"source_ip"`
	SourcePort int       `json:"source_port"`
	Listener   string    `json:"listener"`
	Outcome    string    `json:"outcome,omitempty"`
	Detail     string    `json:"detail,omitempty"`
}

type item struct {
	event  Event
	reopen *os.File
	result chan error
}

type writeFailure struct{ err error }

type Writer struct {
	path       string
	stdout     *json.Encoder
	file       *os.File
	fileOutput *json.Encoder
	queue      chan item
	done       chan struct{}
	enqueueMu  sync.Mutex
	closed     bool
	dropped    atomic.Uint64
	pending    atomic.Uint64
	writeErr   atomic.Pointer[writeFailure]
}

func New(path string, queueSize int) (writer *Writer, err error) {
	if queueSize < 1 {
		return nil, ErrInvalidQueueSize
	}

	writer = &Writer{
		path: path, stdout: json.NewEncoder(os.Stdout), queue: make(chan item, queueSize), done: make(chan struct{}),
	}

	if path != "" {
		var file *os.File

		file, err = os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, logFileMode)
		if err != nil {
			return nil, err
		}

		writer.file = file
		writer.fileOutput = json.NewEncoder(file)
	}

	go writer.run()

	return writer, nil
}

func (writer *Writer) Write(entry Event) (err error) {
	entry.Time = time.Now().UTC()

	writer.enqueueMu.Lock()
	defer writer.enqueueMu.Unlock()

	if writer.closed {
		return ErrClosed
	}

	select {
	case writer.queue <- item{event: entry}:
		return nil
	default:
		writer.dropped.Add(1)
		writer.pending.Add(1)

		return ErrQueueFull
	}
}

func (writer *Writer) Dropped() (resultUint64 uint64) { return writer.dropped.Load() }

func (writer *Writer) LastError() (err error) {
	value := writer.writeErr.Load()
	if value == nil {
		return nil
	}

	return value.err
}

func (writer *Writer) Reopen() (err error) {
	if writer.path == "" {
		return nil
	}

	writer.enqueueMu.Lock()
	defer writer.enqueueMu.Unlock()

	if writer.closed {
		return ErrClosed
	}

	file, err := os.OpenFile(writer.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, logFileMode)
	if err != nil {
		return err
	}

	result := make(chan error, 1)
	writer.queue <- item{reopen: file, result: result}

	return <-result
}

func (writer *Writer) Close() (err error) {
	writer.enqueueMu.Lock()
	if writer.closed {
		writer.enqueueMu.Unlock()

		return ErrClosed
	}

	writer.closed = true
	close(writer.queue)
	writer.enqueueMu.Unlock()

	<-writer.done
	writer.reportDropped()

	err = writer.LastError()
	if writer.file != nil {
		err = errors.Join(err, writer.file.Close())
	}

	return err
}

func (writer *Writer) run() {
	defer close(writer.done)

	ticker := time.NewTicker(reportInterval)
	defer ticker.Stop()

	for {
		select {
		case entry, ok := <-writer.queue:
			if !ok {
				return
			}

			if entry.reopen != nil {
				previous := writer.file
				writer.file = entry.reopen

				writer.fileOutput = json.NewEncoder(entry.reopen)
				entry.result <- previous.Close()

				continue
			}

			writer.encode(entry.event)
		case <-ticker.C:
			writer.reportDropped()
		}
	}
}

func (writer *Writer) encode(entry Event) {
	err := writer.stdout.Encode(entry)
	if err != nil {
		writer.recordError(err)
	}

	if writer.fileOutput != nil {
		err := writer.fileOutput.Encode(entry)
		if err != nil {
			writer.recordError(err)
		}
	}
}

func (writer *Writer) recordError(err error) {
	writer.writeErr.Store(&writeFailure{err: err})
	fmt.Fprintln(os.Stderr, "event write failed:", err)
}

func (writer *Writer) reportDropped() {
	count := writer.pending.Swap(0)
	if count > 0 {
		fmt.Fprintln(os.Stderr, "event queue dropped:", count)
	}
}

var _ io.Closer = (*Writer)(nil)
