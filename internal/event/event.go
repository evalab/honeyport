package event

import (
	"encoding/json"
	"io"
	"os"
	"sync"
	"time"
)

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

type Writer struct {
	mu   sync.Mutex
	enc  []*json.Encoder
	file *os.File
}

const logFileMode = 0o600

func New(file string) (*Writer, error) {
	writer := &Writer{enc: []*json.Encoder{json.NewEncoder(os.Stdout)}}

	if file != "" {
		fileHandle, err := os.OpenFile(file, os.O_CREATE|os.O_APPEND|os.O_WRONLY, logFileMode)
		if err != nil {
			return nil, err
		}

		writer.file = fileHandle
		writer.enc = append(writer.enc, json.NewEncoder(fileHandle))
	}

	return writer, nil
}

func (w *Writer) Write(e Event) error {
	w.mu.Lock()
	defer w.mu.Unlock()

	e.Time = time.Now().UTC()
	for _, enc := range w.enc {
		err := enc.Encode(e)
		if err != nil {
			return err
		}
	}

	return nil
}

func (w *Writer) Close() error {
	if w.file != nil {
		return w.file.Close()
	}

	return nil
}

var _ io.Closer = (*Writer)(nil)
