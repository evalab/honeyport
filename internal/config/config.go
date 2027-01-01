package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"time"
)

const (
	defaultEventQueue     = 1024
	defaultConnections    = 500
	defaultPerSource      = 20
	defaultSessionTimeout = 2 * time.Minute
)

var (
	ErrMultipleValues    = errors.New("multiple JSON values in configuration")
	ErrInvalidIP         = errors.New("listen_ip must be an IP address")
	ErrNoListeners       = errors.New("no listeners")
	ErrInvalidTimeout    = errors.New("invalid session_timeout")
	ErrInvalidListener   = errors.New("invalid listener")
	ErrInvalidTransport  = errors.New("invalid transport")
	ErrInvalidTLS        = errors.New("invalid TLS listener")
	ErrInvalidScenario   = errors.New("invalid scenario")
	ErrDuplicateListener = errors.New("duplicate listener")
)

type Config struct {
	ListenIP string `json:"listen_ip"`
	Events   struct {
		File      string `json:"file"`
		QueueSize int    `json:"queue_size"`
	} `json:"events"`
	Limits struct {
		Connections    int           `json:"connections"`
		PerSource      int           `json:"per_source"`
		SessionTimeout time.Duration `json:"-"`
		RawTimeout     string        `json:"session_timeout"`
	} `json:"limits"`
	Listeners []Listener `json:"listeners"`
}

type Listener struct {
	Module    string   `json:"module"`
	Port      int      `json:"port"`
	Transport string   `json:"transport"`
	TLS       *TLS     `json:"tls"`
	StartTLS  *TLS     `json:"starttls"`
	Scenarios []string `json:"scenarios"`
}

type TLS struct {
	Cert string `json:"cert"`
	Key  string `json:"key"`
}

func Load(path string) (resultConfig Config, err error) {
	var cfg Config

	file, localErr := os.Open(path)
	if localErr != nil {
		return cfg, localErr
	}
	defer file.Close()

	decoder := json.NewDecoder(file)
	decoder.DisallowUnknownFields()

	localErr = decoder.Decode(&cfg)
	if localErr != nil {
		return cfg, localErr
	}

	var extra any

	localErr = decoder.Decode(&extra)
	if localErr == nil {
		return cfg, ErrMultipleValues
	}

	if !errors.Is(localErr, io.EOF) {
		return cfg, localErr
	}

	localErr = cfg.validate()
	if localErr != nil {
		return cfg, localErr
	}

	return cfg, nil
}

func (cfg *Config) validate() (err error) {
	if net.ParseIP(cfg.ListenIP) == nil {
		return ErrInvalidIP
	}

	if len(cfg.Listeners) == 0 {
		return ErrNoListeners
	}

	cfg.defaults()

	localErr := cfg.parseTimeout()
	if localErr != nil {
		return localErr
	}

	seen := make(map[string]bool, len(cfg.Listeners))
	for index := range cfg.Listeners {
		listener := &cfg.Listeners[index]

		localErr = listener.validate(index)
		if localErr != nil {
			return localErr
		}

		localErr = uniqueListener(listener, seen)
		if localErr != nil {
			return localErr
		}
	}

	return nil
}

func (cfg *Config) parseTimeout() (err error) {
	if cfg.Limits.RawTimeout == "" {
		return nil
	}

	var localErr error

	cfg.Limits.SessionTimeout, localErr = time.ParseDuration(cfg.Limits.RawTimeout)
	if localErr != nil || cfg.Limits.SessionTimeout <= 0 {
		return ErrInvalidTimeout
	}

	return nil
}

func (cfg *Config) defaults() {
	if cfg.Events.QueueSize <= 0 {
		cfg.Events.QueueSize = defaultEventQueue
	}

	if cfg.Limits.Connections <= 0 {
		cfg.Limits.Connections = defaultConnections
	}

	if cfg.Limits.PerSource <= 0 {
		cfg.Limits.PerSource = defaultPerSource
	}

	cfg.Limits.SessionTimeout = defaultSessionTimeout
}

func (listener *Listener) validate(index int) (err error) {
	if listener.Port < 1 || listener.Port > 65535 || listener.Module == "" {
		return fmt.Errorf("%w %d", ErrInvalidListener, index)
	}

	if listener.Transport == "" {
		listener.Transport = "tcp"
	}

	if !listener.validTransport() {
		return fmt.Errorf("%w %s", ErrInvalidTransport, listener.Transport)
	}

	if !listener.validTLS() || !listener.validStartTLS() {
		return fmt.Errorf("%w %d", ErrInvalidTLS, index)
	}

	if !listener.validScenarios() {
		return fmt.Errorf("%w %d", ErrInvalidScenario, index)
	}

	return nil
}

func (listener *Listener) validTransport() (resultOK bool) {
	return listener.Transport == "tcp" || listener.Transport == "udp"
}

func uniqueListener(listener *Listener, seen map[string]bool) (err error) {
	key := listener.Transport + ":" + strconv.Itoa(listener.Port)
	if seen[key] {
		return fmt.Errorf("%w %s", ErrDuplicateListener, key)
	}

	seen[key] = true

	return nil
}

func (listener *Listener) validTLS() (resultOK bool) {
	if listener.TLS == nil {
		return true
	}

	return listener.Transport == "tcp" && listener.Module != "rdp" &&
		listener.TLS.Cert != "" && listener.TLS.Key != ""
}

func (listener *Listener) validStartTLS() (resultOK bool) {
	if listener.StartTLS == nil {
		return true
	}

	return (listener.Module == "smtp" || listener.Module == "imap" || listener.Module == "rdp") &&
		listener.Transport == "tcp" && listener.TLS == nil &&
		listener.StartTLS.Cert != "" && listener.StartTLS.Key != ""
}

func (listener *Listener) validScenarios() (resultOK bool) {
	if len(listener.Scenarios) == 0 {
		return true
	}

	if listener.Module != "http" {
		return false
	}

	for _, scenario := range listener.Scenarios {
		if !validScenarioName(scenario) {
			return false
		}
	}

	return true
}

func validScenarioName(name string) (resultOK bool) {
	return name == "wordpress" || name == "api"
}
