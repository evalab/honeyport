package config

import "errors"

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
