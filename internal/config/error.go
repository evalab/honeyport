package config

import "errors"

var (
	ErrMultipleValues = errors.New("multiple JSON values in configuration")
	ErrInvalidIP      = errors.New("listen_ip must be an IP address")
	ErrNoListeners    = errors.New("no listeners")
	ErrInvalidTimeout = errors.New("invalid session_timeout")
)

type InvalidTLS struct {
	Index int
}

func (e *InvalidTLS) Error() string {
	return "invalid TLS listener"
}

type InvalidListener struct {
	Index int
}

func (e *InvalidListener) Error() string {
	return "invalid listener"
}

type InvalidTransport struct {
	Value string
}

func (e *InvalidTransport) Error() string {
	return "invalid transport"
}

type InvalidScenario struct {
	Index int
}

func (e *InvalidScenario) Error() string {
	return "invalid scenario"
}

type DuplicateListener struct {
	Key string
}

func (e *DuplicateListener) Error() string {
	return "duplicate listener"
}
