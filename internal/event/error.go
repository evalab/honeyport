package event

import "errors"

var (
	ErrQueueFull        = errors.New("event queue full")
	ErrInvalidQueueSize = errors.New("invalid event queue size")
	ErrClosed           = errors.New("event writer closed")
)
