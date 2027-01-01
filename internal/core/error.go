package core

import "errors"

var (
	ErrUnknownModule  = errors.New("unknown module")
	ErrUnsupportedUDP = errors.New("module does not support UDP")
	ErrUnsupportedTCP = errors.New("module does not support TCP")
)
