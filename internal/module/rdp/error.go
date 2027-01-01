package rdp

import "errors"

var (
	errPacket             = errors.New("invalid RDP packet")
	errUnsupportedCredSSP = errors.New("unsupported CredSSP authentication")
)
