package ssh

import "errors"

var (
	errAuthenticationFailed     = errors.New("authentication failed")
	errUnexpectedAuthentication = errors.New("SSH authentication unexpectedly succeeded")
)
