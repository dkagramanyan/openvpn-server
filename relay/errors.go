package main

import "errors"

var (
	errAccessDenied      = errors.New("access denied")
	errAuthUnavailable   = errors.New("authorization service unavailable")
	errDestinationDenied = errors.New("destination denied")
	errDNSFailed         = errors.New("DNS resolution failed")
	errInvalidTarget     = errors.New("invalid target")
	errNoIPv6            = errors.New("no IPv6 for this client")
)
