//go:build !http2legacy

package main

// On Go 1.27 golang.org/x/net/http2 hands connections to net/http unless this tag
// is set. The relay then loses its GOAWAY at a stop, and its tests cannot open
// CONNECT-UDP over HTTP/2. This line stops a build that forgot the tag.
var _ = buildWithTagHTTP2Legacy // go build -tags http2legacy
