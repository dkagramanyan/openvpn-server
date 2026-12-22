//go:build !linux

package main

import "net"

func neverFragment(*net.UDPConn) {}
