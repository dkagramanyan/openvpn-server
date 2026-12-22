package main

import (
	"net"
	"syscall"
)

// neverFragment sets "don't fragment" on every datagram to a destination
// (RFC 9298 3.1): one larger than the path takes is lost, so an app that probes
// the packet size gets a true answer. Linux's default splits it.
func neverFragment(conn *net.UDPConn) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return
	}
	_ = raw.Control(func(fd uintptr) {
		_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_MTU_DISCOVER, syscall.IP_PMTUDISC_DO)
		_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_MTU_DISCOVER, syscall.IPV6_PMTUDISC_DO)
	})
}
