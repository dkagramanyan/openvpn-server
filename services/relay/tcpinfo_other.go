//go:build !linux

package main

import "net"

const tcpEstablished, tcpClosed, tcpCloseWait = 1, 7, 8

func tcpInfo(net.Conn) (int, func(*connEvent)) { return -1, nil }
