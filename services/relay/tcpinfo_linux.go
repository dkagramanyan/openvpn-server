package main

import (
	"net"

	"golang.org/x/sys/unix"
)

const tcpEstablished, tcpClosed, tcpCloseWait = 1, 7, 8 // the kernel's tcpi_state

// tcpInfo reads the kernel's view of a TCP connection that is still open
// here: its state, and the path's numbers for the connection's last line.
func tcpInfo(conn net.Conn) (state int, fill func(*connEvent)) {
	tcp, ok := conn.(*net.TCPConn)
	if !ok {
		return -1, nil
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		return -1, nil
	}
	var info *unix.TCPInfo
	if raw.Control(func(fd uintptr) { info, err = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO) }) != nil || err != nil {
		return -1, nil
	}
	return int(info.State), func(e *connEvent) {
		e.RTT = float64(info.Rtt/10) / 100
		if info.Min_rtt != ^uint32(0) {
			e.MinRTT = float64(info.Min_rtt/10) / 100
		}
		e.Sent, e.Lost, e.Received = uint64(info.Segs_out), uint64(info.Total_retrans), uint64(info.Segs_in)
		e.LostPct = percent(e.Lost, e.Sent)
		e.Window, e.MTU, e.MSS = uint64(info.Snd_cwnd)*uint64(info.Snd_mss), int64(info.Pmtu), info.Snd_mss
	}
}
