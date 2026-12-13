package netx

import (
	"syscall"

	"golang.org/x/sys/unix"
)

func dontFragment(c syscall.RawConn, v6 bool) error {
	var serr error
	if err := c.Control(func(fd uintptr) {
		if v6 {
			if serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, unix.IPV6_PMTUDISC_PROBE); serr == nil {
				serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_DONTFRAG, 1)
			}
		} else {
			serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_PROBE)
		}
	}); err != nil {
		return err
	}
	return serr
}

func stripHeader(int) error { return nil }
