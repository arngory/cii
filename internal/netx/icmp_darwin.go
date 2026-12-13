package netx

import (
	"syscall"

	"golang.org/x/sys/unix"
)

func dontFragment(c syscall.RawConn, v6 bool) error {
	var serr error
	if err := c.Control(func(fd uintptr) {
		if v6 {
			serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_DONTFRAG, 1)
		} else {
			serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_DONTFRAG, 1)
		}
	}); err != nil {
		return err
	}
	return serr
}

func stripHeader(fd int) error {
	return unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_STRIPHDR, 1)
}
