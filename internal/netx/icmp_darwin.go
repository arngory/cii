package netx

import (
	"syscall"

	"golang.org/x/sys/unix"
)

func dontFragment(c syscall.RawConn, v6 bool) error {
	return setOpt(c, func(fd int) error {
		if v6 {
			return unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_DONTFRAG, 1)
		}
		return unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_DONTFRAG, 1)
	})
}

func stripHeader(fd int) error {
	return unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_STRIPHDR, 1)
}
