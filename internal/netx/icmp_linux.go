package netx

import (
	"syscall"

	"golang.org/x/sys/unix"
)

func dontFragment(c syscall.RawConn, v6 bool) error {
	return setOpt(c, func(fd int) error {
		if !v6 {
			return unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_PROBE)
		}
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, unix.IPV6_PMTUDISC_PROBE); err != nil {
			return err
		}
		return unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_DONTFRAG, 1)
	})
}

func stripHeader(int) error { return nil }
