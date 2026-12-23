package netx

import (
	"syscall"

	"golang.org/x/sys/unix"
)

func deviceControl(iface string) (controlFunc, error) {
	return func(_, _ string, c syscall.RawConn) error {
		return setOpt(c, func(fd int) error {
			return unix.SetsockoptString(fd, unix.SOL_SOCKET, unix.SO_BINDTODEVICE, iface)
		})
	}, nil
}
