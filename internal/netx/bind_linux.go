package netx

import (
	"syscall"

	"golang.org/x/sys/unix"
)

func deviceControl(iface string) (controlFunc, error) {
	return func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, iface)
		}); err != nil {
			return err
		}
		return serr
	}, nil
}
