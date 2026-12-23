package netx

import (
	"net"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

func deviceControl(iface string) (controlFunc, error) {
	ifc, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, err
	}
	return func(network, _ string, c syscall.RawConn) error {
		return setOpt(c, func(fd int) error {
			if strings.HasSuffix(network, "6") {
				return unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, ifc.Index)
			}
			return unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_BOUND_IF, ifc.Index)
		})
	}, nil
}
