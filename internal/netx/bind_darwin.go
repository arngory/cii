package netx

import (
	"net"
	"net/netip"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

func deviceControl(iface string) (controlFunc, error) {
	ifc, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, err
	}
	return func(network, address string, c syscall.RawConn) error {
		v6 := strings.HasSuffix(network, "6")
		if !strings.HasSuffix(network, "4") && !v6 {
			if ap, err := netip.ParseAddrPort(address); err == nil {
				v6 = ap.Addr().Is6() && !ap.Addr().Is4In6()
			}
		}
		var serr error
		if err := c.Control(func(fd uintptr) {
			if v6 {
				serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, ifc.Index)
			} else {
				serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, ifc.Index)
			}
		}); err != nil {
			return err
		}
		return serr
	}, nil
}
