package netx

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"syscall"
)

type controlFunc = func(network, address string, c syscall.RawConn) error

func setOpt(c syscall.RawConn, f func(fd int) error) error {
	var serr error
	if err := c.Control(func(fd uintptr) { serr = f(int(fd)) }); err != nil {
		return err
	}
	return serr
}

func (n *Net) DeviceError() error { return n.deviceErr }

func (n *Net) BoundDevice() string { return n.device }

func (n *Net) DeviceNote() string {
	switch {
	case n.device != "":
		return "sockets are bound to " + n.device
	case n.deviceErr != nil:
		return "only the source address is bound (" + n.deviceErr.Error() + "), so the kernel may still route by destination"
	}
	return ""
}

func (n *Net) control() controlFunc {
	if n.device == "" {
		return nil
	}
	return n.deviceCtl
}

func (n *Net) dialControl() controlFunc {
	ctl := n.control()
	if ctl == nil {
		return nil
	}
	return func(network, address string, c syscall.RawConn) error {
		if to, err := netip.ParseAddrPort(address); err == nil && to.Addr().Unmap().IsLoopback() {
			return nil
		}
		return ctl(network, address, c)
	}
}

func (n *Net) udpLocal() (network, addr string) {
	network, addr = n.opts.Family.network("udp"), ":0"
	if n.opts.Source.IsValid() {
		addr = net.JoinHostPort(n.opts.Source.String(), "0")
	}
	return network, addr
}

func (n *Net) systemDial(ctx context.Context, network, address string) (net.Conn, error) {
	d := net.Dialer{Timeout: n.opts.Timeout, Control: n.dialControl()}
	return d.DialContext(ctx, network, address)
}

func (n *Net) bindDevice(iface string) {
	ctl, err := deviceControl(iface)
	if err == nil {
		network, addr := n.udpLocal()
		var pc net.PacketConn
		pc, err = (&net.ListenConfig{Control: ctl}).ListenPacket(context.Background(), network, addr)
		if err == nil {
			pc.Close()
		}
	}
	if err != nil {
		var errno syscall.Errno
		if errors.As(err, &errno) {
			err = errno
		}
		n.deviceErr = err
		return
	}
	n.device, n.deviceCtl = iface, ctl
}
