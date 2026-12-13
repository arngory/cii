//go:build linux || darwin

package netx

import (
	"net"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

func CanDontFragment() bool { return true }

func (n *Net) datagramICMP(v6 bool) (net.PacketConn, error) {
	family, proto, network := unix.AF_INET, unix.IPPROTO_ICMP, "udp4"
	var sa unix.Sockaddr = &unix.SockaddrInet4{}
	if v6 {
		family, proto, network = unix.AF_INET6, unix.IPPROTO_ICMPV6, "udp6"
		sa = &unix.SockaddrInet6{}
	}
	if s := n.opts.Source; s.IsValid() && s.Is4() != v6 {
		if v6 {
			sa = &unix.SockaddrInet6{Addr: s.As16()}
		} else {
			sa = &unix.SockaddrInet4{Addr: s.As4()}
		}
	}
	syscall.ForkLock.RLock()
	fd, err := unix.Socket(family, unix.SOCK_DGRAM, proto)
	if err == nil {
		unix.CloseOnExec(fd)
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return nil, os.NewSyscallError("socket", err)
	}
	if !v6 {
		if err := stripHeader(fd); err != nil {
			unix.Close(fd)
			return nil, os.NewSyscallError("setsockopt", err)
		}
	}
	if err := unix.Bind(fd, sa); err != nil {
		unix.Close(fd)
		return nil, os.NewSyscallError("bind", err)
	}
	f := os.NewFile(uintptr(fd), network)
	pc, err := net.FilePacketConn(f)
	f.Close()
	if err != nil {
		return nil, err
	}
	if ctl := n.control(); ctl != nil {
		rc, err := pc.(syscall.Conn).SyscallConn()
		if err == nil {
			err = ctl(network, "", rc)
		}
		if err != nil {
			pc.Close()
			return nil, err
		}
	}
	return pc, nil
}
