//go:build !linux && !darwin

package netx

import (
	"net"
	"syscall"
)

func CanDontFragment() bool { return false }

func dontFragment(syscall.RawConn, bool) error { return ErrNoDontFragment }

func (n *Net) datagramICMP(bool) (net.PacketConn, error) { return nil, ErrNoDontFragment }
