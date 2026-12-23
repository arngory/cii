package netx

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/arngory/cii/internal/ledger"
)

func TestEchoWithoutFragmentation(t *testing.T) {
	noProxy(t)
	policy := NewPolicy(Rule{Module: "m", Pattern: "127.0.0.1"})
	n := New(Options{Family: IPv4, Timeout: time.Second, Source: netip.MustParseAddr("127.0.0.1")}, policy, ledger.New())
	for _, datagram := range []bool{false, true} {
		var c *ICMPConn
		var err error
		if datagram {
			var pc net.PacketConn
			if pc, err = n.datagramICMP(false); err == nil {
				c = newICMPConn(n, "m", pc, false, true)
			}
		} else {
			c, err = n.ListenICMP("m", false)
		}
		if errors.Is(err, os.ErrPermission) {
			t.Logf("datagram=%v: not allowed here: %v", datagram, err)
			continue
		}
		if err != nil {
			t.Fatalf("datagram=%v: %v", datagram, err)
		}
		if err := c.DontFragment(); err != nil {
			t.Fatalf("datagram=%v: %v", datagram, err)
		}
		rc, _ := c.conn.(syscall.Conn).SyscallConn()
		var mode int
		var gerr error
		rc.Control(func(fd uintptr) { mode, gerr = unix.GetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MTU_DISCOVER) })
		if gerr != nil || mode != unix.IP_PMTUDISC_PROBE {
			t.Errorf("datagram=%v: IP_MTU_DISCOVER = %d, %v", datagram, mode, gerr)
		}
		c.Close()
	}
}
