package netx

import "testing"

func TestEchoInner(t *testing.T) {
	ip := make([]byte, 20)
	ip[0], ip[9] = 0x45, 1
	echo := []byte{8, 0, 0, 0, 0x12, 0x34, 0x08, 0x05}
	if id, seq, ok := EchoInner(append(ip, echo...), false); !ok || id != 0x1234 || seq != 0x0805 {
		t.Errorf("EchoInner = %x %x %v", id, seq, ok)
	}
	if _, _, ok := EchoInner(ip, false); ok {
		t.Error("short packet accepted")
	}
	ip6 := make([]byte, 40)
	ip6[0], ip6[6] = 0x60, 58
	echo6 := []byte{128, 0, 0, 0, 0x12, 0x34, 0x08, 0x05}
	if id, seq, ok := EchoInner(append(ip6, echo6...), true); !ok || id != 0x1234 || seq != 0x0805 {
		t.Errorf("EchoInner v6 = %x %x %v", id, seq, ok)
	}
	if _, _, ok := EchoInner(append(ip6, echo...), true); ok {
		t.Error("an ICMPv4 echo inside IPv6 accepted")
	}
	udp := append([]byte(nil), ip...)
	udp[9] = 17
	if _, _, ok := EchoInner(append(udp, echo...), false); ok {
		t.Error("non-ICMP inner packet accepted")
	}
}
