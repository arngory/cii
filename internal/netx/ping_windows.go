package netx

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const HasPingAPI = true

const (
	ipFlagDF = 0x02

	ipSuccess         = 0
	ipNetUnreachable  = 11002
	ipHostUnreachable = 11003
	ipPacketTooBig    = 11009
	ipRequestTimedOut = 11010

	echoReplyRoom = 128
)

var (
	iphlpapi        = windows.NewLazySystemDLL("iphlpapi.dll")
	icmpCreateFile  = iphlpapi.NewProc("IcmpCreateFile")
	icmp6CreateFile = iphlpapi.NewProc("Icmp6CreateFile")
	icmpCloseHandle = iphlpapi.NewProc("IcmpCloseHandle")
	icmpSendEcho    = iphlpapi.NewProc("IcmpSendEcho2Ex")
	icmp6SendEcho   = iphlpapi.NewProc("Icmp6SendEcho2")
)

func (p *Pinger) Ping(payload, ttl int, wait time.Duration) (PingResult, error) {
	v6 := p.dst.Is6()
	create := icmpCreateFile
	if v6 {
		create = icmp6CreateFile
	}
	h, _, err := create.Call()
	if windows.Handle(h) == windows.InvalidHandle {
		return PingResult{}, err
	}
	defer icmpCloseHandle.Call(h)

	data := make([]byte, max(payload, 1))
	reply := make([]byte, len(data)+echoReplyRoom)
	opts := [16]byte{byte(ttl), 0, ipFlagDF}
	ms := uintptr(max(wait.Milliseconds(), 1))
	var n uintptr
	start := time.Now()
	if v6 {
		src := windows.RawSockaddrInet6{Family: windows.AF_INET6}
		if p.src.IsValid() {
			src.Addr = p.src.As16()
		}
		dst := windows.RawSockaddrInet6{Family: windows.AF_INET6, Addr: p.dst.As16()}
		n, _, err = icmp6SendEcho.Call(h, 0, 0, 0, uintptr(unsafe.Pointer(&src)), uintptr(unsafe.Pointer(&dst)),
			uintptr(unsafe.Pointer(&data[0])), uintptr(payload), uintptr(unsafe.Pointer(&opts[0])),
			uintptr(unsafe.Pointer(&reply[0])), uintptr(len(reply)), ms)
	} else {
		n, _, err = icmpSendEcho.Call(h, 0, 0, 0, inAddr(p.src), inAddr(p.dst),
			uintptr(unsafe.Pointer(&data[0])), uintptr(payload), uintptr(unsafe.Pointer(&opts[0])),
			uintptr(unsafe.Pointer(&reply[0])), uintptr(len(reply)), ms)
	}
	res := PingResult{RTT: time.Since(start)}
	status := uint32(0)
	if n == 0 {
		errno, ok := err.(syscall.Errno)
		if !ok || errno == 0 {
			return res, fmt.Errorf("ICMP echo: no reply and no error code")
		}
		status = uint32(errno)
	} else if v6 {
		status = binary.LittleEndian.Uint32(reply[28:])
	} else {
		status = binary.LittleEndian.Uint32(reply[4:])
	}
	switch status {
	case ipSuccess:
		res.Answered = true
	case ipPacketTooBig:
		res.TooBig = true
	case ipRequestTimedOut:
	case ipNetUnreachable, uint32(windows.ERROR_NETWORK_UNREACHABLE):
		return res, windows.WSAENETUNREACH
	case ipHostUnreachable, uint32(windows.ERROR_HOST_UNREACHABLE):
		return res, windows.WSAEHOSTUNREACH
	default:
		return res, fmt.Errorf("ICMP echo status %d", status)
	}
	return res, nil
}

func inAddr(ip netip.Addr) uintptr {
	if !ip.IsValid() {
		return 0
	}
	b := ip.As4()
	return uintptr(binary.LittleEndian.Uint32(b[:]))
}
