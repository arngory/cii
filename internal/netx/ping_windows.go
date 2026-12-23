package netx

import (
	"encoding/binary"
	"errors"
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
	icmpCloseHandle = iphlpapi.NewProc("IcmpCloseHandle")
	icmpSendEcho    = iphlpapi.NewProc("IcmpSendEcho2Ex")
)

func (p *Pinger) Ping(payload, ttl int, wait time.Duration) (PingResult, error) {
	h, _, err := icmpCreateFile.Call()
	if windows.Handle(h) == windows.InvalidHandle {
		return PingResult{}, err
	}
	defer icmpCloseHandle.Call(h)

	data := make([]byte, max(payload, 1))
	reply := make([]byte, len(data)+echoReplyRoom)
	opts := [16]byte{byte(ttl), 0, ipFlagDF}
	ms := uintptr(max(wait.Milliseconds(), 1))
	start := time.Now()
	n, _, err := icmpSendEcho.Call(h, 0, 0, 0, inAddr(p.src), inAddr(p.dst),
		uintptr(unsafe.Pointer(&data[0])), uintptr(payload), uintptr(unsafe.Pointer(&opts[0])),
		uintptr(unsafe.Pointer(&reply[0])), uintptr(len(reply)), ms)
	res := PingResult{RTT: time.Since(start)}
	status := binary.LittleEndian.Uint32(reply[4:])
	if n == 0 {
		errno, ok := err.(syscall.Errno)
		if !ok || errno == 0 {
			return res, errors.New("ICMP echo: no reply and no error code")
		}
		status = uint32(errno)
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
