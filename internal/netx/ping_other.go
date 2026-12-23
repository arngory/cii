//go:build !windows

package netx

import (
	"errors"
	"time"
)

const HasPingAPI = false

func (p *Pinger) Ping(int, int, time.Duration) (PingResult, error) {
	return PingResult{}, errors.ErrUnsupported
}
