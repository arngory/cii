//go:build !linux && !darwin

package netx

import "errors"

func deviceControl(string) (controlFunc, error) {
	return nil, errors.New("binding a socket to an interface is not supported on this system")
}
