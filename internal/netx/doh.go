package netx

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"
)

const dohMessage = "application/dns-message"

func (n *Net) dohHTTP() *http.Client {
	n.dohOnce.Do(func() {
		n.doh = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Transport: &http.Transport{
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return nil, errors.New("DNS over HTTPS: plain HTTP is not used")
			},
			DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return n.resolverConn(ctx, "tcp", []string{"h2", "http/1.1"}, false)
			},
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          4,
			IdleConnTimeout:       30 * time.Second,
			ResponseHeaderTimeout: n.opts.Timeout,
		}}
	})
	return n.doh
}

func (n *Net) dohExchange(ctx context.Context, query []byte) ([]byte, error) {
	s := n.opts.DNS
	host := s.TLSName
	if s.Port != "443" {
		host = net.JoinHostPort(host, s.Port)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+host+s.DoHPath, bytes.NewReader(query))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", dohMessage)
	req.Header.Set("Accept", dohMessage)
	req.Header.Set("User-Agent", n.opts.UserAgent)
	candidates := n.dnsCandidates()
	if len(candidates) == 0 {
		return nil, fmt.Errorf("%s has no address of the source address family", s.Label())
	}
	if _, err := n.allowResolver(candidates[0].String(), s.proto(), true); err != nil {
		return nil, err
	}
	resp, err := n.dohHTTP().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	switch {
	case err != nil:
		return nil, err
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("DNS over HTTPS: HTTP %d", resp.StatusCode)
	case len(body) < 12 || len(body) > 65535:
		return nil, errors.New("DNS over HTTPS: not a DNS message")
	}
	return body, nil
}

type dohConn struct {
	n        *Net
	ctx      context.Context
	mu       sync.Mutex
	in, out  bytes.Buffer
	deadline time.Time
}

func (c *dohConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.in.Write(b)
	for c.in.Len() >= 2 {
		size := int(binary.BigEndian.Uint16(c.in.Bytes()))
		if c.in.Len() < 2+size {
			break
		}
		c.in.Next(2)
		query := bytes.Clone(c.in.Next(size))
		ctx, cancel := c.ctx, context.CancelFunc(func() {})
		if !c.deadline.IsZero() {
			ctx, cancel = context.WithDeadline(ctx, c.deadline)
		}
		reply, err := c.n.dohExchange(ctx, query)
		cancel()
		if err != nil {
			return 0, err
		}
		c.out.Write(binary.BigEndian.AppendUint16(nil, uint16(len(reply))))
		c.out.Write(reply)
	}
	return len(b), nil
}

func (c *dohConn) Read(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.out.Len() == 0 {
		return 0, io.EOF
	}
	return c.out.Read(b)
}

func (c *dohConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.deadline = t
	c.mu.Unlock()
	return nil
}

func (c *dohConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *dohConn) SetWriteDeadline(t time.Time) error { return c.SetDeadline(t) }
func (c *dohConn) Close() error                       { return nil }
func (c *dohConn) LocalAddr() net.Addr                { return &net.TCPAddr{} }
func (c *dohConn) RemoteAddr() net.Addr               { return &net.TCPAddr{} }
