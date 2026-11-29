// Package cfapi talks to the Cloudflare WARP device registration APIs
// (consumer and Zero Trust).
package cfapi

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// Device is a WARP registration as returned by /reg.
type Device struct {
	ID      string  `json:"id"`
	Token   string  `json:"token,omitempty"`
	Key     string  `json:"key,omitempty"`
	Name    string  `json:"name,omitempty"`
	Account Account `json:"account"`
	Config  Config  `json:"config"`
	Policy  *Policy `json:"policy,omitempty"`
}

type Account struct {
	ID           string `json:"id"`
	AccountType  string `json:"account_type"`
	WarpPlus     bool   `json:"warp_plus"`
	License      string `json:"license,omitempty"`
	PremiumData  int64  `json:"premium_data,omitempty"`
	Quota        int64  `json:"quota,omitempty"`
	Organization string `json:"organization,omitempty"`
}

type Policy struct {
	TunnelProtocol string `json:"tunnel_protocol,omitempty"`
}

type Config struct {
	ClientID  string `json:"client_id"`
	Interface struct {
		Addresses struct {
			V4 string `json:"v4"`
			V6 string `json:"v6"`
		} `json:"addresses"`
	} `json:"interface"`
	Peers []Peer `json:"peers"`
}

type Peer struct {
	PublicKey string   `json:"public_key"`
	Endpoint  Endpoint `json:"endpoint"`
}

type Endpoint struct {
	Host  string `json:"host,omitempty"`
	V4    string `json:"v4"`
	V6    string `json:"v6"`
	Ports []int  `json:"ports,omitempty"`
}

// DefaultPorts is used when the API returns no port list.
var DefaultPorts = []int{2408, 500, 1701, 4500}

// maxPorts bounds the port list taken from the API (it sends four).
const maxPorts = 16

// Validate checks that the config contains what the tunnel needs.
func (c *Config) Validate() error {
	if len(c.Peers) == 0 || c.Peers[0].PublicKey == "" {
		return errors.New("registration has no peer")
	}
	if _, err := c.AddrV4(); err != nil {
		if _, err6 := c.AddrV6(); err6 != nil {
			return errors.New("registration has no interface address")
		}
	}
	if _, err := c.Peers[0].Endpoint.Addr(4); err != nil {
		if _, err6 := c.Peers[0].Endpoint.Addr(6); err6 != nil {
			return errors.New("registration has no endpoint address")
		}
	}
	return nil
}

// AddrV4 returns the tunnel IPv4 address.
func (c *Config) AddrV4() (netip.Addr, error) { return parseIfAddr(c.Interface.Addresses.V4, true) }

// AddrV6 returns the tunnel IPv6 address.
func (c *Config) AddrV6() (netip.Addr, error) { return parseIfAddr(c.Interface.Addresses.V6, false) }

func parseIfAddr(s string, v4 bool) (netip.Addr, error) {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '/'); i >= 0 {
		s = s[:i]
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, err
	}
	if a.Is4() != v4 {
		return netip.Addr{}, fmt.Errorf("unexpected address family: %s", s)
	}
	return a, nil
}

// Reserved decodes client_id into the 3 WireGuard reserved bytes.
func (c *Config) Reserved() ([3]byte, error) {
	var r [3]byte
	if c.ClientID == "" {
		return r, errors.New("registration has no client_id")
	}
	b, err := base64.StdEncoding.DecodeString(c.ClientID)
	if err != nil {
		b, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(c.ClientID, "="))
	}
	if err != nil {
		return r, fmt.Errorf("decode client_id: %w", err)
	}
	if len(b) != 3 {
		return r, fmt.Errorf("client_id decodes to %d bytes, want 3", len(b))
	}
	copy(r[:], b)
	return r, nil
}

// Addr returns the endpoint address of the given family (4 or 6).
// The API reports "IP:0"; the port is meaningless and dropped.
func (e *Endpoint) Addr(family int) (netip.Addr, error) {
	s := e.V4
	if family == 6 {
		s = e.V6
	}
	if s == "" {
		return netip.Addr{}, fmt.Errorf("no IPv%d endpoint", family)
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap(), nil
	}
	a, err := netip.ParseAddr(strings.Trim(s, "[]"))
	if err != nil {
		return netip.Addr{}, err
	}
	return a.Unmap(), nil
}

// PortList returns the endpoint ports, falling back to DefaultPorts. The
// list comes from the API and every port becomes an endpoint candidate the
// watchdog tries before rebuilding, so invalid ports are dropped and the
// length is bounded.
func (e *Endpoint) PortList() []int {
	var out []int
	for _, p := range e.Ports {
		if p >= 1 && p <= 65535 && len(out) < maxPorts {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return DefaultPorts
	}
	return out
}

// APIError is a non-2xx answer from the API. Message and Body are cut to
// what is worth logging; the response itself can be up to 1 MiB.
type APIError struct {
	Status  int
	Code    int
	Message string
	Body    string
}

func (e *APIError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("cloudflare api: HTTP %d: code %d: %s", e.Status, e.Code, e.Message)
	}
	return fmt.Sprintf("cloudflare api: HTTP %d: %s", e.Status, e.Body)
}

// IsUnauthorized reports whether err means the registration is gone
// (deleted device or revoked token).
func IsUnauthorized(err error) bool {
	var ae *APIError
	return errors.As(err, &ae) && (ae.Status == 401 || ae.Code == 2016)
}

// IsRateLimited reports whether err is a 429.
func IsRateLimited(err error) bool {
	var ae *APIError
	return errors.As(err, &ae) && ae.Status == 429
}

type envelope struct {
	Result   json.RawMessage `json:"result"`
	Success  *bool           `json:"success"`
	Errors   []apiMessage    `json:"errors"`
	Messages []apiMessage    `json:"messages"`
}

type apiMessage struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func newAPIError(status int, body []byte) error {
	ae := &APIError{Status: status, Body: truncate(string(body), 200)}
	var env envelope
	if json.Unmarshal(body, &env) == nil && len(env.Errors) > 0 {
		ae.Code = env.Errors[0].Code
		ae.Message = truncate(env.Errors[0].Message, 200)
	}
	return ae
}

// decodeDevice accepts both the bare consumer object and the
// {result,success,...} envelope used by the Zero Trust API.
func decodeDevice(body []byte) (*Device, error) {
	var env envelope
	if err := json.Unmarshal(body, &env); err == nil && env.Success != nil {
		if !*env.Success {
			return nil, newAPIError(200, body)
		}
		body = env.Result
	}
	var d Device
	if err := json.Unmarshal(body, &d); err != nil {
		return nil, fmt.Errorf("decode device: %w", err)
	}
	if d.ID == "" {
		return nil, fmt.Errorf("decode device: missing id in %s", truncate(string(body), 200))
	}
	return &d, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
