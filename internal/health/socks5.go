package health

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"time"
)

// Minimal SOCKS5 client (RFC 1928 / RFC 1929): CONNECT and UDP ASSOCIATE.

const (
	cmdConnect      = 1
	cmdUDPAssociate = 3

	atypIPv4   = 1
	atypDomain = 3
	atypIPv6   = 4
)

// dial connects to the SOCKS server and authenticates.
func (p *Prober) dial(ctx context.Context) (net.Conn, error) {
	c, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", p.Addr)
	if err != nil {
		return nil, err
	}
	if d, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(d)
	}
	if err := p.handshake(c); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

func (p *Prober) handshake(c net.Conn) error {
	greeting := []byte{5, 1, 0}
	if p.User != "" {
		greeting = []byte{5, 2, 0, 2}
	}
	if _, err := c.Write(greeting); err != nil {
		return err
	}
	r := make([]byte, 2)
	if _, err := io.ReadFull(c, r); err != nil {
		return err
	}
	if r[0] != 5 {
		return errors.New("not a SOCKS5 server")
	}
	switch r[1] {
	case 0:
		return nil
	case 2:
		if p.User == "" {
			return errors.New("server requires authentication")
		}
		msg := []byte{1, byte(len(p.User))}
		msg = append(msg, p.User...)
		msg = append(msg, byte(len(p.Pass)))
		msg = append(msg, p.Pass...)
		if _, err := c.Write(msg); err != nil {
			return err
		}
		if _, err := io.ReadFull(c, r); err != nil {
			return err
		}
		if r[1] != 0 {
			return errors.New("authentication failed")
		}
		return nil
	default:
		return fmt.Errorf("no acceptable auth method (0x%02x)", r[1])
	}
}

// request sends a command for host:port and returns the bound address.
func request(c net.Conn, cmd byte, host string, port uint16) (netip.AddrPort, error) {
	msg := append([]byte{5, cmd, 0}, encodeAddr(host)...)
	msg = binary.BigEndian.AppendUint16(msg, port)
	if _, err := c.Write(msg); err != nil {
		return netip.AddrPort{}, err
	}
	return readReply(c)
}

// encodeAddr encodes ATYP + address; non-IP hosts are sent as domains so
// the server resolves them (socks5h semantics).
func encodeAddr(host string) []byte {
	if a, err := netip.ParseAddr(host); err == nil {
		a = a.Unmap()
		if a.Is4() {
			return append([]byte{atypIPv4}, a.AsSlice()...)
		}
		return append([]byte{atypIPv6}, a.AsSlice()...)
	}
	return append([]byte{atypDomain, byte(len(host))}, host...)
}

func readReply(c net.Conn) (netip.AddrPort, error) {
	h := make([]byte, 4)
	if _, err := io.ReadFull(c, h); err != nil {
		return netip.AddrPort{}, err
	}
	if h[1] != 0 {
		return netip.AddrPort{}, fmt.Errorf("server replied 0x%02x", h[1])
	}
	var n int
	switch h[3] {
	case atypIPv4:
		n = 4
	case atypIPv6:
		n = 16
	case atypDomain:
		l := make([]byte, 1)
		if _, err := io.ReadFull(c, l); err != nil {
			return netip.AddrPort{}, err
		}
		n = int(l[0])
	default:
		return netip.AddrPort{}, fmt.Errorf("bad address type %d", h[3])
	}
	b := make([]byte, n+2)
	if _, err := io.ReadFull(c, b); err != nil {
		return netip.AddrPort{}, err
	}
	a, _ := netip.AddrFromSlice(b[:n]) // invalid for domains; only the port matters then
	return netip.AddrPortFrom(a, binary.BigEndian.Uint16(b[n:])), nil
}

// DialContext opens a TCP connection to address through the proxy.
func (p *Prober) DialContext(ctx context.Context, _, address string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return nil, err
	}
	c, err := p.dial(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := request(c, cmdConnect, host, uint16(port)); err != nil {
		c.Close()
		return nil, fmt.Errorf("connect %s: %w", address, err)
	}
	_ = c.SetDeadline(time.Time{})
	return c, nil
}

// udpHeader builds the SOCKS5 UDP request header for dst.
func udpHeader(dst netip.AddrPort) []byte {
	b := append([]byte{0, 0, 0}, encodeAddr(dst.Addr().String())...)
	return binary.BigEndian.AppendUint16(b, dst.Port())
}

// stripUDPHeader returns the payload of a SOCKS5 UDP datagram.
func stripUDPHeader(b []byte) ([]byte, error) {
	if len(b) < 4 {
		return nil, errors.New("short udp datagram")
	}
	off := 4
	switch b[3] {
	case atypIPv4:
		off += 4
	case atypIPv6:
		off += 16
	case atypDomain:
		if len(b) < 5 {
			return nil, errors.New("short udp datagram")
		}
		off += 1 + int(b[4])
	default:
		return nil, errors.New("bad udp address type")
	}
	off += 2
	if len(b) < off {
		return nil, errors.New("short udp datagram")
	}
	return b[off:], nil
}
