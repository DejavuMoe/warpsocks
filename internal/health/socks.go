// Package health implements end-to-end probes through the SOCKS5 server.
package health

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

// Prober talks to a SOCKS5 server.
type Prober struct {
	Addr       string // host:port of the SOCKS5 server
	User, Pass string
}

// Connect opens and closes a TCP connection to target through the proxy.
// A successful SOCKS CONNECT proves the tunnel carries data end to end.
func (p *Prober) Connect(ctx context.Context, target string) error {
	c, err := p.DialContext(ctx, "tcp", target)
	if err != nil {
		return err
	}
	return c.Close()
}

// Trace fetches https://<host>/cdn-cgi/trace through the proxy and returns
// its key=value lines. Hostnames are resolved by the proxy.
func (p *Prober) Trace(ctx context.Context, host string) (map[string]string, error) {
	hc := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			DialContext:       p.DialContext,
			TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12},
			DisableKeepAlives: true,
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+"/cdn-cgi/trace", nil)
	if err != nil {
		return nil, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("trace: HTTP %d", resp.StatusCode)
	}
	return parseTrace(io.LimitReader(resp.Body, 16<<10))
}

func parseTrace(r io.Reader) (map[string]string, error) {
	out := map[string]string{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		if k, v, ok := strings.Cut(sc.Text(), "="); ok {
			out[k] = v
		}
	}
	return out, sc.Err()
}

// TraceOK reports whether a trace shows traffic leaving through WARP.
func TraceOK(t map[string]string) bool {
	return t["warp"] == "on" || t["warp"] == "plus" || t["gateway"] == "on"
}

// UDPDNS performs UDP ASSOCIATE and resolves a name against dns through the
// relay. The relay is reached at the SOCKS server's host: BND.ADDR is the
// published address, which may not be reachable from here.
func (p *Prober) UDPDNS(ctx context.Context, dns netip.AddrPort) error {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	c, err := p.dial(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	bnd, err := request(c, cmdUDPAssociate, "0.0.0.0", 0)
	if err != nil {
		return fmt.Errorf("udp associate: %w", err)
	}
	host, _, _ := net.SplitHostPort(p.Addr)
	u, err := net.Dial("udp", net.JoinHostPort(host, fmt.Sprint(bnd.Port())))
	if err != nil {
		return err
	}
	defer u.Close()
	deadline, _ := ctx.Deadline()
	_ = u.SetDeadline(deadline)

	id := make([]byte, 2)
	_, _ = rand.Read(id)
	pkt := append(udpHeader(dns), dnsQuery(id, "cloudflare.com")...)
	buf := make([]byte, 2048)
	for attempt := 0; attempt < 3; attempt++ {
		if _, err := u.Write(pkt); err != nil {
			return err
		}
		_ = u.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := u.Read(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() && time.Now().Before(deadline) {
				continue
			}
			return fmt.Errorf("udp relay read: %w", err)
		}
		payload, err := stripUDPHeader(buf[:n])
		if err != nil {
			return err
		}
		if isDNSAnswer(payload, id) {
			return nil
		}
	}
	return errors.New("no DNS answer through the UDP relay")
}

// dnsQuery builds a recursive A query for name.
func dnsQuery(id []byte, name string) []byte {
	q := []byte{id[0], id[1], 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, label := range strings.Split(name, ".") {
		q = append(q, byte(len(label)))
		q = append(q, label...)
	}
	return append(q, 0, 0, 1, 0, 1) // root, type A, class IN
}

func isDNSAnswer(b, id []byte) bool {
	return len(b) >= 12 && b[0] == id[0] && b[1] == id[1] && b[2]&0x80 != 0
}
