package health

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"testing/quick"
	"time"
)

// fakeServer is a tiny SOCKS5 server for CONNECT. When user is set it
// requires username/password auth.
type fakeServer struct {
	ln         net.Listener
	user, pass string
	targets    chan string
}

func newFakeServer(t *testing.T, user, pass string) *fakeServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &fakeServer{ln: ln, user: user, pass: pass, targets: make(chan string, 8)}
	go s.serve()
	t.Cleanup(func() { ln.Close() })
	return s
}

func (s *fakeServer) serve() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handle(c)
	}
}

func (s *fakeServer) handle(c net.Conn) {
	defer c.Close()
	h := make([]byte, 2)
	if _, err := io.ReadFull(c, h); err != nil {
		return
	}
	methods := make([]byte, h[1])
	io.ReadFull(c, methods)
	want := byte(0)
	if s.user != "" {
		want = 2
	}
	if !bytes.Contains(methods, []byte{want}) {
		c.Write([]byte{5, 0xff})
		return
	}
	c.Write([]byte{5, want})
	if want == 2 {
		v := make([]byte, 2)
		io.ReadFull(c, v)
		u := make([]byte, v[1])
		io.ReadFull(c, u)
		io.ReadFull(c, v[:1])
		p := make([]byte, v[0])
		io.ReadFull(c, p)
		if string(u) != s.user || string(p) != s.pass {
			c.Write([]byte{1, 1})
			return
		}
		c.Write([]byte{1, 0})
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil {
		return
	}
	var host string
	switch req[3] {
	case atypIPv4:
		b := make([]byte, 4)
		io.ReadFull(c, b)
		host = netip.AddrFrom4([4]byte(b)).String()
	case atypIPv6:
		b := make([]byte, 16)
		io.ReadFull(c, b)
		host = netip.AddrFrom16([16]byte(b)).String()
	case atypDomain:
		l := make([]byte, 1)
		io.ReadFull(c, l)
		b := make([]byte, l[0])
		io.ReadFull(c, b)
		host = string(b)
	}
	pb := make([]byte, 2)
	io.ReadFull(c, pb)
	s.targets <- net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(pb))))
	c.Write([]byte{5, 0, 0, 1, 10, 0, 0, 1, 0x04, 0x38})
	time.Sleep(50 * time.Millisecond)
}

func TestConnectNoAuth(t *testing.T) {
	s := newFakeServer(t, "", "")
	p := &Prober{Addr: s.ln.Addr().String()}
	if err := p.Connect(context.Background(), "1.1.1.1:443"); err != nil {
		t.Fatal(err)
	}
	if got := <-s.targets; got != "1.1.1.1:443" {
		t.Fatalf("target = %s", got)
	}
}

func TestConnectDomainIsResolvedByProxy(t *testing.T) {
	s := newFakeServer(t, "", "")
	p := &Prober{Addr: s.ln.Addr().String()}
	if err := p.Connect(context.Background(), "www.cloudflare.com:443"); err != nil {
		t.Fatal(err)
	}
	if got := <-s.targets; got != "www.cloudflare.com:443" {
		t.Fatalf("target = %s, want the domain passed through", got)
	}
}

func TestConnectIPv6(t *testing.T) {
	s := newFakeServer(t, "", "")
	p := &Prober{Addr: s.ln.Addr().String()}
	if err := p.Connect(context.Background(), "[2606:4700:4700::1111]:443"); err != nil {
		t.Fatal(err)
	}
	if got := <-s.targets; got != "[2606:4700:4700::1111]:443" {
		t.Fatalf("target = %s", got)
	}
}

func TestConnectAuth(t *testing.T) {
	s := newFakeServer(t, "user", "pa:ss")
	ctx := context.Background()
	ok := &Prober{Addr: s.ln.Addr().String(), User: "user", Pass: "pa:ss"}
	if err := ok.Connect(ctx, "1.1.1.1:443"); err != nil {
		t.Fatalf("valid credentials: %v", err)
	}
	bad := &Prober{Addr: s.ln.Addr().String(), User: "user", Pass: "wrong"}
	if err := bad.Connect(ctx, "1.1.1.1:443"); err == nil || !strings.Contains(err.Error(), "authentication failed") {
		t.Fatalf("wrong password: err = %v", err)
	}
	none := &Prober{Addr: s.ln.Addr().String()}
	if err := none.Connect(ctx, "1.1.1.1:443"); err == nil {
		t.Fatal("no credentials against an auth-only server must fail")
	}
}

func TestEncodeAddr(t *testing.T) {
	cases := map[string][]byte{
		"1.2.3.4":            {atypIPv4, 1, 2, 3, 4},
		"::ffff:1.2.3.4":     {atypIPv4, 1, 2, 3, 4},
		"example.com":        append([]byte{atypDomain, 11}, "example.com"...),
		"2606:4700:4700::11": append([]byte{atypIPv6}, netip.MustParseAddr("2606:4700:4700::11").AsSlice()...),
	}
	for in, want := range cases {
		if got := encodeAddr(in); !bytes.Equal(got, want) {
			t.Errorf("encodeAddr(%q) = %v, want %v", in, got, want)
		}
	}
}

// Property: stripUDPHeader(udpHeader(dst) + payload) == payload.
func TestUDPHeaderRoundTrip(t *testing.T) {
	f := func(raw [16]byte, is4 bool, port uint16, payload []byte) bool {
		a := netip.AddrFrom16(raw)
		if is4 {
			a = netip.AddrFrom4([4]byte(raw[:4]))
		}
		dst := netip.AddrPortFrom(a.Unmap(), port)
		got, err := stripUDPHeader(append(udpHeader(dst), payload...))
		return err == nil && bytes.Equal(got, payload)
	}
	if err := quick.Check(f, nil); err != nil {
		t.Fatal(err)
	}
}

// Property: truncated datagrams are rejected, never panic.
func TestStripUDPHeaderTruncated(t *testing.T) {
	f := func(b []byte) bool {
		_, _ = stripUDPHeader(b)
		return true
	}
	if err := quick.Check(f, nil); err != nil {
		t.Fatal(err)
	}
	for _, b := range [][]byte{nil, {0, 0, 0}, {0, 0, 0, 1, 1, 2}, {0, 0, 0, 3}, {0, 0, 0, 3, 5, 'a'}, {0, 0, 0, 9, 0, 0}} {
		if _, err := stripUDPHeader(b); err == nil {
			t.Errorf("stripUDPHeader(%v) accepted a malformed datagram", b)
		}
	}
}

func TestDNSQuery(t *testing.T) {
	q := dnsQuery([]byte{0xab, 0xcd}, "cloudflare.com")
	want := append([]byte{0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 10}, "cloudflare"...)
	want = append(want, 3)
	want = append(want, "com"...)
	want = append(want, 0, 0, 1, 0, 1)
	if !bytes.Equal(q, want) {
		t.Fatalf("query = %v\nwant    %v", q, want)
	}
	if !isDNSAnswer([]byte{0xab, 0xcd, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0}, []byte{0xab, 0xcd}) {
		t.Fatal("answer not recognised")
	}
	if isDNSAnswer(q, []byte{0xab, 0xcd}) {
		t.Fatal("query mistaken for an answer")
	}
}

func TestParseTrace(t *testing.T) {
	tr, err := parseTrace(strings.NewReader("fl=1\nip=104.28.195.192\nwarp=on\ngateway=off\nbroken\n"))
	if err != nil {
		t.Fatal(err)
	}
	if tr["ip"] != "104.28.195.192" || !TraceOK(tr) {
		t.Fatalf("trace = %v", tr)
	}
	for _, c := range []struct {
		t  map[string]string
		ok bool
	}{
		{map[string]string{"warp": "plus"}, true},
		{map[string]string{"warp": "off", "gateway": "on"}, true},
		{map[string]string{"warp": "off", "gateway": "off"}, false},
		{map[string]string{}, false},
	} {
		if TraceOK(c.t) != c.ok {
			t.Errorf("TraceOK(%v) != %v", c.t, c.ok)
		}
	}
}
