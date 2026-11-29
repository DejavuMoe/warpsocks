package cfapi

import (
	"encoding/base64"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"testing/quick"
)

const consumerSample = `{
  "id": "dev-1", "token": "tok", "key": "pub",
  "account": {"id": "acc", "account_type": "free", "warp_plus": false},
  "config": {
    "client_id": "XRIH",
    "interface": {"addresses": {"v4": "172.16.0.2", "v6": "2606:4700:110:8a36::1"}},
    "peers": [{"public_key": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
      "endpoint": {"v4": "162.159.192.1:0", "v6": "[2606:4700:d0::a29f:c001]:0", "host": "engage.cloudflareclient.com:2408"}}]
  }
}`

const ztSample = `{"result": {"id": "t.01", "token": "tk",
  "account": {"id": "a", "account_type": "team", "organization": "myteam"},
  "config": {"client_id": "AAEC",
    "interface": {"addresses": {"v4": "100.96.0.17", "v6": "2606:4700:cf1:1000::11"}},
    "peers": [{"public_key": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
      "endpoint": {"v4": "162.159.193.5:0", "v6": "[2606:4700:100::a29f:c105]:0", "ports": [2408, 500]}}]},
  "policy": {"tunnel_protocol": "masque"}},
  "success": true, "errors": [], "messages": []}`

func TestDecodeConsumer(t *testing.T) {
	d, err := decodeDevice([]byte(consumerSample))
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Config.Validate(); err != nil {
		t.Fatal(err)
	}
	r, err := d.Config.Reserved()
	if err != nil || r != [3]byte{93, 18, 7} {
		t.Fatalf("reserved = %v, %v", r, err)
	}
	ep := d.Config.Peers[0].Endpoint
	a4, err := ep.Addr(4)
	if err != nil || a4 != netip.MustParseAddr("162.159.192.1") {
		t.Fatalf("v4 endpoint = %v, %v", a4, err)
	}
	a6, err := ep.Addr(6)
	if err != nil || a6 != netip.MustParseAddr("2606:4700:d0::a29f:c001") {
		t.Fatalf("v6 endpoint = %v, %v", a6, err)
	}
	if got := ep.PortList(); len(got) != 4 || got[0] != 2408 {
		t.Fatalf("ports = %v", got)
	}
}

func TestDecodeZeroTrust(t *testing.T) {
	d, err := decodeDevice([]byte(ztSample))
	if err != nil {
		t.Fatal(err)
	}
	if d.Account.AccountType != "team" || d.Token != "tk" || d.Policy.TunnelProtocol != "masque" {
		t.Fatalf("unexpected %+v", d)
	}
	if r, _ := d.Config.Reserved(); r != [3]byte{0, 1, 2} {
		t.Fatalf("reserved = %v", r)
	}
	if got := d.Config.Peers[0].Endpoint.PortList(); len(got) != 2 {
		t.Fatalf("ports = %v", got)
	}
}

func TestAPIError(t *testing.T) {
	err := newAPIError(401, []byte(`{"result":null,"success":false,"errors":[{"code":2016,"message":"unauthorized"}]}`))
	if !IsUnauthorized(err) {
		t.Fatal("expected unauthorized")
	}
	if IsRateLimited(err) {
		t.Fatal("not rate limited")
	}
	if !IsRateLimited(newAPIError(429, []byte("Too Many Requests"))) {
		t.Fatal("expected rate limited")
	}
}

func TestTokenFromWarpURL(t *testing.T) {
	tok, err := tokenFromWarpURL("com.cloudflare.warp://myteam.cloudflareaccess.com/auth?token=aaa.bbb.ccc")
	if err != nil || tok != "aaa.bbb.ccc" {
		t.Fatalf("token = %q, %v", tok, err)
	}
	if _, err := tokenFromWarpURL("https://example.com/"); err == nil {
		t.Fatal("expected error")
	}
}

func TestJWTAccountID(t *testing.T) {
	// header {"alg":"none"} . payload {"account_id":"abc123"} . sig
	jwt := "eyJhbGciOiJub25lIn0.eyJhY2NvdW50X2lkIjoiYWJjMTIzIn0.c2ln"
	id, err := JWTAccountID(jwt)
	if err != nil || id != "abc123" {
		t.Fatalf("account id = %q, %v", id, err)
	}
}

func TestReservedBadLength(t *testing.T) {
	c := Config{ClientID: "AAAAAA=="} // 4 bytes
	if _, err := c.Reserved(); err == nil {
		t.Fatal("expected length error")
	}
}

// Property: any 3 reserved bytes survive the client_id encoding.
func TestReservedRoundTrip(t *testing.T) {
	f := func(b [3]byte) bool {
		c := Config{ClientID: base64.StdEncoding.EncodeToString(b[:])}
		r, err := c.Reserved()
		return err == nil && r == b
	}
	if err := quick.Check(f, nil); err != nil {
		t.Fatal(err)
	}
}

// Property: endpoint addresses in the API's "IP:0" / "[IP]:0" form parse
// back to the same address, and the port is ignored.
func TestEndpointAddrRoundTrip(t *testing.T) {
	f := func(v4 [4]byte, v6 [16]byte) bool {
		a4, a6 := netip.AddrFrom4(v4), netip.AddrFrom16(v6)
		if a6.Is4In6() {
			return true
		}
		e := Endpoint{V4: netip.AddrPortFrom(a4, 0).String(), V6: netip.AddrPortFrom(a6, 0).String()}
		g4, err4 := e.Addr(4)
		g6, err6 := e.Addr(6)
		return err4 == nil && err6 == nil && g4 == a4 && g6 == a6
	}
	if err := quick.Check(f, nil); err != nil {
		t.Fatal(err)
	}
}

// The consumer API returns a bare object, the Zero Trust API wraps it; both
// decode to the same device.
func TestDecodeEnvelopeEquivalence(t *testing.T) {
	bare, err := decodeDevice([]byte(consumerSample))
	if err != nil {
		t.Fatal(err)
	}
	wrapped, err := decodeDevice([]byte(`{"result":` + consumerSample + `,"success":true,"errors":[],"messages":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(bare, wrapped) {
		t.Fatalf("bare %+v\nwrapped %+v", bare, wrapped)
	}
	if _, err := decodeDevice([]byte(`{"result":null,"success":false,"errors":[{"code":2004,"message":"bad device request"}]}`)); err == nil {
		t.Fatal("success=false must be an error")
	}
	if _, err := decodeDevice([]byte(`{"account":{}}`)); err == nil {
		t.Fatal("a device without id must be rejected")
	}
}

// Property: arbitrary JWT-safe tokens are extracted from the warp:// redirect.
func TestTokenFromWarpURLProperty(t *testing.T) {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_."
	f := func(raw []byte) bool {
		if len(raw) == 0 {
			return true
		}
		tok := make([]byte, len(raw))
		for i, b := range raw {
			tok[i] = alphabet[int(b)%len(alphabet)]
		}
		got, err := tokenFromWarpURL("com.cloudflare.warp://team.cloudflareaccess.com/auth?token=" + string(tok))
		return err == nil && got == string(tok)
	}
	if err := quick.Check(f, nil); err != nil {
		t.Fatal(err)
	}
}

// The port list comes from the API: out-of-range values must not be
// truncated into other ports, and the list must stay short.
func TestPortListDropsInvalidPorts(t *testing.T) {
	e := Endpoint{Ports: []int{0, -1, 70000, 2408, 65536, 500}}
	if got := e.PortList(); !reflect.DeepEqual(got, []int{2408, 500}) {
		t.Fatalf("ports = %v, want [2408 500]", got)
	}
	e = Endpoint{Ports: []int{0, 99999}}
	if got := e.PortList(); !reflect.DeepEqual(got, DefaultPorts) {
		t.Fatalf("ports = %v, want the defaults", got)
	}
	e = Endpoint{Ports: make([]int, 1000)}
	for i := range e.Ports {
		e.Ports[i] = 1000 + i
	}
	if got := e.PortList(); len(got) != maxPorts || got[0] != 1000 {
		t.Fatalf("len = %d, want %d", len(got), maxPorts)
	}
}

// An error answer can be up to 1 MiB; it must not end up in the log whole.
func TestAPIErrorIsBounded(t *testing.T) {
	long := strings.Repeat("x", 5000)
	for _, body := range []string{long, `{"success":false,"errors":[{"code":1,"message":"` + long + `"}]}`} {
		if n := len(newAPIError(500, []byte(body)).Error()); n > 300 {
			t.Errorf("error is %d bytes long", n)
		}
	}
}

// A redirect that cannot be parsed must not leak its token into the error.
func TestTokenFromWarpURLDoesNotEchoToken(t *testing.T) {
	_, err := tokenFromWarpURL("com.cloudflare.warp://team/auth%zz?token=s3cr3t")
	if err == nil || strings.Contains(err.Error(), "s3cr3t") {
		t.Fatalf("err = %v", err)
	}
}
