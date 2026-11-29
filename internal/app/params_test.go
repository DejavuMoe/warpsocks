package app

import (
	"net/netip"
	"testing"
	"testing/quick"

	"github.com/DejavuMoe/warpsocks/internal/cfapi"
	"github.com/DejavuMoe/warpsocks/internal/netsetup"
)

var sampleEndpoint = cfapi.Endpoint{
	V4:    "162.159.192.7:0",
	V6:    "[2606:4700:d0::a29f:c007]:0",
	Ports: []int{2408, 500, 1701, 4500},
}

func TestEndpointCandidatesOrder(t *testing.T) {
	got, err := endpointCandidates(sampleEndpoint, "auto", true, true)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"162.159.192.7:2408", "[2606:4700:d0::a29f:c007]:2408",
		"162.159.192.7:500", "[2606:4700:d0::a29f:c007]:500",
	}
	for i, w := range want {
		if got[i].String() != w {
			t.Fatalf("candidate %d = %s, want %s", i, got[i], w)
		}
	}
	if len(got) != 8 {
		t.Fatalf("len = %d, want 8", len(got))
	}
}

func TestEndpointCandidatesModes(t *testing.T) {
	cases := []struct {
		mode           string
		hostV4, hostV6 bool
		n              int
		first          string
	}{
		{"auto", true, false, 4, "162.159.192.7:2408"},
		{"auto", false, true, 4, "[2606:4700:d0::a29f:c007]:2408"},
		{"auto", false, false, 4, "162.159.192.7:2408"}, // no route info: assume v4
		{"v6", true, true, 4, "[2606:4700:d0::a29f:c007]:2408"},
		{"v4", false, true, 4, "162.159.192.7:2408"},
		{"162.159.192.1:500", true, true, 1, "162.159.192.1:500"},
	}
	for _, c := range cases {
		got, err := endpointCandidates(sampleEndpoint, c.mode, c.hostV4, c.hostV6)
		if err != nil {
			t.Fatalf("%s: %v", c.mode, err)
		}
		if len(got) != c.n || got[0].String() != c.first {
			t.Errorf("%s v4=%v v6=%v: got %v", c.mode, c.hostV4, c.hostV6, got)
		}
	}
}

func TestEndpointCandidatesNoAddress(t *testing.T) {
	if _, err := endpointCandidates(cfapi.Endpoint{V4: "162.159.192.7:0"}, "v6", true, true); err == nil {
		t.Fatal("expected error when the requested family has no endpoint")
	}
}

// Property: candidates are unique and number ports × families.
func TestEndpointCandidatesProperty(t *testing.T) {
	f := func(ports []uint16, v4, v6 bool) bool {
		ep := sampleEndpoint
		ep.Ports = nil
		seen := map[uint16]bool{}
		for _, p := range ports {
			if p != 0 && !seen[p] {
				seen[p] = true
				ep.Ports = append(ep.Ports, int(p))
			}
		}
		got, err := endpointCandidates(ep, "auto", v4, v6)
		if err != nil {
			return false
		}
		fams := 0
		if v4 {
			fams++
		}
		if v6 {
			fams++
		}
		if fams == 0 {
			fams = 1
		}
		uniq := map[netip.AddrPort]bool{}
		for _, c := range got {
			uniq[c] = true
		}
		return len(got) == len(ep.PortList())*fams && len(uniq) == len(got)
	}
	if err := quick.Check(f, nil); err != nil {
		t.Fatal(err)
	}
}

func TestDefaultDNS(t *testing.T) {
	for _, c := range []struct {
		v4, v6 bool
		n      int
	}{{true, true, 4}, {true, false, 2}, {false, true, 2}, {false, false, 0}} {
		got := defaultDNS(c.v4, c.v6)
		if len(got) != c.n {
			t.Errorf("defaultDNS(%v,%v) = %v", c.v4, c.v6, got)
		}
		for _, a := range got {
			if (a.Is4() && !c.v4) || (a.Is6() && !c.v6) {
				t.Errorf("defaultDNS(%v,%v) returned resolver of a disabled family: %s", c.v4, c.v6, a)
			}
		}
	}
}

func TestPickUDPListenPrefersIPv4(t *testing.T) {
	local := []netip.Addr{netip.MustParseAddr("fd00::2"), netip.MustParseAddr("172.18.0.2")}
	if got := pickUDPListen(local); got.String() != "172.18.0.2" {
		t.Fatalf("got %s", got)
	}
	if got := pickUDPListen(local[:1]); got.String() != "fd00::2" {
		t.Fatalf("got %s", got)
	}
	if pickUDPListen(nil).IsValid() {
		t.Fatal("expected invalid address for no local addresses")
	}
}

func TestDomainType(t *testing.T) {
	for _, c := range []struct {
		v4, v6 bool
		want   string
	}{{true, true, "unspec"}, {true, false, "ipv4"}, {false, true, "ipv6"}} {
		if got := domainType(netsetup.Params{EgressV4: c.v4, EgressV6: c.v6}); got != c.want {
			t.Errorf("domainType(%v,%v) = %s, want %s", c.v4, c.v6, got, c.want)
		}
	}
}
