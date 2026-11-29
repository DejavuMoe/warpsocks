package netsetup

import (
	"bytes"
	"net/netip"
	"testing"
	"testing/quick"

	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

// Invariant: the WARP table has exactly one default route per family, and
// a disabled family is unreachable (never falls through to eth0).
func TestRoutePlanInvariant(t *testing.T) {
	f := func(e4, e6, a4, a6 bool) bool {
		p := Params{EgressV4: e4, EgressV6: e6}
		if a4 {
			p.AddrV4 = netip.MustParseAddr("172.16.0.2")
		}
		if a6 {
			p.AddrV6 = netip.MustParseAddr("2606:4700:110::1")
		}
		plan := routePlan(p)
		if len(plan) != 2 || !plan[0].Dst.Addr().Is4() || !plan[1].Dst.Addr().Is6() {
			return false
		}
		for _, r := range plan {
			if r.Dst.Bits() != 0 {
				return false
			}
		}
		return plan[0].Unreachable == (!e4 || !a4) && plan[1].Unreachable == (!e6 || !a6)
	}
	if err := quick.Check(f, nil); err != nil {
		t.Fatal(err)
	}
}

// Invariant: replies to SOCKS clients (from a container address) are routed
// by the main table before the uid rule can capture them.
func TestRulePlanInvariant(t *testing.T) {
	f := func(raw [][16]byte, v4mask []bool) bool {
		var local []netip.Addr
		for i, b := range raw {
			a := netip.AddrFrom16(b)
			if i < len(v4mask) && v4mask[i] {
				a = netip.AddrFrom4([4]byte(b[:4]))
			}
			local = append(local, a.Unmap())
		}
		plan := rulePlan(local)
		uidPrio, fromCount := -1, 0
		for _, r := range plan {
			if r.UID {
				if r.Table != Table || r.Src.IsValid() {
					return false
				}
				uidPrio = r.Priority
				continue
			}
			fromCount++
			if r.Table != unix.RT_TABLE_MAIN || !r.Src.IsValid() || !r.Src.IsSingleIP() {
				return false
			}
			if (r.Family == 4) != r.Src.Addr().Is4() {
				return false
			}
		}
		for _, r := range plan {
			if !r.UID && r.Priority >= uidPrio {
				return false
			}
		}
		return uidPrio > 0 && fromCount == len(local)
	}
	if err := quick.Check(f, nil); err != nil {
		t.Fatal(err)
	}
}

func TestRulePlanHasUIDRuleForBothFamilies(t *testing.T) {
	fams := map[int]bool{}
	for _, r := range rulePlan(nil) {
		if r.UID {
			fams[r.Family] = true
		}
	}
	if !fams[4] || !fams[6] {
		t.Fatalf("uid rules for families %v, want 4 and 6", fams)
	}
}

// Invariant: the reserved-byte rule matches only UDP to (outbound) or from
// (inbound) the endpoint and rewrites exactly bytes 1..3 of the WireGuard
// message, updating the UDP checksum.
func TestRewriteExprs(t *testing.T) {
	cases := []struct {
		ep               string
		outbound         bool
		addrOff, addrLen uint32
		portOff          uint32
		nfproto          byte
	}{
		{"162.159.192.7:2408", true, 16, 4, 2, unix.NFPROTO_IPV4},
		{"162.159.192.7:2408", false, 12, 4, 0, unix.NFPROTO_IPV4},
		{"[2606:4700:d0::a29f:c007]:500", true, 24, 16, 2, unix.NFPROTO_IPV6},
		{"[2606:4700:d0::a29f:c007]:500", false, 8, 16, 0, unix.NFPROTO_IPV6},
	}
	for _, c := range cases {
		ap := netip.MustParseAddrPort(c.ep)
		value := []byte{93, 18, 7}
		ex := rewriteExprs(ap.Addr(), ap.Port(), c.outbound, value)

		cmps := []*expr.Cmp{}
		var loads []*expr.Payload
		var write *expr.Payload
		var imm *expr.Immediate
		for _, e := range ex {
			switch v := e.(type) {
			case *expr.Cmp:
				cmps = append(cmps, v)
			case *expr.Payload:
				if v.OperationType == expr.PayloadWrite {
					write = v
				} else {
					loads = append(loads, v)
				}
			case *expr.Immediate:
				imm = v
			}
		}
		if len(cmps) != 4 || len(loads) != 2 || write == nil || imm == nil {
			t.Fatalf("%s out=%v: unexpected expression shape", c.ep, c.outbound)
		}
		if cmps[0].Data[0] != c.nfproto || cmps[1].Data[0] != unix.IPPROTO_UDP {
			t.Errorf("%s out=%v: wrong protocol match", c.ep, c.outbound)
		}
		if loads[0].Base != expr.PayloadBaseNetworkHeader || loads[0].Offset != c.addrOff || loads[0].Len != c.addrLen ||
			!bytes.Equal(cmps[2].Data, ap.Addr().AsSlice()) {
			t.Errorf("%s out=%v: wrong address match %+v", c.ep, c.outbound, loads[0])
		}
		if loads[1].Base != expr.PayloadBaseTransportHeader || loads[1].Offset != c.portOff ||
			!bytes.Equal(cmps[3].Data, []byte{byte(ap.Port() >> 8), byte(ap.Port())}) {
			t.Errorf("%s out=%v: wrong port match %+v", c.ep, c.outbound, loads[1])
		}
		if write.Base != expr.PayloadBaseTransportHeader || write.Offset != 9 || write.Len != 3 ||
			write.CsumType != expr.CsumTypeInet || write.CsumOffset != 6 || !bytes.Equal(imm.Data, value) {
			t.Errorf("%s out=%v: wrong rewrite %+v", c.ep, c.outbound, write)
		}
	}
}
