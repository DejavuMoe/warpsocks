package app

import (
	"fmt"
	"net/netip"

	"github.com/DejavuMoe/warpsocks/internal/cfapi"
	"github.com/DejavuMoe/warpsocks/internal/netsetup"
)

// endpointCandidates lists the endpoints to try, in order: every port of
// the registration, each with the usable address families (v4 first).
// mode is WARP_ENDPOINT: auto, v4, v6 or a fixed IP:port.
func endpointCandidates(ep cfapi.Endpoint, mode string, hostV4, hostV6 bool) ([]netip.AddrPort, error) {
	if ap, err := netip.ParseAddrPort(mode); err == nil {
		return []netip.AddrPort{ap}, nil
	}
	var families []int
	switch mode {
	case "v4":
		families = []int{4}
	case "v6":
		families = []int{6}
	default:
		if hostV4 {
			families = append(families, 4)
		}
		if hostV6 {
			families = append(families, 6)
		}
		if len(families) == 0 {
			families = []int{4}
		}
	}
	var out []netip.AddrPort
	for _, port := range ep.PortList() {
		for _, f := range families {
			if addr, err := ep.Addr(f); err == nil {
				out = append(out, netip.AddrPortFrom(addr, uint16(port)))
			}
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no usable endpoint for WARP_ENDPOINT=%s", mode)
	}
	return out, nil
}

// defaultDNS returns Cloudflare resolvers for the enabled egress families.
func defaultDNS(v4, v6 bool) []netip.Addr {
	var out []netip.Addr
	if v4 {
		out = append(out, netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("1.0.0.1"))
	}
	if v6 {
		out = append(out, netip.MustParseAddr("2606:4700:4700::1111"), netip.MustParseAddr("2606:4700:4700::1001"))
	}
	return out
}

// pickUDPListen chooses the container address the UDP relay binds to,
// preferring IPv4 (Docker publishes ports to the container's IPv4).
func pickUDPListen(local []netip.Addr) netip.Addr {
	for _, a := range local {
		if a.Is4() {
			return a
		}
	}
	if len(local) > 0 {
		return local[0]
	}
	return netip.Addr{}
}

// domainType maps the egress families to hev's domain-address-type.
func domainType(p netsetup.Params) string {
	switch {
	case p.EgressV4 && p.EgressV6:
		return "unspec"
	case p.EgressV6:
		return "ipv6"
	default:
		return "ipv4"
	}
}
