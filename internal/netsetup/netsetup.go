// Package netsetup configures the container network namespace: the kernel
// WireGuard interface, uid-based policy routing for the SOCKS server, the
// nftables rules that write WARP's reserved bytes, and resolv.conf.
//
// Routing model:
//
//	prio 90   from <container address>  lookup main   (replies to SOCKS clients)
//	prio 100  uidrange 65532-65532      lookup 51820  (everything hev originates)
//	table 51820: default dev wg0 (per enabled family), unreachable otherwise
//
// warpsocks itself (root) keeps using the main table, so API calls never
// depend on the tunnel.
package netsetup

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const (
	IfName    = "wg0"
	Table     = 51820
	HevUID    = 65532
	prioFrom  = 90
	prioUID   = 100
	keepalive = 25 * time.Second
)

// Params describe the desired tunnel.
type Params struct {
	PrivateKey wgtypes.Key
	PeerKey    wgtypes.Key
	Endpoint   netip.AddrPort
	AddrV4     netip.Addr // invalid = none
	AddrV6     netip.Addr // invalid = none
	EgressV4   bool
	EgressV6   bool
	MTU        int
	Reserved   *[3]byte // nil = do not rewrite
	LocalAddrs []netip.Addr
	DNS        []netip.Addr
}

// Net manages the namespace state.
type Net struct {
	log *slog.Logger
	wg  *wgctrl.Client
	cur Params
}

// New opens the WireGuard control client.
func New(log *slog.Logger) (*Net, error) {
	wg, err := wgctrl.New()
	if err != nil {
		return nil, fmt.Errorf("wgctrl: %w", err)
	}
	return &Net{log: log, wg: wg}, nil
}

// Close releases the control client.
func (n *Net) Close() error { return n.wg.Close() }

// Apply (re)creates the whole configuration from scratch.
func (n *Net) Apply(p Params) error {
	n.Teardown()

	link := &netlink.Wireguard{LinkAttrs: netlink.LinkAttrs{Name: IfName, MTU: p.MTU}}
	if err := netlink.LinkAdd(link); err != nil {
		if errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENODEV) {
			return fmt.Errorf("create %s: kernel WireGuard unavailable (load the wireguard module on the host): %w", IfName, err)
		}
		return fmt.Errorf("create %s: %w", IfName, err)
	}
	l, err := netlink.LinkByName(IfName)
	if err != nil {
		return err
	}

	if err := n.configureWG(p); err != nil {
		return err
	}

	if p.AddrV4.IsValid() {
		if err := addAddr(l, p.AddrV4); err != nil {
			return fmt.Errorf("add %s: %w", p.AddrV4, err)
		}
	}
	if p.AddrV6.IsValid() && p.EgressV6 {
		// New interfaces inherit conf/default; try to enable IPv6 on wg0.
		_ = os.WriteFile("/proc/sys/net/ipv6/conf/"+IfName+"/disable_ipv6", []byte("0"), 0o644)
		if err := addAddr(l, p.AddrV6); err != nil {
			n.log.Warn("cannot add IPv6 address to wg0, IPv6 egress disabled (set sysctl net.ipv6.conf.default.disable_ipv6=0)", "err", err)
			p.EgressV6 = false
		}
	}
	if err := netlink.LinkSetUp(l); err != nil {
		return fmt.Errorf("link up: %w", err)
	}

	if err := setupRoutes(l, p); err != nil {
		return err
	}
	if err := setupRules(p.LocalAddrs); err != nil {
		return err
	}
	if err := n.applyNFT(p); err != nil {
		return err
	}
	if err := writeResolvConf(p.DNS); err != nil {
		n.log.Warn("cannot write /etc/resolv.conf, DNS for SOCKS clients may bypass WARP", "err", err)
	}
	n.cur = p
	return nil
}

// SetEndpoint moves the peer to another endpoint and updates nft rules.
// The peer is replaced rather than updated: kernel WireGuard would keep
// using the current session keys with the new endpoint, which the server
// behind it does not know, so traffic would stall until the next rekey
// (~2 min). Replacing the peer forces an immediate handshake.
func (n *Net) SetEndpoint(ep netip.AddrPort) error {
	p := n.cur
	p.Endpoint = ep
	if err := n.applyNFT(p); err != nil {
		return err
	}
	if err := n.wg.ConfigureDevice(IfName, wgtypes.Config{ReplacePeers: true}); err != nil {
		return fmt.Errorf("reset peer: %w", err)
	}
	if err := n.configureWG(p); err != nil {
		return err
	}
	n.cur = p
	return nil
}

// PeerStats reports the last handshake and byte counters.
type PeerStats struct {
	Endpoint      string
	LastHandshake time.Time
	RxBytes       int64
	TxBytes       int64
}

// Stats reads the peer state from the kernel.
func Stats(wg *wgctrl.Client) (PeerStats, error) {
	d, err := wg.Device(IfName)
	if err != nil {
		return PeerStats{}, err
	}
	if len(d.Peers) == 0 {
		return PeerStats{}, errors.New("wg0 has no peer")
	}
	pe := d.Peers[0]
	s := PeerStats{LastHandshake: pe.LastHandshakeTime, RxBytes: pe.ReceiveBytes, TxBytes: pe.TransmitBytes}
	if pe.Endpoint != nil {
		s.Endpoint = pe.Endpoint.String()
	}
	return s, nil
}

// Stats reads the peer state using the manager's client.
func (n *Net) Stats() (PeerStats, error) { return Stats(n.wg) }

// Teardown removes everything Apply created. Errors are ignored.
func (n *Net) Teardown() {
	deleteNFT()
	deleteRules()
	for _, fam := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		routes, _ := netlink.RouteListFiltered(fam, &netlink.Route{Table: Table}, netlink.RT_FILTER_TABLE)
		for i := range routes {
			_ = netlink.RouteDel(&routes[i])
		}
	}
	if l, err := netlink.LinkByName(IfName); err == nil {
		_ = netlink.LinkDel(l)
	}
}

func (n *Net) configureWG(p Params) error {
	ka := keepalive
	cfg := wgtypes.Config{
		PrivateKey:   &p.PrivateKey,
		ReplacePeers: true,
		Peers: []wgtypes.PeerConfig{{
			PublicKey:                   p.PeerKey,
			Endpoint:                    net.UDPAddrFromAddrPort(p.Endpoint),
			PersistentKeepaliveInterval: &ka,
			ReplaceAllowedIPs:           true,
			AllowedIPs: []net.IPNet{
				{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)},
				{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)},
			},
		}},
	}
	if err := n.wg.ConfigureDevice(IfName, cfg); err != nil {
		return fmt.Errorf("configure %s: %w", IfName, err)
	}
	return nil
}

func addAddr(l netlink.Link, a netip.Addr) error {
	return netlink.AddrAdd(l, &netlink.Addr{
		IPNet: prefixToIPNet(netip.PrefixFrom(a, a.BitLen())),
		Flags: unix.IFA_F_NODAD,
	})
}

// routeSpec is one default route in the WARP table.
type routeSpec struct {
	Dst         netip.Prefix
	Unreachable bool // family disabled: block instead of falling through to main
}

// routePlan returns exactly one default route per family for the WARP
// table. A disabled family gets an unreachable route; without it lookups
// would fall through to the main table and leak out of eth0.
func routePlan(p Params) []routeSpec {
	return []routeSpec{
		{Dst: netip.MustParsePrefix("0.0.0.0/0"), Unreachable: !p.EgressV4 || !p.AddrV4.IsValid()},
		{Dst: netip.MustParsePrefix("::/0"), Unreachable: !p.EgressV6 || !p.AddrV6.IsValid()},
	}
}

// ruleSpec is one policy routing rule.
type ruleSpec struct {
	Priority int
	Family   int          // 4 or 6
	Src      netip.Prefix // invalid = any
	UID      bool         // match the hev uid
	Table    int
}

// rulePlan returns the policy rules. The "from <local address>" rules must
// sort before the uid rule so that replies to SOCKS clients leave through
// eth0 instead of being captured by the tunnel.
func rulePlan(local []netip.Addr) []ruleSpec {
	var out []ruleSpec
	for _, a := range local {
		fam := 4
		if a.Is6() {
			fam = 6
		}
		out = append(out, ruleSpec{Priority: prioFrom, Family: fam, Src: netip.PrefixFrom(a, a.BitLen()), Table: unix.RT_TABLE_MAIN})
	}
	for _, fam := range []int{4, 6} {
		out = append(out, ruleSpec{Priority: prioUID, Family: fam, UID: true, Table: Table})
	}
	return out
}

func setupRoutes(l netlink.Link, p Params) error {
	for _, rs := range routePlan(p) {
		r := &netlink.Route{Dst: prefixToIPNet(rs.Dst), Table: Table}
		if rs.Unreachable {
			r.Type = unix.RTN_UNREACHABLE
		} else {
			r.LinkIndex = l.Attrs().Index
			r.Scope = netlink.SCOPE_LINK
		}
		if err := netlink.RouteReplace(r); err != nil {
			return fmt.Errorf("route %s table %d: %w", rs.Dst, Table, err)
		}
	}
	return nil
}

func setupRules(local []netip.Addr) error {
	for _, rs := range rulePlan(local) {
		r := netlink.NewRule()
		r.Priority = rs.Priority
		r.Table = rs.Table
		r.Family = netlink.FAMILY_V4
		if rs.Family == 6 {
			r.Family = netlink.FAMILY_V6
		}
		if rs.Src.IsValid() {
			r.Src = prefixToIPNet(rs.Src)
		}
		if rs.UID {
			r.UIDRange = netlink.NewRuleUIDRange(HevUID, HevUID)
		}
		if err := netlink.RuleAdd(r); err != nil {
			if rs.Family == 6 && ipv6Disabled() {
				continue
			}
			return fmt.Errorf("rule %+v: %w", rs, err)
		}
	}
	return nil
}

func prefixToIPNet(p netip.Prefix) *net.IPNet {
	return &net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}
}

func deleteRules() {
	for _, fam := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		rules, err := netlink.RuleList(fam)
		if err != nil {
			continue
		}
		for i := range rules {
			r := rules[i]
			if r.Table == Table || (r.Priority == prioFrom && r.Table == unix.RT_TABLE_MAIN && r.Src != nil) {
				_ = netlink.RuleDel(&r)
			}
		}
	}
}

// LocalAddrs returns the container's own global addresses (eth0 etc.),
// excluding loopback, link-local and wg0.
func LocalAddrs() ([]netip.Addr, error) {
	links, err := netlink.LinkList()
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, l := range links {
		name := l.Attrs().Name
		if name == "lo" || name == IfName {
			continue
		}
		addrs, err := netlink.AddrList(l, netlink.FAMILY_ALL)
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ip, ok := netip.AddrFromSlice(a.IP)
			if !ok {
				continue
			}
			ip = ip.Unmap()
			if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
				continue
			}
			out = append(out, ip)
		}
	}
	return out, nil
}

// HasDefaultRoute reports whether the main table has a default route for
// the family (4 or 6), i.e. whether the outer tunnel can use it.
func HasDefaultRoute(family int) bool {
	fam := netlink.FAMILY_V4
	if family == 6 {
		fam = netlink.FAMILY_V6
	}
	routes, err := netlink.RouteListFiltered(fam, &netlink.Route{Table: unix.RT_TABLE_MAIN}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return false
	}
	for _, r := range routes {
		if r.Dst == nil {
			return true
		}
		if ones, _ := r.Dst.Mask.Size(); ones == 0 {
			return true
		}
	}
	return false
}

// IPv6Available reports whether IPv6 is enabled in the namespace.
func IPv6Available() bool { return !ipv6Disabled() }

func ipv6Disabled() bool {
	b, err := os.ReadFile("/proc/sys/net/ipv6/conf/all/disable_ipv6")
	if err != nil {
		return true
	}
	return strings.TrimSpace(string(b)) == "1"
}

func writeResolvConf(dns []netip.Addr) error {
	if len(dns) == 0 {
		return nil
	}
	var b strings.Builder
	b.WriteString("# written by warpsocks: queries from the SOCKS server go through WARP\n")
	for _, a := range dns {
		fmt.Fprintf(&b, "nameserver %s\n", a)
	}
	b.WriteString("options timeout:2 attempts:2\n")
	// /etc/resolv.conf is a bind mount: truncate in place, don't rename.
	f, err := os.OpenFile("/etc/resolv.conf", os.O_WRONLY|os.O_TRUNC|os.O_CREATE, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(b.String()); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
