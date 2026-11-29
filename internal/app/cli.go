package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"

	"github.com/DejavuMoe/warpsocks/internal/config"
	"github.com/DejavuMoe/warpsocks/internal/health"
	"github.com/DejavuMoe/warpsocks/internal/identity"
	"github.com/DejavuMoe/warpsocks/internal/netsetup"
)

// localProber builds a prober that reaches hev on the container address,
// which is also where the UDP relay listens.
func localProber(cfg *config.Config) (*health.Prober, error) {
	addrs, err := netsetup.LocalAddrs()
	if err != nil {
		return nil, err
	}
	host := pickUDPListen(addrs)
	if !host.IsValid() {
		host = netip.MustParseAddr("127.0.0.1")
	}
	return &health.Prober{
		Addr: net.JoinHostPort(host.String(), strconv.Itoa(cfg.SocksPort)),
		User: cfg.SocksUser,
		Pass: cfg.SocksPass,
	}, nil
}

// Healthcheck verifies the handshake, TCP egress and UDP relay.
func Healthcheck(ctx context.Context, cfg *config.Config, w io.Writer) error {
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()

	wg, err := wgctrl.New()
	if err != nil {
		return err
	}
	defer wg.Close()
	st, err := netsetup.Stats(wg)
	if err != nil {
		return fmt.Errorf("wg0: %w", err)
	}
	if st.LastHandshake.IsZero() || time.Since(st.LastHandshake) > handshakeMaxAge {
		return fmt.Errorf("wg0: no recent handshake (last %v)", st.LastHandshake)
	}

	p, err := localProber(cfg)
	if err != nil {
		return err
	}
	t, err := p.Trace(ctx, "www.cloudflare.com")
	if err != nil {
		return fmt.Errorf("tcp via socks: %w", err)
	}
	if !health.TraceOK(t) {
		return fmt.Errorf("tcp via socks: traffic is not using WARP (warp=%s gateway=%s)", t["warp"], t["gateway"])
	}

	dns := netip.MustParseAddrPort("1.1.1.1:53")
	if cfg.Egress == config.EgressIPv6 {
		dns = netip.MustParseAddrPort("[2606:4700:4700::1111]:53")
	}
	if err := p.UDPDNS(ctx, dns); err != nil {
		return fmt.Errorf("udp via socks: %w", err)
	}
	fmt.Fprintf(w, "ok warp=%s gateway=%s colo=%s\n", t["warp"], t["gateway"], t["colo"])
	return nil
}

// Status prints registration, tunnel and egress information.
func Status(ctx context.Context, cfg *config.Config, w io.Writer) error {
	id, err := identity.NewStore(cfg.DataDir).Load()
	if err != nil {
		return err
	}
	if id == nil {
		fmt.Fprintln(w, "registration: none")
	} else {
		fmt.Fprintf(w, "registration: %s\n  device:       %s\n  account type: %s\n",
			id.Source, id.DeviceID, id.Account.AccountType)
		if id.License != "" {
			fmt.Fprintln(w, "  license:      bound")
		}
		if id.Account.Organization != "" {
			fmt.Fprintf(w, "  organization: %s\n", id.Account.Organization)
		}
		fmt.Fprintf(w, "  tunnel addrs: %s %s\n  registered:   %s\n  refreshed:    %s\n",
			id.Config.Interface.Addresses.V4, id.Config.Interface.Addresses.V6,
			id.CreatedAt.Format(time.RFC3339), id.RefreshedAt.Format(time.RFC3339))
	}

	if wg, err := wgctrl.New(); err == nil {
		if st, err := netsetup.Stats(wg); err == nil {
			ago := "never"
			if !st.LastHandshake.IsZero() {
				ago = time.Since(st.LastHandshake).Round(time.Second).String() + " ago"
			}
			fmt.Fprintf(w, "tunnel:\n  endpoint:  %s\n  handshake: %s\n  rx/tx:     %s / %s\n",
				st.Endpoint, ago, human(st.RxBytes), human(st.TxBytes))
		} else {
			fmt.Fprintf(w, "tunnel: %v\n", err)
		}
		wg.Close()
	}

	p, err := localProber(cfg)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	fmt.Fprintln(w, "egress:")
	for _, target := range []struct{ name, host string }{
		{"ipv4", "1.1.1.1"},
		{"ipv6", "[2606:4700:4700::1111]"},
	} {
		t, err := p.Trace(ctx, target.host)
		if err != nil {
			fmt.Fprintf(w, "  %s: unavailable (%v)\n", target.name, shortErr(err))
			continue
		}
		fmt.Fprintf(w, "  %s: %s warp=%s gateway=%s colo=%s loc=%s\n",
			target.name, t["ip"], t["warp"], t["gateway"], t["colo"], t["loc"])
	}
	return nil
}

// maskPasswords hides the value of every "password:" line of a hev config.
func maskPasswords(conf []byte) []byte {
	out := make([]byte, 0, len(conf))
	for line := range bytes.Lines(conf) {
		if indent, _, ok := bytes.Cut(line, []byte("password:")); ok && len(bytes.TrimSpace(indent)) == 0 {
			out = append(append(out, indent...), "password: '***'\n"...)
			continue
		}
		out = append(out, line...)
	}
	return out
}

// Diag dumps the namespace state for troubleshooting (no shell in image).
func Diag(w io.Writer) error {
	fmt.Fprintln(w, "== links")
	if links, err := netlink.LinkList(); err == nil {
		for _, l := range links {
			a := l.Attrs()
			fmt.Fprintf(w, "%s type=%s mtu=%d state=%s\n", a.Name, l.Type(), a.MTU, a.OperState)
			addrs, _ := netlink.AddrList(l, netlink.FAMILY_ALL)
			for _, ad := range addrs {
				fmt.Fprintf(w, "    %s\n", ad.IPNet)
			}
		}
	}
	for _, fam := range []struct {
		name string
		f    int
	}{{"v4", netlink.FAMILY_V4}, {"v6", netlink.FAMILY_V6}} {
		fmt.Fprintf(w, "== rules %s\n", fam.name)
		rules, _ := netlink.RuleList(fam.f)
		for _, r := range rules {
			extra := ""
			if r.Src != nil {
				extra += " from " + r.Src.String()
			}
			if r.UIDRange != nil {
				extra += fmt.Sprintf(" uidrange %d-%d", r.UIDRange.Start, r.UIDRange.End)
			}
			fmt.Fprintf(w, "%d:%s lookup %d\n", r.Priority, extra, r.Table)
		}
		fmt.Fprintf(w, "== routes %s (main + %d)\n", fam.name, netsetup.Table)
		for _, table := range []int{254, netsetup.Table} {
			routes, _ := netlink.RouteListFiltered(fam.f, &netlink.Route{Table: table}, netlink.RT_FILTER_TABLE)
			for _, r := range routes {
				if r.Dst != nil && r.Dst.IP.IsLinkLocalUnicast() {
					continue
				}
				kind := ""
				if r.Type == unix.RTN_UNREACHABLE {
					kind = " unreachable"
				}
				fmt.Fprintf(w, "table=%d%s dst=%v dev=%d gw=%v\n", r.Table, kind, r.Dst, r.LinkIndex, r.Gw)
			}
		}
	}
	fmt.Fprintln(w, "== nftables (inet warpsocks)")
	if rules, err := netsetup.NFTRules(); err != nil {
		fmt.Fprintf(w, "error: %v\n", err)
	} else {
		for ch, n := range rules {
			fmt.Fprintf(w, "chain %s: %d rules\n", ch, n)
		}
	}
	fmt.Fprintln(w, "== wireguard")
	if wg, err := wgctrl.New(); err == nil {
		if st, err := netsetup.Stats(wg); err == nil {
			fmt.Fprintf(w, "endpoint=%s handshake=%s rx=%d tx=%d\n", st.Endpoint, st.LastHandshake.Format(time.RFC3339), st.RxBytes, st.TxBytes)
		} else {
			fmt.Fprintf(w, "error: %v\n", err)
		}
		wg.Close()
	}
	fmt.Fprintln(w, "== /etc/resolv.conf")
	if b, err := os.ReadFile("/etc/resolv.conf"); err == nil {
		_, _ = w.Write(b)
	}
	fmt.Fprintf(w, "== %s\n", hevConfigPath)
	if b, err := os.ReadFile(hevConfigPath); err == nil {
		_, _ = w.Write(maskPasswords(b))
	} else {
		fmt.Fprintf(w, "error: %v\n", err)
	}
	return nil
}

func human(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

func shortErr(err error) string {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timeout"
	}
	s := err.Error()
	if len(s) > 120 {
		s = s[:120] + "..."
	}
	return s
}
