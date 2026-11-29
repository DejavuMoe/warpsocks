// Package app wires configuration, registration, networking, the SOCKS
// server and the watchdog together.
package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/DejavuMoe/warpsocks/internal/cfapi"
	"github.com/DejavuMoe/warpsocks/internal/config"
	"github.com/DejavuMoe/warpsocks/internal/hev"
	"github.com/DejavuMoe/warpsocks/internal/identity"
	"github.com/DejavuMoe/warpsocks/internal/netsetup"
)

const (
	hevConfigPath   = "/run/warpsocks/hev.yml"
	refreshInterval = 6 * time.Hour
)

// App is the running service.
type App struct {
	cfg *config.Config
	log *slog.Logger
	mgr *identity.Manager
	net *netsetup.Net

	id        *identity.Identity
	endpoints []netip.AddrPort
	epIndex   int
	appliedAt time.Time
}

// NewManager builds the identity manager shared by all subcommands.
func NewManager(cfg *config.Config, log *slog.Logger) *identity.Manager {
	return &identity.Manager{Cfg: cfg, Store: identity.NewStore(cfg.DataDir), API: cfapi.New(), Log: log}
}

// Run starts the service and blocks until ctx is cancelled or a fatal
// error occurs.
func Run(ctx context.Context, cfg *config.Config, log *slog.Logger) error {
	a := &App{cfg: cfg, log: log, mgr: NewManager(cfg, log)}

	if !cfg.AuthEnabled() {
		log.Warn("SOCKS5 authentication is disabled: anyone who can reach the published port can use this proxy; " +
			"keep the port mapped to 127.0.0.1 or a trusted address, or set SOCKS_USER/SOCKS_PASS")
	}

	id, err := a.ensureIdentity(ctx)
	if err != nil {
		return err
	}
	a.id = id

	n, err := netsetup.New(log)
	if err != nil {
		return err
	}
	defer n.Close()
	a.net = n
	defer n.Teardown()

	p, err := a.params()
	if err != nil {
		return err
	}
	if err := a.apply(p); err != nil {
		return err
	}

	opts := hev.Options{
		ListenV6:   netsetup.IPv6Available(),
		UDPListen:  pickUDPListen(p.LocalAddrs),
		DomainType: domainType(p),
		UID:        netsetup.HevUID,
		GID:        netsetup.HevUID,
	}
	if err := hev.WriteConfig(hevConfigPath, hev.Render(cfg, opts), opts.UID, opts.GID); err != nil {
		return fmt.Errorf("write hev config: %w", err)
	}
	first, last := cfg.UDPPortRange()
	log.Info("SOCKS5 ready", "tcp", cfg.SocksPort, "udp", fmt.Sprintf("%d-%d", first, last),
		"auth", cfg.AuthEnabled(), "egress_v4", p.EgressV4, "egress_v6", p.EgressV6)

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	errc := make(chan error, 2)
	sup := &hev.Supervisor{Bin: cfg.HevBin, Config: hevConfigPath, UID: opts.UID, GID: opts.GID, Log: log}
	go func() { errc <- sup.Run(ctx) }()
	go func() { errc <- a.watch(ctx) }()

	select {
	case <-ctx.Done():
		log.Info("shutting down")
		cancel()
		<-errc
		<-errc
		return nil
	case err := <-errc:
		cancel()
		<-errc
		return err
	}
}

// ensureIdentity retries registration with backoff (rate limits, network).
func (a *App) ensureIdentity(ctx context.Context) (*identity.Identity, error) {
	backoff := 30 * time.Second
	for {
		id, err := a.mgr.Ensure(ctx)
		if err == nil {
			return id, nil
		}
		if cfapi.IsRateLimited(err) {
			backoff = max(backoff, 10*time.Minute)
		}
		a.log.Error("registration failed, retrying", "err", err, "in", backoff)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, 30*time.Minute)
	}
}

// params derives the network parameters from config and identity.
func (a *App) params() (netsetup.Params, error) {
	cfg, id := a.cfg, a.id
	var p netsetup.Params
	var err error
	if p.PrivateKey, err = id.Key(); err != nil {
		return p, fmt.Errorf("private key: %w", err)
	}
	peer := id.Config.Peers[0]
	if p.PeerKey, err = wgtypes.ParseKey(peer.PublicKey); err != nil {
		return p, fmt.Errorf("peer key: %w", err)
	}
	p.AddrV4, _ = id.Config.AddrV4()
	p.AddrV6, _ = id.Config.AddrV6()
	p.MTU = cfg.MTU

	v6ok := netsetup.IPv6Available() && p.AddrV6.IsValid()
	switch cfg.Egress {
	case config.EgressIPv4:
		p.EgressV4 = true
	case config.EgressIPv6:
		if !v6ok {
			return p, errors.New("WARP_EGRESS=ipv6 but IPv6 is disabled in the container (sysctl net.ipv6.conf.all.disable_ipv6=0)")
		}
		p.EgressV6 = true
	default:
		p.EgressV4 = p.AddrV4.IsValid()
		p.EgressV6 = v6ok
		if !v6ok {
			a.log.Warn("IPv6 egress unavailable, using IPv4 only (enable IPv6 sysctls in compose)")
		}
	}

	if cfg.Reserved {
		r, err := id.Config.Reserved()
		switch {
		case err == nil:
			p.Reserved = &r
		case cfg.Mode == config.ModeZeroTrust:
			return p, fmt.Errorf("zero trust registration lacks reserved bytes: %w", err)
		default:
			a.log.Warn("reserved bytes unavailable, sending zeros", "err", err)
		}
	}

	if p.LocalAddrs, err = netsetup.LocalAddrs(); err != nil {
		return p, fmt.Errorf("list local addresses: %w", err)
	}
	p.DNS = cfg.DNS
	if len(p.DNS) == 0 {
		p.DNS = defaultDNS(p.EgressV4, p.EgressV6)
	}

	a.endpoints, err = endpointCandidates(peer.Endpoint, cfg.Endpoint,
		netsetup.HasDefaultRoute(4), netsetup.HasDefaultRoute(6))
	if err != nil {
		return p, err
	}
	if a.epIndex >= len(a.endpoints) {
		a.epIndex = 0
	}
	p.Endpoint = a.endpoints[a.epIndex]
	return p, nil
}

func (a *App) apply(p netsetup.Params) error {
	// Record the time before configuring: the handshake can complete
	// before Apply returns.
	start := time.Now()
	if err := a.net.Apply(p); err != nil {
		return err
	}
	a.appliedAt = start
	a.log.Info("tunnel configured", "endpoint", p.Endpoint, "addr_v4", p.AddrV4, "addr_v6", p.AddrV6,
		"reserved", p.Reserved != nil, "mtu", p.MTU)
	return nil
}

func (a *App) reapply() error {
	p, err := a.params()
	if err != nil {
		return err
	}
	return a.apply(p)
}

// watch monitors the tunnel and repairs it; see monitor and planStep.
// Health means a recent handshake AND a working TCP connect through the
// SOCKS server: a deleted registration can keep handshaking for minutes
// while carrying no data. A non-nil return is fatal.
func (a *App) watch(ctx context.Context) error {
	prober, err := localProber(a.cfg)
	if err != nil {
		return err
	}
	target := "1.1.1.1:443"
	if a.cfg.Egress == config.EgressIPv6 {
		target = "[2606:4700:4700::1111]:443"
	}
	probe := func() error {
		pctx, cancel := context.WithTimeout(ctx, probeTimeout)
		defer cancel()
		return prober.Connect(pctx, target)
	}

	check := time.NewTicker(checkInterval)
	defer check.Stop()
	refresh := time.NewTicker(refreshInterval)
	defer refresh.Stop()

	var m monitor
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-refresh.C:
			if err := a.refresh(ctx, false); err != nil {
				a.log.Error("periodic refresh failed", "err", err)
			}
			continue
		case <-check.C:
		}

		st, err := a.net.Stats()
		if err != nil {
			return fmt.Errorf("read wg0 state: %w", err)
		}
		wasHealthy := m.healthy
		v, reason := m.check(time.Now(), a.appliedAt, st.LastHandshake, probe)
		switch v {
		case verdictWait:
			continue
		case verdictTolerate:
			a.log.Debug("probe failed once, retrying", "err", reason)
			continue
		case verdictHealthy:
			if !wasHealthy {
				a.log.Info("tunnel healthy", "endpoint", st.Endpoint)
			}
			continue
		}
		if wasHealthy {
			a.log.Warn("tunnel unhealthy", "reason", reason, "endpoint", st.Endpoint)
		} else {
			a.log.Info("tunnel not healthy yet", "reason", reason, "endpoint", st.Endpoint)
		}
		s := m.nextStep(len(a.endpoints))
		before := a.appliedAt
		if err := a.repair(ctx, s); err != nil {
			return err
		}
		if s == stepCheckRegistration && a.appliedAt.Equal(before) {
			// The registration is fine and nothing was rebuilt: move on to
			// the next step now instead of waiting for another tick.
			if err := a.repair(ctx, m.nextStep(len(a.endpoints))); err != nil {
				return err
			}
		}
	}
}

// repair runs one recovery step.
func (a *App) repair(ctx context.Context, s step) error {
	switch s {
	case stepCheckRegistration:
		a.log.Info("checking registration")
		if err := a.refresh(ctx, false); err != nil {
			a.log.Error("registration check failed", "err", err)
		}
	case stepRotateEndpoint:
		a.epIndex = (a.epIndex + 1) % len(a.endpoints)
		next := a.endpoints[a.epIndex]
		a.log.Warn("switching endpoint", "endpoint", next)
		start := time.Now()
		if err := a.net.SetEndpoint(next); err != nil {
			return err
		}
		a.appliedAt = start
	case stepRebuild:
		a.log.Warn("all endpoints failed, rebuilding tunnel")
		a.epIndex = 0
		if err := a.refresh(ctx, true); err != nil {
			a.log.Error("rebuild failed", "err", err)
		}
	default:
		return errors.New("tunnel cannot be repaired; exiting so the container restarts")
	}
	return nil
}

// refresh fetches the registration (re-registering if it was deleted) and
// rebuilds the tunnel when the config changed or rebuild is set.
func (a *App) refresh(ctx context.Context, rebuild bool) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	id, changed, err := a.mgr.Refresh(ctx, a.id)
	if err != nil {
		if rebuild {
			return a.reapply()
		}
		return err
	}
	a.id = id
	if changed {
		a.log.Info("registration config changed, reconfiguring tunnel")
		a.epIndex = 0
	}
	if changed || rebuild {
		return a.reapply()
	}
	return nil
}
