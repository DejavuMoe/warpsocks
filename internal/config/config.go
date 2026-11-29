// Package config parses warpsocks settings from environment variables.
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	ModeConsumer  = "consumer"
	ModeZeroTrust = "zerotrust"

	EgressAuto = "auto"
	EgressIPv4 = "ipv4"
	EgressIPv6 = "ipv6"
)

// Config holds every runtime setting.
type Config struct {
	Mode    string
	License string

	ZTTeam         string
	ZTClientID     string
	ZTClientSecret string
	ZTJWT          string

	Egress   string
	Endpoint string // auto | v4 | v6 | ip:port
	MTU      int
	Reserved bool
	DNS      []netip.Addr

	SocksPort    int
	UDPPortCount int
	UDPAddr      netip.Addr // UDP ASSOCIATE BND.ADDR; invalid = unspecified
	SocksUser    string
	SocksPass    string
	Workers      int

	DataDir  string
	HevBin   string
	LogLevel slog.Level
}

// Load reads the configuration from the environment.
func Load() (*Config, error) {
	c := &Config{
		Mode:         strings.ToLower(env("WARP_MODE", ModeConsumer)),
		License:      env("WARP_LICENSE", ""),
		ZTTeam:       env("ZT_TEAM", ""),
		Egress:       strings.ToLower(env("WARP_EGRESS", EgressAuto)),
		Endpoint:     strings.ToLower(env("WARP_ENDPOINT", "auto")),
		DataDir:      env("DATA_DIR", "/data"),
		HevBin:       env("HEV_BIN", "/usr/local/bin/hev-socks5-server"),
		Reserved:     true,
		MTU:          1280,
		SocksPort:    1080,
		UDPPortCount: 32,
	}
	var errs []error
	var err error

	if c.ZTClientID, err = secret("ZT_CLIENT_ID"); err != nil {
		errs = append(errs, err)
	}
	if c.ZTClientSecret, err = secret("ZT_CLIENT_SECRET"); err != nil {
		errs = append(errs, err)
	}
	if c.ZTJWT, err = secret("ZT_JWT"); err != nil {
		errs = append(errs, err)
	}
	if c.SocksUser, err = secret("SOCKS_USER"); err != nil {
		errs = append(errs, err)
	}
	if c.SocksPass, err = secret("SOCKS_PASS"); err != nil {
		errs = append(errs, err)
	}

	switch c.Mode {
	case ModeConsumer:
	case ModeZeroTrust:
		c.ZTTeam = strings.TrimSuffix(strings.TrimSpace(c.ZTTeam), ".cloudflareaccess.com")
		switch {
		case c.ZTTeam == "":
			errs = append(errs, errors.New("ZT_TEAM is required when WARP_MODE=zerotrust"))
		case !validTeam(c.ZTTeam):
			// The service token is sent to https://<team>.cloudflareaccess.com.
			errs = append(errs, fmt.Errorf("ZT_TEAM must be the team name only (letters, digits, '-', '_' or '.'), got %q", c.ZTTeam))
		}
		if c.ZTJWT == "" && (c.ZTClientID == "" || c.ZTClientSecret == "") {
			errs = append(errs, errors.New("zerotrust needs ZT_CLIENT_ID and ZT_CLIENT_SECRET (or a one-off ZT_JWT)"))
		}
	default:
		errs = append(errs, fmt.Errorf("WARP_MODE must be %q or %q, got %q", ModeConsumer, ModeZeroTrust, c.Mode))
	}

	switch c.Egress {
	case EgressAuto, EgressIPv4, EgressIPv6:
	default:
		errs = append(errs, fmt.Errorf("WARP_EGRESS must be auto, ipv4 or ipv6, got %q", c.Egress))
	}

	switch c.Endpoint {
	case "auto", "v4", "v6":
	default:
		if _, err := netip.ParseAddrPort(c.Endpoint); err != nil {
			errs = append(errs, fmt.Errorf("WARP_ENDPOINT must be auto, v4, v6 or IP:port: %w", err))
		}
	}

	if c.MTU, err = intEnv("WARP_MTU", c.MTU, 1280, 1500); err != nil {
		errs = append(errs, err)
	}
	if c.SocksPort, err = intEnv("SOCKS_PORT", c.SocksPort, 1, 65535); err != nil {
		errs = append(errs, err)
	}
	if c.UDPPortCount, err = intEnv("UDP_PORT_COUNT", c.UDPPortCount, 1, 1024); err != nil {
		errs = append(errs, err)
	}
	if c.SocksPort+c.UDPPortCount-1 > 65535 {
		errs = append(errs, errors.New("SOCKS_PORT + UDP_PORT_COUNT exceeds 65535"))
	}
	if c.Workers, err = intEnv("SOCKS_WORKERS", 0, 0, 64); err != nil {
		errs = append(errs, err)
	}

	switch v := strings.ToLower(env("WARP_RESERVED", "on")); v {
	case "on", "true", "1", "yes":
		c.Reserved = true
	case "off", "false", "0", "no":
		c.Reserved = false
	default:
		errs = append(errs, fmt.Errorf("WARP_RESERVED must be on or off, got %q", v))
	}

	if v := env("WARP_DNS", ""); v != "" {
		for _, s := range strings.Split(v, ",") {
			a, err := parseAddr(strings.TrimSpace(s))
			if err != nil {
				errs = append(errs, fmt.Errorf("WARP_DNS: %w", err))
				continue
			}
			c.DNS = append(c.DNS, a)
		}
	}

	if v := env("SOCKS_UDP_ADDR", ""); v != "" {
		a, err := parseAddr(v)
		if err != nil {
			errs = append(errs, fmt.Errorf("SOCKS_UDP_ADDR: %w", err))
		} else if !a.IsUnspecified() {
			c.UDPAddr = a.Unmap()
		}
	}

	if (c.SocksUser == "") != (c.SocksPass == "") {
		errs = append(errs, errors.New("SOCKS_USER and SOCKS_PASS must be set together"))
	}
	if !validCredential(c.SocksUser) || !validCredential(c.SocksPass) {
		errs = append(errs, errors.New("SOCKS_USER and SOCKS_PASS must be at most 255 bytes of UTF-8 without control characters"))
	}

	switch strings.ToLower(env("LOG_LEVEL", "info")) {
	case "debug":
		c.LogLevel = slog.LevelDebug
	case "info":
		c.LogLevel = slog.LevelInfo
	case "warn", "warning":
		c.LogLevel = slog.LevelWarn
	case "error":
		c.LogLevel = slog.LevelError
	default:
		errs = append(errs, errors.New("LOG_LEVEL must be debug, info, warn or error"))
	}

	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return c, nil
}

// AuthEnabled reports whether SOCKS5 username/password auth is configured.
func (c *Config) AuthEnabled() bool { return c.SocksUser != "" }

// Source identifies which kind of registration an identity belongs to.
func (c *Config) Source() string {
	if c.Mode == ModeZeroTrust {
		return ModeZeroTrust + ":" + strings.ToLower(c.ZTTeam)
	}
	return ModeConsumer
}

// UDPPortRange returns the first and last UDP relay port.
func (c *Config) UDPPortRange() (int, int) {
	return c.SocksPort, c.SocksPort + c.UDPPortCount - 1
}

func env(key, def string) string {
	if v, ok := os.LookupEnv(key); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return def
}

// secret reads KEY or the file named by KEY_FILE (Docker secrets).
func secret(key string) (string, error) {
	if v := env(key, ""); v != "" {
		return v, nil
	}
	path := env(key+"_FILE", "")
	if path == "" {
		return "", nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("%s_FILE: %w", key, err)
	}
	return strings.TrimSpace(string(b)), nil
}

func intEnv(key string, def, lo, hi int) (int, error) {
	v := env(key, "")
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < lo || n > hi {
		return 0, fmt.Errorf("%s must be an integer in [%d, %d], got %q", key, lo, hi, v)
	}
	return n, nil
}

// parseAddr parses a plain IP address. Zones are rejected: netip accepts
// any text after '%', and the address is copied into resolv.conf and the
// hev config.
func parseAddr(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(s)
	if err == nil && a.Zone() != "" {
		err = fmt.Errorf("%q: zones are not supported", s)
	}
	return a, err
}

// validTeam reports whether s can only name a host below
// cloudflareaccess.com when used as its subdomain.
func validTeam(s string) bool {
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
		default:
			return false
		}
	}
	return s != ""
}

// validCredential reports whether s works as a SOCKS5 username or password:
// RFC 1929 carries at most 255 bytes, and hev reads it from a YAML scalar,
// which cannot hold control characters or invalid UTF-8.
func validCredential(s string) bool {
	if len(s) > 255 || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if (r < 0x20 && r != '\t') || r == 0x7f {
			return false
		}
	}
	return true
}
