package config

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"testing/quick"
)

func TestDefaults(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.Mode != ModeConsumer || c.Egress != EgressAuto || c.SocksPort != 1080 || c.UDPPortCount != 32 || !c.Reserved {
		t.Fatalf("unexpected defaults: %+v", c)
	}
	if b, e := c.UDPPortRange(); b != 1080 || e != 1111 {
		t.Fatalf("udp range %d-%d", b, e)
	}
}

func TestZeroTrustNeedsCredentials(t *testing.T) {
	t.Setenv("WARP_MODE", "zerotrust")
	t.Setenv("ZT_TEAM", "myteam.cloudflareaccess.com")
	if _, err := Load(); err == nil {
		t.Fatal("expected error without credentials")
	}
	t.Setenv("ZT_CLIENT_ID", "id.access")
	t.Setenv("ZT_CLIENT_SECRET", "s")
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.ZTTeam != "myteam" || c.Source() != "zerotrust:myteam" {
		t.Fatalf("team %q source %q", c.ZTTeam, c.Source())
	}
}

func TestValidation(t *testing.T) {
	for k, v := range map[string]string{
		"WARP_EGRESS":    "both",
		"WARP_ENDPOINT":  "nonsense",
		"SOCKS_PORT":     "70000",
		"SOCKS_UDP_ADDR": "not-an-ip",
		"WARP_RESERVED":  "maybe",
	} {
		t.Run(k, func(t *testing.T) {
			t.Setenv(k, v)
			if _, err := Load(); err == nil {
				t.Fatalf("%s=%s accepted", k, v)
			}
		})
	}
	t.Run("user without pass", func(t *testing.T) {
		t.Setenv("SOCKS_USER", "u")
		if _, err := Load(); err == nil {
			t.Fatal("accepted")
		}
	})
}

func TestUnspecifiedUDPAddrIgnored(t *testing.T) {
	t.Setenv("SOCKS_UDP_ADDR", "0.0.0.0")
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.UDPAddr.IsValid() {
		t.Fatal("0.0.0.0 should leave UDPAddr unset")
	}
}

// Property: every accepted SOCKS_PORT/UDP_PORT_COUNT pair yields a valid,
// in-range UDP port range starting at the TCP port.
func TestUDPPortRangeProperty(t *testing.T) {
	f := func(port, count uint16) bool {
		t.Setenv("SOCKS_PORT", strconv.Itoa(int(port)))
		t.Setenv("UDP_PORT_COUNT", strconv.Itoa(int(count)))
		c, err := Load()
		if err != nil {
			return true // rejected inputs are fine; accepted ones must be valid
		}
		first, last := c.UDPPortRange()
		return first == c.SocksPort && first >= 1 && last <= 65535 && last-first+1 == c.UDPPortCount
	}
	if err := quick.Check(f, nil); err != nil {
		t.Fatal(err)
	}
}

func TestSecretFromFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(p, []byte("s3cret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SOCKS_USER", "u")
	t.Setenv("SOCKS_PASS_FILE", p)
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.SocksPass != "s3cret" {
		t.Fatalf("pass = %q", c.SocksPass)
	}
}
