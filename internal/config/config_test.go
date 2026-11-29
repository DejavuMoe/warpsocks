package config

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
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
		"WARP_DNS":       "1.1.1.1,fe80::1%eth0\nnameserver 192.0.2.1",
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

// The service token is sent to https://<ZT_TEAM>.cloudflareaccess.com, so
// the team must not be able to name another host.
func TestZeroTrustTeamMustBeAName(t *testing.T) {
	t.Setenv("WARP_MODE", "zerotrust")
	t.Setenv("ZT_CLIENT_ID", "id.access")
	t.Setenv("ZT_CLIENT_SECRET", "s")
	for _, team := range []string{"evil.example/", "https://myteam", "user@evil.example", "my team", "evil.example#"} {
		t.Setenv("ZT_TEAM", team)
		if _, err := Load(); err == nil {
			t.Errorf("ZT_TEAM=%q accepted", team)
		}
	}
	t.Setenv("ZT_TEAM", "My-Team_1")
	if _, err := Load(); err != nil {
		t.Errorf("valid team rejected: %v", err)
	}
}

// Credentials hev or a SOCKS5 client cannot represent are rejected up
// front, without echoing them.
func TestSocksCredentialValidation(t *testing.T) {
	for name, pass := range map[string]string{
		"too long":     strings.Repeat("p", 256),
		"newline":      "a\nb",
		"control char": "a\x01b",
		"invalid utf8": "a\xffb",
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("SOCKS_USER", "u")
			t.Setenv("SOCKS_PASS", pass)
			_, err := Load()
			if err == nil {
				t.Fatal("accepted")
			}
			if strings.Contains(err.Error(), pass) {
				t.Fatal("error message contains the password")
			}
		})
	}
	t.Setenv("SOCKS_USER", "üser")
	t.Setenv("SOCKS_PASS", strings.Repeat("p", 255))
	if _, err := Load(); err != nil {
		t.Fatalf("valid credentials rejected: %v", err)
	}
}
