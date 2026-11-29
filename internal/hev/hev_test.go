package hev

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/quick"

	"github.com/DejavuMoe/warpsocks/internal/config"
)

func TestRender(t *testing.T) {
	c := &config.Config{SocksPort: 1080, UDPPortCount: 32, SocksUser: "u", SocksPass: "it's", Workers: 2,
		UDPAddr: netip.MustParseAddr("100.64.1.2")}
	out := Render(c, Options{ListenV6: true, UDPListen: netip.MustParseAddr("172.18.0.2"), DomainType: "unspec"})
	for _, want := range []string{
		"  workers: 2\n",
		"  port: 1080\n",
		"  listen-address: '::'\n",
		"  udp-port: '1080-1111'\n",
		"  udp-listen-address: '172.18.0.2'\n",
		"  udp-public-address-v4: '100.64.1.2'\n",
		"  domain-address-type: unspec\n",
		"  username: 'u'\n",
		"  password: 'it''s'\n",
		"  log-file: stderr\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestRenderNoAuthDefaults(t *testing.T) {
	c := &config.Config{SocksPort: 1080, UDPPortCount: 1}
	out := Render(c, Options{DomainType: "ipv4"})
	if strings.Contains(out, "auth:") {
		t.Error("auth section rendered without credentials")
	}
	for _, want := range []string{"udp-port: '1080'\n", "listen-address: '0.0.0.0'\n", "udp-public-address-v4: '0.0.0.0'\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

// Property: q produces a YAML single-quoted scalar that decodes back to the
// input (credentials may contain quotes, colons, '#', spaces...).
func TestQuoteProperty(t *testing.T) {
	f := func(s string) bool {
		if strings.ContainsAny(s, "\n\r") {
			return true // not representable in a single line; never produced by config
		}
		out := q(s)
		if len(out) < 2 || out[0] != '\'' || out[len(out)-1] != '\'' {
			return false
		}
		inner := out[1 : len(out)-1]
		if strings.Contains(strings.ReplaceAll(inner, "''", ""), "'") {
			return false // a lone quote would terminate the scalar
		}
		return strings.ReplaceAll(inner, "''", "'") == s
	}
	if err := quick.Check(f, nil); err != nil {
		t.Fatal(err)
	}
}

// Property: the UDP port range in the config matches SOCKS_PORT and count.
func TestRenderUDPRangeProperty(t *testing.T) {
	f := func(port uint16, count uint8) bool {
		p := int(port%60000) + 1
		n := int(count%64) + 1
		c := &config.Config{SocksPort: p, UDPPortCount: n}
		out := Render(c, Options{DomainType: "unspec"})
		want := fmt.Sprintf("udp-port: '%d-%d'", p, p+n-1)
		if n == 1 {
			want = fmt.Sprintf("udp-port: '%d'", p)
		}
		return strings.Contains(out, want) && strings.Contains(out, fmt.Sprintf("port: %d\n", p))
	}
	if err := quick.Check(f, nil); err != nil {
		t.Fatal(err)
	}
}

// Regression: a config left by a previous start is 0400; rewriting it must
// not depend on bypassing file permissions, and the mode must stay 0400.
func TestWriteConfigReplacesReadOnlyFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "run", "hev.yml")
	for _, content := range []string{"first", "second"} {
		if err := WriteConfig(path, content, os.Getuid(), os.Getgid()); err != nil {
			t.Fatalf("write %q: %v", content, err)
		}
		b, err := os.ReadFile(path)
		if err != nil || string(b) != content {
			t.Fatalf("content = %q, %v; want %q", b, err, content)
		}
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o400 {
			t.Fatalf("mode = %v, want 0400 (contains the SOCKS password)", fi.Mode().Perm())
		}
	}
}

// hev serves untrusted clients; it must not inherit our secrets.
func TestChildEnvDropsSecrets(t *testing.T) {
	t.Setenv("ZT_CLIENT_SECRET", "s3cret")
	t.Setenv("SOCKS_PASS", "hunter2")
	t.Setenv("TZ", "Asia/Tokyo")
	env := childEnv()
	if env == nil {
		t.Fatal("nil environment would make exec inherit ours")
	}
	if !slices.Equal(env, []string{"TZ=Asia/Tokyo"}) {
		t.Fatalf("env = %q, want only TZ", env)
	}
}
