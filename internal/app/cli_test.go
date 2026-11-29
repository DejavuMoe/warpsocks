package app

import (
	"strings"
	"testing"

	"github.com/DejavuMoe/warpsocks/internal/config"
	"github.com/DejavuMoe/warpsocks/internal/hev"
)

// diag prints the hev config; the password must never be part of it.
func TestMaskPasswords(t *testing.T) {
	conf := hev.Render(&config.Config{SocksPort: 1080, UDPPortCount: 1, SocksUser: "password: user", SocksPass: "s3cr3t: 'x'"},
		hev.Options{DomainType: "ipv4"})
	out := string(maskPasswords([]byte(conf)))
	if strings.Contains(out, "s3cr3t") {
		t.Fatalf("password not masked:\n%s", out)
	}
	for _, want := range []string{"  password: '***'\n", "  username: 'password: user'\n", "  log-file: stderr\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Count(out, "\n") != strings.Count(conf, "\n") {
		t.Errorf("line count changed:\n%s", out)
	}
}
