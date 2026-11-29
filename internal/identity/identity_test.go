package identity

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/DejavuMoe/warpsocks/internal/cfapi"
)

func TestStoreRoundTrip(t *testing.T) {
	s := NewStore(t.TempDir())
	if id, err := s.Load(); err != nil || id != nil {
		t.Fatalf("empty store: id=%v err=%v", id, err)
	}
	want := &Identity{Version: 1, Source: "consumer", DeviceID: "d", Token: "t", PrivateKey: "k",
		CreatedAt: time.Unix(1, 0).UTC()}
	want.Config.ClientID = "XRIH"
	if err := s.Save(want); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(s.Path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v, want 0600 (contains the private key)", fi.Mode().Perm())
	}
	got, err := s.Load()
	if err != nil || got.DeviceID != "d" || got.Config.ClientID != "XRIH" || !got.CreatedAt.Equal(want.CreatedAt) {
		t.Fatalf("got %+v err %v", got, err)
	}
	if entries, _ := os.ReadDir(filepath.Dir(s.Path)); len(entries) != 1 {
		t.Fatalf("temporary file left behind: %v", entries)
	}
}

// Regression: the identity must end up 0600 whatever was there before,
// including a leftover temporary file with a wider mode.
func TestStoreSaveTightensMode(t *testing.T) {
	s := NewStore(t.TempDir())
	for _, p := range []string{s.Path, s.Path + ".tmp"} {
		if err := os.WriteFile(p, []byte("{}"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Save(&Identity{DeviceID: "d"}); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(s.Path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v, want 0600", fi.Mode().Perm())
	}
}

func TestStoreBackupAndRemove(t *testing.T) {
	dir := t.TempDir()
	s := NewStore(dir)
	if err := s.Save(&Identity{DeviceID: "old"}); err != nil {
		t.Fatal(err)
	}
	bak, err := s.Backup()
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(bak) != dir {
		t.Fatalf("backup outside data dir: %s", bak)
	}
	if id, _ := s.Load(); id != nil {
		t.Fatal("identity still present after backup")
	}
	if err := s.Remove(); err != nil {
		t.Fatalf("removing a missing identity must succeed: %v", err)
	}
}

func TestStoreRejectsCorruptFile(t *testing.T) {
	s := NewStore(t.TempDir())
	if err := os.WriteFile(s.Path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(); err == nil {
		t.Fatal("corrupt identity accepted")
	}
}

func TestConfigEqual(t *testing.T) {
	var a, b cfapi.Config
	a.ClientID, b.ClientID = "x", "x"
	a.Peers = []cfapi.Peer{{PublicKey: "k"}}
	b.Peers = []cfapi.Peer{{PublicKey: "k"}}
	if !configEqual(a, b) {
		t.Fatal("equal configs reported different")
	}
	b.Interface.Addresses.V6 = "2606:4700::1"
	if configEqual(a, b) {
		t.Fatal("changed IPv6 address not detected (refresh would miss it)")
	}
}
