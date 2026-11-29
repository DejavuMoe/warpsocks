package identity

import (
	"context"
	"io"
	"log/slog"
	"testing"

	"github.com/DejavuMoe/warpsocks/internal/cfapi/cfapitest"
	"github.com/DejavuMoe/warpsocks/internal/config"
)

func newZTManager(t *testing.T, z *cfapitest.ZeroTrust, withSecret bool) *Manager {
	cfg := &config.Config{Mode: config.ModeZeroTrust, ZTTeam: "team", DataDir: t.TempDir()}
	if withSecret {
		cfg.ZTClientID, cfg.ZTClientSecret = cfapitest.ClientID, cfapitest.Secret
	} else {
		cfg.ZTJWT = cfapitest.JWT()
	}
	return &Manager{Cfg: cfg, Store: NewStore(cfg.DataDir), API: z.Client(), Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

func TestEnsureRegistersOnceAndPersists(t *testing.T) {
	z := cfapitest.NewZeroTrust(t)
	m := newZTManager(t, z, true)
	ctx := context.Background()

	id, err := m.Ensure(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if id.Source != "zerotrust:team" || id.AccountID != cfapitest.AccountID {
		t.Fatalf("identity %+v", id)
	}
	if _, err := m.Ensure(ctx); err != nil {
		t.Fatal(err)
	}
	if n := z.Registrations(); n != 1 {
		t.Fatalf("registered %d times; a restart must reuse the identity", n)
	}
}

// Regression: a device deleted in the dashboard must be re-registered
// automatically when a service token is configured.
func TestRefreshReregistersDeletedDevice(t *testing.T) {
	z := cfapitest.NewZeroTrust(t)
	m := newZTManager(t, z, true)
	ctx := context.Background()

	id, err := m.Ensure(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, changed, err := m.Refresh(ctx, id); err != nil || changed {
		t.Fatalf("refresh of a live device: changed=%v err=%v", changed, err)
	}

	z.Delete(id.DeviceID)
	nid, changed, err := m.Refresh(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if !changed || nid.DeviceID == id.DeviceID || z.Registrations() != 2 {
		t.Fatalf("deleted device not replaced: changed=%v old=%s new=%s", changed, id.DeviceID, nid.DeviceID)
	}
	if stored, _ := m.Store.Load(); stored.DeviceID != nid.DeviceID {
		t.Fatal("new identity not persisted")
	}
}

// With only a one-off JWT the device cannot be renewed; report it.
func TestRefreshWithoutServiceTokenReportsRevocation(t *testing.T) {
	z := cfapitest.NewZeroTrust(t)
	m := newZTManager(t, z, false)
	ctx := context.Background()

	id, err := m.Ensure(ctx)
	if err != nil {
		t.Fatal(err)
	}
	z.Delete(id.DeviceID)
	if _, _, err := m.Refresh(ctx, id); err == nil {
		t.Fatal("expected an error when the device cannot be renewed")
	}
	if z.Registrations() != 1 {
		t.Fatal("must not try to register with an expired one-off JWT")
	}
}

// Switching team (or mode) backs up the old identity and registers anew.
func TestEnsureSourceChangeBacksUp(t *testing.T) {
	z := cfapitest.NewZeroTrust(t)
	m := newZTManager(t, z, true)
	ctx := context.Background()
	if _, err := m.Ensure(ctx); err != nil {
		t.Fatal(err)
	}
	m.Cfg.ZTTeam = "other"
	id, err := m.Ensure(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if id.Source != "zerotrust:other" || z.Registrations() != 2 {
		t.Fatalf("source=%s registrations=%d", id.Source, z.Registrations())
	}
}

func TestDeleteRemovesLocalIdentity(t *testing.T) {
	z := cfapitest.NewZeroTrust(t)
	m := newZTManager(t, z, true)
	ctx := context.Background()
	id, err := m.Ensure(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Delete(ctx, id); err != nil {
		t.Fatal(err)
	}
	if stored, _ := m.Store.Load(); stored != nil {
		t.Fatal("identity file still present")
	}
	// Deleting again (already gone server-side) is not an error.
	if err := m.Delete(ctx, id); err != nil {
		t.Fatalf("second delete: %v", err)
	}
}
