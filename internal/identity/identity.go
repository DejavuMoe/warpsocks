// Package identity persists the WARP registration and drives
// (re-)registration, refresh and license binding.
package identity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/DejavuMoe/warpsocks/internal/cfapi"
	"github.com/DejavuMoe/warpsocks/internal/config"
)

const fileName = "identity.json"

// Identity is the persisted registration.
type Identity struct {
	Version     int           `json:"version"`
	Source      string        `json:"source"` // config.Source()
	PrivateKey  string        `json:"private_key"`
	DeviceID    string        `json:"device_id"`
	Token       string        `json:"token"`
	AccountID   string        `json:"account_id,omitempty"` // Zero Trust account tag
	License     string        `json:"license,omitempty"`    // license applied by us
	Account     cfapi.Account `json:"account"`
	Config      cfapi.Config  `json:"config"`
	CreatedAt   time.Time     `json:"created_at"`
	RefreshedAt time.Time     `json:"refreshed_at"`
}

// Key returns the WireGuard private key.
func (id *Identity) Key() (wgtypes.Key, error) { return wgtypes.ParseKey(id.PrivateKey) }

// Store reads and writes the identity file.
type Store struct{ Path string }

func NewStore(dataDir string) *Store { return &Store{Path: filepath.Join(dataDir, fileName)} }

// Load returns (nil, nil) when no identity exists yet.
func (s *Store) Load() (*Identity, error) {
	b, err := os.ReadFile(s.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var id Identity
	if err := json.Unmarshal(b, &id); err != nil {
		return nil, fmt.Errorf("parse %s: %w", s.Path, err)
	}
	return &id, nil
}

// Save writes atomically with mode 0600.
func (s *Store) Save(id *Identity) error {
	dir := filepath.Dir(s.Path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(id, "", "  ")
	if err != nil {
		return err
	}
	// CreateTemp always makes a new 0600 file, so a stale or planted
	// temporary file can neither widen the mode nor redirect the write.
	f, err := os.CreateTemp(dir, fileName+".*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, err = f.Write(b)
	if err == nil {
		// Flush before the rename: a crash must not leave an empty identity.
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, s.Path)
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return err
}

// Backup moves the current file aside (used when the source changes).
func (s *Store) Backup() (string, error) {
	dst := fmt.Sprintf("%s.%s.bak", s.Path, time.Now().UTC().Format("20060102T150405Z"))
	return dst, os.Rename(s.Path, dst)
}

// Remove deletes the identity file.
func (s *Store) Remove() error {
	err := os.Remove(s.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

// Manager combines the store, API client and config.
type Manager struct {
	Cfg   *config.Config
	Store *Store
	API   *cfapi.Client
	Log   *slog.Logger
}

// Ensure returns a usable identity: loads it, re-registers when the source
// changed or the file is missing, and binds WARP_LICENSE if needed.
func (m *Manager) Ensure(ctx context.Context) (*Identity, error) {
	id, err := m.Store.Load()
	if err != nil {
		return nil, err
	}
	if id != nil && id.Source != m.Cfg.Source() {
		bak, err := m.Store.Backup()
		if err != nil {
			return nil, fmt.Errorf("backup identity: %w", err)
		}
		m.Log.Warn("registration source changed, registering a new device",
			"old", id.Source, "new", m.Cfg.Source(), "backup", bak)
		id = nil
	}
	if id == nil {
		if id, err = m.register(ctx); err != nil {
			return nil, err
		}
	} else {
		m.Log.Info("loaded identity", "device", id.DeviceID, "account_type", id.Account.AccountType)
	}
	if err := m.applyLicense(ctx, id); err != nil {
		m.Log.Error("binding WARP+ license failed, continuing with current account", "err", err)
	}
	if err := id.Config.Validate(); err != nil {
		return nil, fmt.Errorf("stored registration unusable: %w", err)
	}
	return id, nil
}

func (m *Manager) register(ctx context.Context) (*Identity, error) {
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return nil, err
	}
	pub := key.PublicKey().String()

	var dev *cfapi.Device
	var accountID string
	switch m.Cfg.Mode {
	case config.ModeConsumer:
		m.Log.Info("registering consumer WARP device")
		dev, err = m.API.RegisterConsumer(ctx, pub)
	case config.ModeZeroTrust:
		var jwt string
		if jwt, err = m.accessJWT(ctx); err != nil {
			return nil, err
		}
		if accountID, err = cfapi.JWTAccountID(jwt); err != nil {
			return nil, err
		}
		host, _ := os.Hostname()
		m.Log.Info("enrolling Zero Trust device", "team", m.Cfg.ZTTeam)
		dev, err = m.API.RegisterZeroTrust(ctx, jwt, cfapi.ZTRegisterRequest{
			Type:  "linux",
			Key:   pub,
			Name:  truncate("warpsocks-"+host, 100),
			Model: "warpsocks",
		})
	}
	if err != nil {
		return nil, fmt.Errorf("register: %w", err)
	}
	if dev.Token == "" {
		return nil, errors.New("register: response has no token")
	}
	if err := dev.Config.Validate(); err != nil {
		return nil, fmt.Errorf("register: %w", err)
	}
	if m.Cfg.Mode == config.ModeZeroTrust && dev.Policy != nil && dev.Policy.TunnelProtocol != "" {
		m.Log.Info("device profile tunnel protocol is ignored, using WireGuard", "profile", dev.Policy.TunnelProtocol)
	}

	now := time.Now().UTC()
	id := &Identity{
		Version:     1,
		Source:      m.Cfg.Source(),
		PrivateKey:  key.String(),
		DeviceID:    dev.ID,
		Token:       dev.Token,
		AccountID:   accountID,
		Account:     dev.Account,
		Config:      dev.Config,
		CreatedAt:   now,
		RefreshedAt: now,
	}
	if err := m.Store.Save(id); err != nil {
		return nil, fmt.Errorf("save identity: %w", err)
	}
	m.Log.Info("registered", "device", id.DeviceID, "account_type", id.Account.AccountType)
	return id, nil
}

func (m *Manager) accessJWT(ctx context.Context) (string, error) {
	if m.Cfg.ZTClientID != "" && m.Cfg.ZTClientSecret != "" {
		return m.API.FetchAccessJWT(ctx, m.Cfg.ZTTeam, m.Cfg.ZTClientID, m.Cfg.ZTClientSecret)
	}
	if m.Cfg.ZTJWT != "" {
		return m.Cfg.ZTJWT, nil
	}
	return "", errors.New("no Zero Trust credentials")
}

// CanReregister reports whether a lost registration can be recreated
// without operator action.
func (m *Manager) CanReregister() bool {
	return m.Cfg.Mode == config.ModeConsumer || (m.Cfg.ZTClientID != "" && m.Cfg.ZTClientSecret != "")
}

// Fetch returns the current server-side registration.
func (m *Manager) Fetch(ctx context.Context, id *Identity) (*cfapi.Device, error) {
	if m.Cfg.Mode == config.ModeZeroTrust {
		return m.API.GetZeroTrust(ctx, id.AccountID, id.DeviceID, id.Token)
	}
	return m.API.GetConsumer(ctx, id.DeviceID, id.Token)
}

// Refresh pulls the current config from the API. It returns the (possibly
// new) identity and whether the tunnel config changed. A deleted
// registration is replaced when CanReregister.
func (m *Manager) Refresh(ctx context.Context, id *Identity) (*Identity, bool, error) {
	dev, err := m.Fetch(ctx, id)
	if cfapi.IsUnauthorized(err) {
		if !m.CanReregister() {
			return id, false, fmt.Errorf("registration was revoked and cannot be renewed without a service token: %w", err)
		}
		m.Log.Warn("registration revoked or deleted, registering again", "err", err)
		nid, err := m.register(ctx)
		if err != nil {
			return id, false, err
		}
		if err := m.applyLicense(ctx, nid); err != nil {
			m.Log.Error("binding WARP+ license failed", "err", err)
		}
		return nid, true, nil
	}
	if err != nil {
		return id, false, err
	}
	if err := dev.Config.Validate(); err != nil {
		return id, false, fmt.Errorf("refreshed config unusable: %w", err)
	}
	changed := !configEqual(id.Config, dev.Config)
	id.Config = dev.Config
	if dev.Account.ID != "" {
		id.Account = dev.Account
	}
	id.RefreshedAt = time.Now().UTC()
	if err := m.Store.Save(id); err != nil {
		return id, changed, err
	}
	return id, changed, nil
}

// SetLicense binds a license immediately (CLI).
func (m *Manager) SetLicense(ctx context.Context, id *Identity, license string) error {
	if m.Cfg.Mode != config.ModeConsumer {
		return errors.New("licenses only apply to consumer WARP")
	}
	acct, err := m.API.SetLicense(ctx, id.DeviceID, id.Token, license)
	if err != nil {
		return err
	}
	id.License = license
	id.Account = *acct
	if dev, err := m.API.GetConsumer(ctx, id.DeviceID, id.Token); err == nil && dev.Config.Validate() == nil {
		id.Config = dev.Config
	}
	return m.Store.Save(id)
}

func (m *Manager) applyLicense(ctx context.Context, id *Identity) error {
	lic := m.Cfg.License
	if m.Cfg.Mode != config.ModeConsumer || lic == "" || lic == id.License {
		return nil
	}
	m.Log.Info("binding WARP+ license")
	if err := m.SetLicense(ctx, id, lic); err != nil {
		return err
	}
	m.Log.Info("license bound", "account_type", id.Account.AccountType)
	return nil
}

// Delete removes the registration server-side and locally.
func (m *Manager) Delete(ctx context.Context, id *Identity) error {
	var err error
	if id.AccountID != "" {
		err = m.API.DeleteZeroTrust(ctx, id.AccountID, id.DeviceID, id.Token)
	} else {
		err = m.API.DeleteConsumer(ctx, id.DeviceID, id.Token)
	}
	if err != nil && !cfapi.IsUnauthorized(err) {
		return err
	}
	return m.Store.Remove()
}

func configEqual(a, b cfapi.Config) bool {
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	return string(ja) == string(jb)
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
