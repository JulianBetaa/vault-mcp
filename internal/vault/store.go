package vault

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Config routes zones to backends. Services not matched by a route live in vault.age.
//
//	{"proton": {"homelab/": "Homelab"}}
type Config struct {
	Proton Routes `json:"proton"`
}

// Routes maps a service-name prefix (ending in "/") to a Proton Pass vault name.
type Routes map[string]string

// Match returns the longest prefix routing service.
func (r Routes) Match(service string) (prefix, passVault string, ok bool) {
	for p, pv := range r {
		if strings.HasPrefix(service, p) && len(p) > len(prefix) {
			prefix, passVault, ok = p, pv, true
		}
	}
	return
}

func ConfigPath() string { return filepath.Join(root(), "config.json") }

// LoadConfig returns an empty Config when config.json does not exist.
func LoadConfig() (*Config, error) {
	data, err := os.ReadFile(ConfigPath())
	if errors.Is(err, os.ErrNotExist) {
		return &Config{}, nil
	}
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("parse %s: %w", ConfigPath(), err)
	}
	for prefix := range c.Proton {
		if !strings.HasSuffix(prefix, "/") {
			return nil, fmt.Errorf("%s: proton route %q must end in /", ConfigPath(), prefix)
		}
	}
	return &c, nil
}

// Store is the vault as commands see it: age for unrouted services, Proton Pass for routed ones.
// Changes to age services are held in memory until Close; changes to Proton services are written
// immediately.
type Store struct {
	cfg        *Config
	passphrase func() (string, error)

	age      *Vault
	ageKey   string
	ageDirty bool
	proton   *Proton
}

// OpenStore takes the age passphrase as a callback so commands that only touch Proton services
// never need the keychain.
func OpenStore(passphrase func() (string, error)) (*Store, error) {
	cfg, err := LoadConfig()
	if err != nil {
		return nil, err
	}
	s := &Store{cfg: cfg, passphrase: passphrase}
	if len(cfg.Proton) > 0 {
		s.proton = &Proton{Routes: cfg.Proton}
	}
	return s, nil
}

func (s *Store) isProton(service string) bool {
	_, _, ok := s.cfg.Proton.Match(service)
	return ok
}

func (s *Store) loadAge() (*Vault, error) {
	if s.age != nil {
		return s.age, nil
	}
	pass, err := s.passphrase()
	if err != nil {
		return nil, err
	}
	v, err := Load(pass)
	if err != nil {
		return nil, err
	}
	s.age, s.ageKey = v, pass
	return v, nil
}

// Load returns every service from every backend, merged.
func (s *Store) Load() (*Vault, error) {
	a, err := s.loadAge()
	if err != nil {
		return nil, err
	}
	if s.proton == nil {
		return a, nil
	}
	p, err := s.proton.Load()
	if err != nil {
		return nil, err
	}
	// A service in both (age copy not yet removed after an import) comes from Proton only.
	merged := &Vault{Secrets: Secrets{}, Properties: Secrets{}}
	for _, half := range []struct{ dst, age, pass Secrets }{
		{merged.Secrets, a.Secrets, p.Secrets},
		{merged.Properties, a.Properties, p.Properties},
	} {
		for svc, keys := range half.age {
			_, s := p.Secrets[svc]
			_, pr := p.Properties[svc]
			if !s && !pr {
				half.dst[svc] = keys
			}
		}
		for svc, keys := range half.pass {
			half.dst[svc] = keys
		}
	}
	return merged, nil
}

func (s *Store) Has(service, key string) (bool, error) {
	if s.isProton(service) {
		return s.proton.Has(service, key)
	}
	v, err := s.loadAge()
	if err != nil {
		return false, err
	}
	return v.Has(service, key), nil
}

func (s *Store) Set(service, key, value string, property bool) error {
	if s.isProton(service) {
		return s.proton.Set(service, key, value, property)
	}
	v, err := s.loadAge()
	if err != nil {
		return err
	}
	v.Set(service, key, value, property)
	s.ageDirty = true
	return nil
}

// Delete reports whether the key existed. A routed service still in vault.age (not yet imported,
// or left behind after an import) is deleted there.
func (s *Store) Delete(service, key string) (bool, error) {
	v, err := s.loadAge()
	if err != nil {
		return false, err
	}
	if v.Delete(service, key) {
		s.ageDirty = true
		return true, nil
	}
	if s.isProton(service) {
		return false, fmt.Errorf("%s/%s is not in vault.age, and pass-cli cannot remove a field from a Proton Pass item: remove it in the Pass app", service, key)
	}
	return false, nil
}

// Rename follows Vault.Rename. Source and target must be on the same backend.
func (s *Store) Rename(from, to string) (map[string]string, error) {
	_, fromVault, fromProton := s.cfg.Proton.Match(from)
	_, toVault, toProton := s.cfg.Proton.Match(to)
	if fromProton != toProton || fromVault != toVault {
		return nil, fmt.Errorf("%s and %s are in different backends; move it with add and remove", from, to)
	}
	if fromProton {
		return s.proton.Rename(from, to)
	}
	v, err := s.loadAge()
	if err != nil {
		return nil, err
	}
	moves, err := v.Rename(from, to)
	if err != nil {
		return nil, err
	}
	s.ageDirty = true
	return moves, nil
}

// Close writes vault.age and index.md if an age service changed.
func (s *Store) Close() error {
	if !s.ageDirty {
		return nil
	}
	if err := Save(s.ageKey, s.age); err != nil {
		return fmt.Errorf("save vault: %w", err)
	}
	if err := UpdateIndex(s.age); err != nil {
		return fmt.Errorf("update index: %w", err)
	}
	s.ageDirty = false
	return nil
}
