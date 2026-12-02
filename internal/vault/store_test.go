package vault

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const storePass = "store-test-passphrase"

func newStore(t *testing.T, config string) *Store {
	t.Helper()
	t.Setenv("VAULT_ROOT", t.TempDir())
	if err := Init(storePass); err != nil {
		t.Fatal(err)
	}
	if config != "" {
		if err := os.WriteFile(ConfigPath(), []byte(config), 0600); err != nil {
			t.Fatal(err)
		}
	}
	st, err := OpenStore(func() (string, error) { return storePass, nil })
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func TestStoreWithoutConfigNeverCallsPassCLI(t *testing.T) {
	old := PassCLI
	PassCLI = filepath.Join(t.TempDir(), "missing")
	t.Cleanup(func() { PassCLI = old })

	st := newStore(t, "")
	if err := st.Set("homelab/x", "K", "v", false); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	v, err := Load(storePass)
	if err != nil {
		t.Fatal(err)
	}
	if v.Secrets["homelab/x"]["K"] != "v" {
		t.Error("age set not saved")
	}
	idx, _ := os.ReadFile(IndexPath())
	if !strings.Contains(string(idx), "homelab/x") {
		t.Error("index not updated")
	}
}

func TestStoreRoutesByPrefix(t *testing.T) {
	dir := fakePass(t)
	st := newStore(t, `{"proton": {"homelab/": "Homelab"}}`)

	if err := st.Set("dsi/entra", "CLIENT_SECRET", "age-value", false); err != nil {
		t.Fatal(err)
	}
	if err := st.Set("homelab/grafana", "TOKEN", "pass-value", false); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	v, _ := Load(storePass)
	if v.Has("homelab/grafana", "TOKEN") {
		t.Error("routed service written to vault.age")
	}
	if !v.Has("dsi/entra", "CLIENT_SECRET") {
		t.Error("unrouted service not written to vault.age")
	}
	if c := calls(t, dir); len(c) != 2 || c[1][1] != "create" {
		t.Errorf("pass-cli calls = %v", c)
	}
	if _, err := st.Rename("homelab/Homebox", "dsi/homebox"); err == nil {
		t.Error("cross-backend rename should fail")
	}
}

func TestStoreLoadMergesProtonOverAge(t *testing.T) {
	fakePass(t)
	st := newStore(t, `{"proton": {"homelab/": "Homelab"}}`)
	a, _ := st.loadAge()
	a.Set("homelab/Homebox", "OLD", "age-copy", false)
	a.Set("dsi/entra", "CLIENT_ID", "id", true)

	v, err := st.Load()
	if err != nil {
		t.Fatal(err)
	}
	if v.Has("homelab/Homebox", "OLD") {
		t.Error("age copy of a Proton service leaked into the merge")
	}
	if !v.Has("homelab/Homebox", "PASSWORD") || !v.Has("dsi/entra", "CLIENT_ID") {
		t.Error("merge lost a backend")
	}

	// The leftover age copy can still be removed after an import.
	found, err := st.Delete("homelab/Homebox", "OLD")
	if err != nil || !found {
		t.Errorf("delete age copy: found=%v err=%v", found, err)
	}
	if _, err := st.Delete("homelab/Homebox", "PASSWORD"); err == nil {
		t.Error("deleting a Proton field should fail")
	}
}
