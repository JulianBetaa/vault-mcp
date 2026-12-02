package vault

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const fixtureList = `{"items": [
 {"id": "i1", "share_id": "s1", "state": "Active", "content": {
   "title": "Homebox",
   "content": {"Login": {"email": "", "username": "admin", "password": "pw-homebox-123",
                         "urls": ["https://homebox.example"], "totp_uri": ""}},
   "extra_fields": [
     {"name": "API token", "content": {"Hidden": "tok-abcdef-999"}},
     {"name": "region", "content": {"Text": "eu"}},
     {"name": "expires", "content": {"Timestamp": 1700000000}}]}},
 {"id": "i2", "share_id": "s1", "state": "Trashed", "content": {
   "title": "Old", "content": {"Note": {}}, "extra_fields": [{"name": "X", "content": {"Hidden": "gone"}}]}}
], "folders": []}`

// fakePass installs a pass-cli stand-in that answers `item list` with fixtureList and records
// every call's argv (one arg per line) and stdin under the returned directory.
func fakePass(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "list.json"), []byte(fixtureList), 0600); err != nil {
		t.Fatal(err)
	}
	script := `#!/bin/sh
d=$(dirname "$0")
n=$(ls "$d"/call-*.args 2>/dev/null | wc -l | tr -d ' ')
printf '%s\n' "$@" > "$d/call-$n.args"
printf '%s' "$PROTON_PASS_AGENT_REASON" > "$d/call-$n.reason"
if [ "$1 $2" = "item list" ]; then cat "$d/list.json"; exit 0; fi
cat > "$d/call-$n.stdin"
`
	bin := filepath.Join(dir, "pass-cli")
	if err := os.WriteFile(bin, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	old := PassCLI
	PassCLI = bin
	t.Cleanup(func() { PassCLI = old })
	t.Setenv("PROTON_PASS_AGENT_REASON", "")
	return dir
}

func calls(t *testing.T, dir string) [][]string {
	t.Helper()
	paths, _ := filepath.Glob(filepath.Join(dir, "call-*.args"))
	var out [][]string
	for i := range paths {
		b, err := os.ReadFile(filepath.Join(dir, "call-"+strconv.Itoa(i)+".args"))
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, strings.Split(strings.TrimSuffix(string(b), "\n"), "\n"))
	}
	return out
}

func TestProtonLoadMapsFields(t *testing.T) {
	dir := fakePass(t)
	p := &Proton{Routes: map[string]string{"homelab/": "Homelab"}}
	v, err := p.Load()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]struct {
		val    string
		secret bool
	}{
		"USERNAME":  {"admin", false},
		"PASSWORD":  {"pw-homebox-123", true},
		"URL":       {"https://homebox.example", false},
		"API_TOKEN": {"tok-abcdef-999", true},
		"REGION":    {"eu", false},
	}
	env, err := v.ServiceEnv("homelab/Homebox")
	if err != nil {
		t.Fatal(err)
	}
	if len(env) != len(want) {
		t.Errorf("env = %v keys, want %d (empty email, timestamp skipped)", len(env), len(want))
	}
	for k, w := range want {
		if env[k] != w.val {
			t.Errorf("%s = %q, want %q", k, env[k], w.val)
		}
		if _, isSecret := v.Secrets["homelab/Homebox"][k]; isSecret != w.secret {
			t.Errorf("%s secret = %v, want %v", k, isSecret, w.secret)
		}
	}
	if _, err := v.ServiceEnv("homelab/Old"); err == nil {
		t.Error("trashed item was loaded")
	}
	c := calls(t, dir)
	if got := strings.Join(c[0], " "); got != "item list Homelab --output json --show-secrets" {
		t.Errorf("list call = %q", got)
	}
	if r, _ := os.ReadFile(filepath.Join(dir, "call-0.reason")); string(r) != "vault-mcp item list" {
		t.Errorf("agent reason = %q", r)
	}
}

func TestProtonSetExistingItemUpdatesField(t *testing.T) {
	dir := fakePass(t)
	p := &Proton{Routes: map[string]string{"homelab/": "Homelab"}}
	if err := p.Set("homelab/Homebox", "API_TOKEN", "new-token", false); err != nil {
		t.Fatal(err)
	}
	c := calls(t, dir)
	want := "item update --share-id s1 --item-id i1 --field API token=new-token --field-type hidden"
	if got := strings.Join(c[1], " "); got != want {
		t.Errorf("update call = %q, want %q", got, want)
	}
	if err := p.Set("homelab/Homebox", "PASSWORD", "x", true); err == nil {
		t.Error("reclassifying a secret as a property should fail")
	}
}

func TestProtonSetNewServiceCreatesNoteFromStdin(t *testing.T) {
	dir := fakePass(t)
	p := &Proton{Routes: map[string]string{"homelab/": "Homelab"}}
	if err := p.Set("homelab/grafana", "ADMIN_PASSWORD", "s3cret-value", false); err != nil {
		t.Fatal(err)
	}
	c := calls(t, dir)
	args := strings.Join(c[1], " ")
	if args != "item create note --vault-name Homelab --from-template -" {
		t.Errorf("create call = %q", args)
	}
	if strings.Contains(args, "s3cret-value") {
		t.Error("secret value in argv")
	}
	stdin, _ := os.ReadFile(filepath.Join(dir, "call-1.stdin"))
	for _, s := range []string{`"title":"grafana"`, `"kind":"hidden"`, `"title":"ADMIN_PASSWORD"`, `"value":"s3cret-value"`} {
		if !strings.Contains(string(stdin), s) {
			t.Errorf("template %s lacks %s", stdin, s)
		}
	}
}

func TestProtonRenameRetitles(t *testing.T) {
	dir := fakePass(t)
	p := &Proton{Routes: map[string]string{"homelab/": "Homelab"}}
	moves, err := p.Rename("homelab/Homebox", "homelab/homebox")
	if err != nil {
		t.Fatal(err)
	}
	if moves["homelab/Homebox"] != "homelab/homebox" {
		t.Errorf("moves = %v", moves)
	}
	if got := strings.Join(calls(t, dir)[1], " "); got != "item update --share-id s1 --item-id i1 --field title=homebox" {
		t.Errorf("rename call = %q", got)
	}
	if _, err := p.Rename("homelab/Homebox", "personal/homebox"); err == nil {
		t.Error("rename out of the Pass vault should fail")
	}
}

func TestEnvName(t *testing.T) {
	for in, want := range map[string]string{"API token": "API_TOKEN", "db-password": "DB_PASSWORD", " x  y ": "X_Y", "KEY": "KEY"} {
		if got := EnvName(in); got != want {
			t.Errorf("EnvName(%q) = %q, want %q", in, got, want)
		}
	}
}
