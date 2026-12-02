package vault

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// PassCLI is the Proton Pass CLI binary; tests point it at a fake.
var PassCLI = "pass-cli"

// Proton maps Proton Pass items to services: route prefix + item title, e.g. homelab/ + "Homebox".
// pass-cli owns the login (`pass-cli login`); this side never sees a Proton credential.
type Proton struct {
	Routes Routes

	items map[string]*passItem // service -> item; nil until loaded
}

type passItem struct {
	ID      string `json:"id"`
	ShareID string `json:"share_id"`
	State   string `json:"state"`
	Content struct {
		Title       string                     `json:"title"`
		Content     map[string]json.RawMessage `json:"content"`
		ExtraFields []passField                `json:"extra_fields"`
	} `json:"content"`
}

// passField content is externally tagged: {"Hidden": "v"}, {"Text": "v"}, {"Totp": "uri"},
// {"Timestamp": 123}.
type passField struct {
	Name    string                     `json:"name"`
	Content map[string]json.RawMessage `json:"content"`
}

type passLogin struct {
	Email    string   `json:"email"`
	Username string   `json:"username"`
	Password string   `json:"password"`
	URLs     []string `json:"urls"`
	TotpURI  string   `json:"totp_uri"`
}

// field is one env var taken from an item. passName is what `item update --field` calls it.
type field struct {
	key, passName, value string
	secret               bool
}

func (it *passItem) fields() []field {
	var out []field
	add := func(key, passName, value string, secret bool) {
		if value != "" && key != "" {
			out = append(out, field{key, passName, value, secret})
		}
	}
	if raw, ok := it.Content.Content["Login"]; ok {
		var l passLogin
		if json.Unmarshal(raw, &l) == nil {
			add("USERNAME", "username", l.Username, false)
			add("EMAIL", "email", l.Email, false)
			add("PASSWORD", "password", l.Password, true)
			if len(l.URLs) > 0 {
				add("URL", "url", l.URLs[0], false)
			}
			add("TOTP_URI", "totp", l.TotpURI, true)
		}
	}
	for _, f := range it.Content.ExtraFields {
		for kind, raw := range f.Content {
			var value string
			if json.Unmarshal(raw, &value) != nil {
				continue // Timestamp
			}
			switch kind {
			case "Text":
				add(EnvName(f.Name), f.Name, value, false)
			case "Hidden", "Totp":
				add(EnvName(f.Name), f.Name, value, true)
			}
		}
	}
	return out
}

func (it *passItem) field(key string) (field, bool) {
	for _, f := range it.fields() {
		if f.key == key {
			return f, true
		}
	}
	return field{}, false
}

// EnvName turns a Pass field name into an env var name: "API token" -> API_TOKEN.
func EnvName(name string) string {
	var b strings.Builder
	sep := false
	for _, r := range strings.ToUpper(name) {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			if sep && b.Len() > 0 {
				b.WriteByte('_')
			}
			b.WriteRune(r)
			sep = false
		} else {
			sep = true
		}
	}
	return b.String()
}

func runPass(stdin []byte, args ...string) ([]byte, error) {
	label := args[0] + " " + args[1]
	cmd := exec.Command(PassCLI, args...)
	cmd.Env = os.Environ()
	// Required when pass-cli is logged in with an agent token (the pod); ignored otherwise.
	if os.Getenv("PROTON_PASS_AGENT_REASON") == "" {
		cmd.Env = append(cmd.Env, "PROTON_PASS_AGENT_REASON=vault-mcp "+label)
	}
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if _, ok := err.(*exec.Error); ok {
			msg = "pass-cli not found: install it with `brew install protonpass/tap/pass-cli`"
		}
		return nil, fmt.Errorf("pass-cli %s: %v: %s (logged in? run `pass-cli login`)", label, err, msg)
	}
	return stdout.Bytes(), nil
}

func (p *Proton) load() error {
	if p.items != nil {
		return nil
	}
	items := map[string]*passItem{}
	for prefix, passVault := range p.Routes {
		out, err := runPass(nil, "item", "list", passVault, "--output", "json", "--show-secrets")
		if err != nil {
			return err
		}
		var list struct {
			Items []*passItem `json:"items"`
		}
		if err := json.Unmarshal(out, &list); err != nil {
			return fmt.Errorf("parse pass-cli item list %s: %w", passVault, err)
		}
		for _, it := range list.Items {
			if it.State != "Active" {
				continue
			}
			svc := prefix + it.Content.Title
			// Duplicate titles: the first one wins, like a pass:// reference.
			if _, dup := items[svc]; !dup {
				items[svc] = it
			}
		}
	}
	p.items = items
	return nil
}

func (p *Proton) Load() (*Vault, error) {
	if err := p.load(); err != nil {
		return nil, err
	}
	v := &Vault{Secrets: Secrets{}, Properties: Secrets{}}
	for svc, it := range p.items {
		for _, f := range it.fields() {
			v.Set(svc, f.key, f.value, !f.secret)
		}
	}
	return v, nil
}

func (p *Proton) Has(service, key string) (bool, error) {
	if err := p.load(); err != nil {
		return false, err
	}
	it, ok := p.items[service]
	if !ok {
		return false, nil
	}
	_, ok = it.field(key)
	return ok, nil
}

func fieldType(property bool) string {
	if property {
		return "text"
	}
	return "hidden"
}

// Set updates a field of an existing item, or creates a note item for a new service.
// pass-cli's `item update` takes the value only as an argument, so it is in the process list
// while pass-cli runs; creation reads it from stdin.
func (p *Proton) Set(service, key, value string, property bool) error {
	if err := p.load(); err != nil {
		return err
	}
	defer func() { p.items = nil }()

	if it, ok := p.items[service]; ok {
		name := key
		if f, ok := it.field(key); ok {
			if wantSecret := !property; f.secret != wantSecret {
				kind := "property"
				if f.secret {
					kind = "secret"
				}
				return fmt.Errorf("%s/%s is a %s in Proton Pass; change its type in the Pass app", service, key, kind)
			}
			name = f.passName
		}
		_, err := runPass(nil, "item", "update", "--share-id", it.ShareID, "--item-id", it.ID,
			"--field", name+"="+value, "--field-type", fieldType(property))
		return err
	}

	prefix, passVault, _ := p.Routes.Match(service)
	tmpl, err := json.Marshal(map[string]any{
		"title": strings.TrimPrefix(service, prefix),
		"note":  nil,
		"extra_fields": []map[string]string{
			{"kind": fieldType(property), "title": key, "value": value},
		},
	})
	if err != nil {
		return err
	}
	_, err = runPass(tmpl, "item", "create", "note", "--vault-name", passVault, "--from-template", "-")
	return err
}

// Rename follows Vault.Rename by retitling items. Every target must stay in its source's Pass vault.
func (p *Proton) Rename(from, to string) (map[string]string, error) {
	if err := p.load(); err != nil {
		return nil, err
	}
	defer func() { p.items = nil }()

	services := make([]string, 0, len(p.items))
	for svc := range p.items {
		services = append(services, svc)
	}
	moves := planMoves(services, from, to)
	if len(moves) == 0 {
		return nil, fmt.Errorf("no Proton Pass service matches %q", from)
	}
	for src, dst := range moves {
		if _, ok := p.items[dst]; ok {
			return nil, fmt.Errorf("%s already exists", dst)
		}
		_, srcVault, _ := p.Routes.Match(src)
		dstPrefix, dstVault, _ := p.Routes.Match(dst)
		if dstVault != srcVault || dstPrefix == "" {
			return nil, fmt.Errorf("%s would leave Pass vault %s", dst, srcVault)
		}
	}
	for src, dst := range moves {
		it := p.items[src]
		dstPrefix, _, _ := p.Routes.Match(dst)
		if _, err := runPass(nil, "item", "update", "--share-id", it.ShareID, "--item-id", it.ID,
			"--field", "title="+strings.TrimPrefix(dst, dstPrefix)); err != nil {
			return nil, err
		}
	}
	return moves, nil
}
