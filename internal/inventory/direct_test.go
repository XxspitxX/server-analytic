package inventory

import (
	"os"
	"path/filepath"
	"testing"

	"server-analytic/internal/sysfs"
)

// T023: directa/transitiva por ecosistema, con el manifiesto de al lado.
func TestDirectSet(t *testing.T) {
	dir := t.TempDir()
	w := func(rel, s string) {
		p := filepath.Join(dir, rel)
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	w("y/package.json", `{"dependencies":{"a":"1"},"devDependencies":{"b":"1"}}`)
	w("y/yarn.lock", "")
	w("c/composer.json", `{"require":{"Guzzle/Guzzle":"^6"}}`)
	w("c/composer.lock", "{}")
	w("r/Cargo.toml", "[package]\nname = \"x\"\n\n[dependencies]\nsmallvec = \"1\"\nserde = { version = \"1\" }\n[dev-dependencies]\ntempfile = \"3\"\n")
	w("r/Cargo.lock", "")
	w("g/Gemfile.lock", "GEM\n  specs:\n    rack (2.0.7)\n    nokogiri (1.10.4)\n      mini_portile2\n\nDEPENDENCIES\n  rack (~> 2.0)\n  rails!\n\nBUNDLED WITH\n   2.4\n")
	w("p/pyproject.toml", "[tool.poetry.dependencies]\npython = \"^3.11\"\nDjango = \"^4\"\n")
	w("p/poetry.lock", "")
	w("pf/Pipfile", "[packages]\nflask = \"*\"\n[dev-packages]\npytest = \"*\"\n")
	w("pf/Pipfile.lock", "{}")
	w("n/packages.lock.json", `{"dependencies":{"net8.0":{"Newtonsoft.Json":{"type":"Direct"},"System.Memory":{"type":"Transitive"}}}}`)
	w("none/yarn.lock", "")
	fs := sysfs.Dir(dir)
	cases := []struct {
		file string
		yes  []string
		no   []string
	}{
		{"/y/yarn.lock", []string{"a", "b"}, []string{"c"}},
		{"/c/composer.lock", []string{"guzzle/guzzle"}, []string{"guzzlehttp/psr7"}},
		{"/r/Cargo.lock", []string{"smallvec", "serde", "tempfile"}, []string{"libc"}},
		{"/g/Gemfile.lock", []string{"rack", "rails"}, []string{"nokogiri", "mini_portile2"}},
		{"/p/poetry.lock", []string{"django"}, []string{"python", "asgiref"}},
		{"/pf/Pipfile.lock", []string{"flask", "pytest"}, []string{"werkzeug"}},
		{"/n/packages.lock.json", []string{"Newtonsoft.Json"}, []string{"System.Memory"}},
	}
	for _, c := range cases {
		set := DirectSet(fs, c.file)
		if set == nil {
			t.Fatalf("%s: sin conjunto", c.file)
		}
		for _, y := range c.yes {
			if !set[y] {
				t.Errorf("%s: %s debería ser directa (%v)", c.file, y, set)
			}
		}
		for _, n := range c.no {
			if set[n] {
				t.Errorf("%s: %s no es directa", c.file, n)
			}
		}
	}
	if DirectSet(fs, "/none/yarn.lock") != nil {
		t.Error("sin package.json no se sabe: nil")
	}
	if DirectSet(fs, "/x/requirements.txt") != nil {
		t.Error("requirements no distingue: nil")
	}
}
