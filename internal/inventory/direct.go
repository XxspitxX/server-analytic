package inventory

// Directa o transitiva (spec 007, research R5): se decide con el manifiesto que acompaña al
// lockfile. nil = no se sabe.

import (
	"encoding/json"
	"path"
	"strings"

	"golang.org/x/mod/modfile"

	"server-analytic/internal/sysfs"
)

func directKey(eco, name string) string {
	switch eco {
	case "PyPI":
		return normPy(name)
	case "Packagist":
		return strings.ToLower(name)
	}
	return name
}

// DirectSet devuelve los nombres de las dependencias directas del proyecto del lockfile p.
func DirectSet(fs *sysfs.FS, p string) map[string]bool {
	dir, base := path.Dir(p), path.Base(p)
	set := map[string]bool{}
	addKeys := func(eco string, ms ...map[string]json.RawMessage) {
		for _, m := range ms {
			for k := range m {
				set[directKey(eco, k)] = true
			}
		}
	}
	switch base {
	case "package-lock.json", "npm-shrinkwrap.json":
		var lock struct {
			Packages map[string]struct {
				Dependencies         map[string]json.RawMessage `json:"dependencies"`
				DevDependencies      map[string]json.RawMessage `json:"devDependencies"`
				OptionalDependencies map[string]json.RawMessage `json:"optionalDependencies"`
			} `json:"packages"`
		}
		if json.Unmarshal(read(fs, p), &lock) == nil {
			if r, ok := lock.Packages[""]; ok {
				addKeys("npm", r.Dependencies, r.DevDependencies, r.OptionalDependencies)
				return set
			}
		}
		return packageJSON(fs, dir)
	case "yarn.lock", "pnpm-lock.yaml":
		return packageJSON(fs, dir)
	case "composer.lock":
		var cj struct {
			Require    map[string]json.RawMessage `json:"require"`
			RequireDev map[string]json.RawMessage `json:"require-dev"`
		}
		if json.Unmarshal(read(fs, path.Join(dir, "composer.json")), &cj) != nil {
			return nil
		}
		addKeys("Packagist", cj.Require, cj.RequireDev)
		return set
	case "go.mod":
		mf, err := modfile.Parse(p, read(fs, p), nil)
		if err != nil {
			return nil
		}
		for _, r := range mf.Require {
			if !r.Indirect {
				set[r.Mod.Path] = true
			}
		}
		return set
	case "packages.lock.json":
		var lock struct {
			Dependencies map[string]map[string]struct {
				Type string `json:"type"`
			} `json:"dependencies"`
		}
		if json.Unmarshal(read(fs, p), &lock) != nil {
			return nil
		}
		for _, tfm := range lock.Dependencies {
			for name, d := range tfm {
				if d.Type == "Direct" {
					set[name] = true
				}
			}
		}
		return set
	case "Gemfile.lock":
		in := false
		for _, line := range strings.Split(string(read(fs, p)), "\n") {
			if !strings.HasPrefix(line, " ") {
				in = strings.TrimSpace(line) == "DEPENDENCIES"
				continue
			}
			if in {
				f := strings.Fields(line)
				if len(f) > 0 {
					set[strings.TrimSuffix(f[0], "!")] = true
				}
			}
		}
		return set
	case "Cargo.lock":
		return tomlSectionKeys(fs, path.Join(dir, "Cargo.toml"), "crates.io", "dependencies", "dev-dependencies", "build-dependencies")
	case "poetry.lock":
		return tomlSectionKeys(fs, path.Join(dir, "pyproject.toml"), "PyPI", "tool.poetry.dependencies", "tool.poetry.dev-dependencies", "tool.poetry.group.dev.dependencies")
	case "Pipfile.lock":
		return tomlSectionKeys(fs, path.Join(dir, "Pipfile"), "PyPI", "packages", "dev-packages")
	case "pom.xml":
		return nil // parsePom solo lee dependencias declaradas: se tratan como directas abajo
	}
	return nil
}

func packageJSON(fs *sysfs.FS, dir string) map[string]bool {
	var pj struct {
		Dependencies         map[string]json.RawMessage `json:"dependencies"`
		DevDependencies      map[string]json.RawMessage `json:"devDependencies"`
		OptionalDependencies map[string]json.RawMessage `json:"optionalDependencies"`
		PeerDependencies     map[string]json.RawMessage `json:"peerDependencies"`
	}
	b := read(fs, path.Join(dir, "package.json"))
	if b == nil || json.Unmarshal(b, &pj) != nil {
		return nil
	}
	set := map[string]bool{}
	for _, m := range []map[string]json.RawMessage{pj.Dependencies, pj.DevDependencies, pj.OptionalDependencies, pj.PeerDependencies} {
		for k := range m {
			set[k] = true
		}
	}
	return set
}

// tomlSectionKeys lee las claves de las secciones [sec] de un TOML simple.
func tomlSectionKeys(fs *sysfs.FS, p, eco string, sections ...string) map[string]bool {
	b := read(fs, p)
	if b == nil {
		return nil
	}
	want := map[string]bool{}
	for _, s := range sections {
		want[s] = true
	}
	set := map[string]bool{}
	in := false
	for _, raw := range strings.Split(string(b), "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "[") {
			in = want[strings.Trim(line, "[] ")]
			continue
		}
		if !in || line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if k, _, ok := strings.Cut(line, "="); ok {
			k = strings.Trim(strings.TrimSpace(k), `"'`)
			if k != "" && k != "python" {
				set[directKey(eco, k)] = true
			}
		}
	}
	return set
}
