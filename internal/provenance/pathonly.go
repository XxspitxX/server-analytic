package provenance

import (
	"encoding/json"
	"path"
	"strings"

	rs "server-analytic/pkg/reportschema"
)

// pathOnly: ecosistemas cuyo gestor no registra hashes por archivo (npm, Pub, RubyGems,
// NuGet, Composer). El dueño sale de la ruta y la integridad es no verificable.
func (r *Resolver) pathOnly(p string) (Owner, bool) {
	unv := rs.IntegrityUnverifiable
	// npm: …/node_modules/<pkg>/ o …/node_modules/@scope/<pkg>/ (el más interno).
	if i := strings.LastIndex(p, "/node_modules/"); i >= 0 {
		parts := strings.Split(p[i+len("/node_modules/"):], "/")
		if len(parts) >= 2 {
			name := parts[0]
			if strings.HasPrefix(name, "@") && len(parts) >= 3 {
				name += "/" + parts[1]
			}
			dir := path.Join(p[:i], "node_modules", name)
			o := Owner{Kind: rs.OwnerDependency, Ecosystem: "npm", Name: name, Integrity: unv}
			var pj struct {
				Version string `json:"version"`
			}
			if b, err := r.FS.ReadFileMax(path.Join(dir, "package.json"), 1<<20); err == nil && json.Unmarshal(b, &pj) == nil {
				o.Version = pj.Version
			}
			first := strings.Index(p, "/node_modules/")
			o.Project = r.ProjectOf(p[:first])
			return o, true
		}
	}
	// Pub: …/.pub-cache/hosted/<host>/<pkg>-<versión>/ (caché global).
	if i := strings.Index(p, "/.pub-cache/hosted/"); i >= 0 {
		parts := strings.Split(p[i+len("/.pub-cache/hosted/"):], "/")
		if len(parts) >= 3 {
			name, ver := splitNameVersion(parts[1])
			return Owner{Kind: rs.OwnerCache, Ecosystem: "Pub", Name: name, Version: ver, Integrity: unv}, true
		}
	}
	// NuGet: …/.nuget/packages/<pkg>/<versión>/ (caché global).
	if i := strings.Index(p, "/.nuget/packages/"); i >= 0 {
		parts := strings.Split(p[i+len("/.nuget/packages/"):], "/")
		if len(parts) >= 3 {
			return Owner{Kind: rs.OwnerCache, Ecosystem: "NuGet", Name: parts[0], Version: parts[1], Integrity: unv}, true
		}
	}
	// RubyGems: …/gems/<gema>-<versión>/.
	if i := strings.LastIndex(p, "/gems/"); i >= 0 {
		parts := strings.Split(p[i+len("/gems/"):], "/")
		if len(parts) >= 2 {
			name, ver := splitNameVersion(parts[0])
			if ver != "" {
				o := Owner{Kind: rs.OwnerDependency, Ecosystem: "RubyGems", Name: name, Version: ver, Integrity: unv}
				if j := strings.Index(p, "/vendor/bundle/"); j >= 0 {
					o.Project = r.ProjectOf(p[:j])
				}
				if o.Project == "" {
					o.Kind = rs.OwnerCache
				}
				return o, true
			}
		}
	}
	// Composer: <proyecto>/vendor/<vendor>/<pkg>/ con vendor/composer/installed.json.
	if i := strings.LastIndex(p, "/vendor/"); i >= 0 {
		root := p[:i]
		b, err := r.FS.ReadFileMax(path.Join(root, "vendor/composer/installed.json"), 16<<20)
		parts := strings.Split(p[i+len("/vendor/"):], "/")
		if err == nil && len(parts) >= 3 {
			name := parts[0] + "/" + parts[1]
			o := Owner{Kind: rs.OwnerDependency, Ecosystem: "Packagist", Name: name, Project: root, Integrity: unv}
			var inst struct {
				Packages []struct{ Name, Version string } `json:"packages"`
			}
			var flat []struct{ Name, Version string }
			if json.Unmarshal(b, &inst) == nil && len(inst.Packages) > 0 {
				flat = inst.Packages
			} else {
				_ = json.Unmarshal(b, &flat)
			}
			for _, pk := range flat {
				if pk.Name == name {
					o.Version = strings.TrimPrefix(pk.Version, "v")
				}
			}
			return o, true
		}
	}
	return Owner{}, false
}

// splitNameVersion separa "<nombre>-<versión>" por el último guion seguido de un dígito.
func splitNameVersion(s string) (string, string) {
	for i := len(s) - 1; i > 0; i-- {
		if s[i] == '-' && i+1 < len(s) && s[i+1] >= '0' && s[i+1] <= '9' {
			return s[:i], s[i+1:]
		}
	}
	return s, ""
}
