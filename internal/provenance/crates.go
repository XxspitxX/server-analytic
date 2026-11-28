package provenance

import (
	"encoding/hex"
	"encoding/json"
	"path"
	"regexp"
	"strings"

	rs "server-analytic/pkg/reportschema"
)

var (
	reTomlName    = regexp.MustCompile(`(?m)^\s*name\s*=\s*"([^"]+)"`)
	reTomlVersion = regexp.MustCompile(`(?m)^\s*version\s*=\s*"([^"]+)"`)
)

// crates verifica un archivo de vendor/<crate>/ contra .cargo-checksum.json.
func (r *Resolver) crates(p string) (Owner, bool) {
	i := strings.LastIndex(p, "/vendor/")
	if i < 0 {
		return Owner{}, false
	}
	rest := p[i+len("/vendor/"):]
	crate := strings.SplitN(rest, "/", 2)[0]
	dir := path.Join(p[:i], "vendor", crate)
	b, err := r.FS.ReadFileMax(path.Join(dir, ".cargo-checksum.json"), 16<<20)
	if err != nil {
		return Owner{}, false
	}
	o := Owner{Kind: rs.OwnerDependency, Ecosystem: "crates.io", Name: crate, Project: p[:i], Integrity: rs.IntegrityUnverifiable}
	if ct, err := r.FS.ReadFileMax(path.Join(dir, "Cargo.toml"), 1<<20); err == nil {
		if m := reTomlName.FindSubmatch(ct); m != nil {
			o.Name = string(m[1])
		}
		if m := reTomlVersion.FindSubmatch(ct); m != nil {
			o.Version = string(m[1])
		}
	}
	var cs struct {
		Files map[string]string `json:"files"`
	}
	if json.Unmarshal(b, &cs) != nil {
		return o, true
	}
	rel := strings.TrimPrefix(p, dir+"/")
	want, ok := cs.Files[rel]
	if !ok {
		o.Integrity = rs.IntegrityModified // archivo agregado que el checksum no lista
		return o, true
	}
	sum, ok := r.fileHash(p, newSHA256())
	o.Integrity = integrity(ok, ok && hex.EncodeToString(sum) == strings.ToLower(want))
	return o, true
}
