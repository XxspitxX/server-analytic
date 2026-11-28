package provenance

import (
	"bufio"
	"bytes"
	"io/fs"
	"path"
	"strings"

	"golang.org/x/mod/module"
	"golang.org/x/mod/sumdb/dirhash"

	rs "server-analytic/pkg/reportschema"
)

// MaxModuleDir es el tamaño máximo de un módulo que se verifica con dirhash.
const MaxModuleDir = 200 << 20

// gomod verifica un archivo de la caché de módulos de Go (…/pkg/mod/<módulo>@<versión>/…)
// con dirhash h1 contra cache/download/<módulo>/@v/<versión>.ziphash.
func (r *Resolver) gomod(p string) (Owner, bool) {
	i := strings.Index(p, "/pkg/mod/")
	if i < 0 || strings.HasPrefix(p[i:], "/pkg/mod/cache/") {
		return Owner{}, false
	}
	base := p[:i+len("/pkg/mod")]
	rest := p[i+len("/pkg/mod/"):]
	at := strings.Index(rest, "@")
	if at < 0 {
		return Owner{}, false
	}
	escMod := rest[:at]
	verAndRest := rest[at+1:]
	escVer := strings.SplitN(verAndRest, "/", 2)[0]
	mod, err1 := module.UnescapePath(escMod)
	ver, err2 := module.UnescapeVersion(escVer)
	if err1 != nil || err2 != nil {
		return Owner{}, false
	}
	o := Owner{Kind: rs.OwnerCache, Ecosystem: "Go", Name: mod, Version: ver, Integrity: rs.IntegrityUnverifiable}
	modDir := path.Join(base, escMod+"@"+escVer)
	zh, err := r.FS.ReadFileMax(path.Join(base, "cache/download", escMod, "@v", escVer+".ziphash"), 4096)
	if err != nil {
		return o, true
	}
	var size int64
	_ = r.FS.WalkDir(modDir, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if info, e := d.Info(); e == nil {
				size += info.Size()
			}
		}
		if size > MaxModuleDir {
			return fs.SkipAll
		}
		return nil
	})
	if size > MaxModuleDir {
		return o, true
	}
	h, err := dirhash.HashDir(r.FS.Real(modDir), mod+"@"+ver, dirhash.Hash1)
	if err != nil {
		return o, true
	}
	o.Integrity = integrity(true, h == strings.TrimSpace(string(zh)))
	return o, true
}

// goVendor: …/vendor/<módulo>/… de un proyecto Go (vendor/modules.txt): no verificable.
func (r *Resolver) goVendor(p string) (Owner, bool) {
	i := strings.LastIndex(p, "/vendor/")
	if i < 0 {
		return Owner{}, false
	}
	root := p[:i]
	mt, err := r.FS.ReadFileMax(path.Join(root, "vendor/modules.txt"), 8<<20)
	if err != nil {
		return Owner{}, false
	}
	rel := p[i+len("/vendor/"):]
	o := Owner{Kind: rs.OwnerDependency, Ecosystem: "Go", Project: root, Integrity: rs.IntegrityUnverifiable}
	best := ""
	sc := bufio.NewScanner(bytes.NewReader(mt))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) >= 3 && f[0] == "#" && (rel == f[1] || strings.HasPrefix(rel, f[1]+"/")) && len(f[1]) > len(best) {
			best, o.Name, o.Version = f[1], f[1], f[2]
		}
	}
	return o, true
}
