package provenance

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"path"
	"strings"

	rs "server-analytic/pkg/reportschema"
)

type pyEntry struct {
	dist, version string
	sha256        string // urlsafe base64 sin relleno ("" si RECORD no trae hash)
}

type pyIndex struct {
	files map[string]pyEntry // ruta relativa a site-packages → entrada
	tops  map[string]pyEntry // primer componente → paquete que lo instala
}

// sitePackages devuelve el directorio site-packages/dist-packages que contiene p.
func sitePackages(p string) (string, string, bool) {
	for _, seg := range []string{"/site-packages/", "/dist-packages/"} {
		if i := strings.Index(p, seg); i >= 0 {
			return p[:i+len(seg)-1], p[i+len(seg):], true
		}
	}
	return "", "", false
}

func (r *Resolver) pyIndexFor(site string) *pyIndex {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.pyRecord == nil {
		r.pyRecord = map[string]*pyIndex{}
	}
	if ix, ok := r.pyRecord[site]; ok {
		return ix
	}
	ix := &pyIndex{files: map[string]pyEntry{}, tops: map[string]pyEntry{}}
	for _, rec := range r.FS.Glob(path.Join(site, "*.dist-info", "RECORD")) {
		base := strings.TrimSuffix(path.Base(path.Dir(rec)), ".dist-info")
		name, ver := base, ""
		if i := strings.LastIndex(base, "-"); i > 0 {
			name, ver = base[:i], base[i+1:]
		}
		name = strings.ToLower(strings.ReplaceAll(name, "_", "-"))
		b, err := r.FS.ReadFileMax(rec, 32<<20)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(bytes.NewReader(b))
		sc.Buffer(make([]byte, 64*1024), 1<<20)
		for sc.Scan() {
			f := strings.Split(sc.Text(), ",")
			if len(f) < 2 || f[0] == "" {
				continue
			}
			rel := strings.Trim(f[0], `"`)
			e := pyEntry{dist: name, version: ver}
			if strings.HasPrefix(f[1], "sha256=") {
				e.sha256 = strings.TrimPrefix(f[1], "sha256=")
			}
			ix.files[rel] = e
			if top := strings.SplitN(rel, "/", 2)[0]; top != "" && !strings.HasSuffix(top, ".dist-info") && strings.Contains(rel, "/") {
				ix.tops[top] = pyEntry{dist: name, version: ver}
			}
		}
	}
	r.pyRecord[site] = ix
	return ix
}

// pypi verifica un archivo de site-packages contra el RECORD de su distribución.
func (r *Resolver) pypi(p string) (Owner, bool) {
	site, rel, ok := sitePackages(p)
	if !ok {
		return Owner{}, false
	}
	ix := r.pyIndexFor(site)
	o := Owner{Kind: rs.OwnerDependency, Ecosystem: "PyPI", Project: r.ProjectOf(path.Dir(site))}
	if e, ok := ix.files[rel]; ok {
		o.Name, o.Version = e.dist, e.version
		if e.sha256 == "" {
			o.Integrity = rs.IntegrityUnverifiable
			return o, true
		}
		sum, ok := r.fileHash(p, newSHA256())
		o.Integrity = integrity(ok, ok && base64.RawURLEncoding.EncodeToString(sum) == strings.TrimRight(e.sha256, "="))
		return o, true
	}
	// Un archivo dentro de la carpeta de un paquete que su RECORD no lista fue agregado
	// después de instalarlo.
	if e, ok := ix.tops[strings.SplitN(rel, "/", 2)[0]]; ok {
		o.Name, o.Version, o.Integrity = e.dist, e.version, rs.IntegrityModified
		return o, true
	}
	return Owner{}, false
}
