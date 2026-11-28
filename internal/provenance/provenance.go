// Package provenance responde, para una ruta marcada por el detector de malware, a qué
// paquete del sistema o dependencia pertenece y si el archivo coincide con el hash que
// registró su gestor de paquetes (spec 006, research R5). Solo lee con sysfs, sin red ni
// comandos externos (constitución I y III).
package provenance

import (
	"crypto/md5"  // #nosec G501 -- dpkg registra MD5: solo se compara, no protege nada
	"crypto/sha1" // #nosec G505 -- apk, Maven y rpm antiguos registran SHA-1: solo se compara
	"crypto/sha256"
	"crypto/sha512"
	"hash"
	"io"
	"path"
	"strings"
	"sync"

	"server-analytic/internal/sysfs"
	rs "server-analytic/pkg/reportschema"
)

// Owner es el dueño de un archivo.
type Owner = rs.FileOwner

// MaxHashFile es el tamaño máximo de un archivo que se hashea para verificarlo.
const MaxHashFile = 512 << 20

// Resolver resuelve dueños. Se crea uno por análisis; es seguro para uso concurrente.
type Resolver struct {
	FS *sysfs.FS
	// OSOwners mapea ruta → paquete del SO (del inventario).
	OSOwners map[string]string
	// OSVersions mapea paquete del SO → versión (del inventario).
	OSVersions map[string]string
	// RPMFiles devuelve los digests de los archivos de un paquete rpm (inyectable en
	// pruebas). nil = leer la base rpm con go-rpmdb.
	RPMFiles func(pkg string) (map[string]string, int, error)

	mu       sync.Mutex
	pyRecord map[string]*pyIndex // sitedir → índice de RECORD
	apk      map[string]string   // ruta → Z: (cargado una vez)
	rpm      map[string]rpmEntry
	rpmDone  bool
}

// manifests son los archivos que marcan la raíz de un proyecto.
var manifests = []string{"requirements.txt", "pyproject.toml", "poetry.lock", "Pipfile.lock", "Pipfile", "setup.py", "go.mod",
	"pubspec.yaml", "package.json", "Gemfile", "composer.json", "Cargo.toml", "pom.xml", "build.gradle"}

// ProjectOf sube desde dir hasta el primer directorio con un manifiesto de proyecto.
func (r *Resolver) ProjectOf(dir string) string {
	for d := dir; d != "" && d != "/" && d != "."; d = path.Dir(d) {
		for _, m := range manifests {
			if r.FS.Exists(path.Join(d, m)) {
				return d
			}
		}
		if g := r.FS.Glob(path.Join(d, "requirements*.txt")); len(g) > 0 {
			return d
		}
		if g := r.FS.Glob(path.Join(d, "*.csproj")); len(g) > 0 {
			return d
		}
		if d == path.Dir(d) {
			break
		}
	}
	return ""
}

// Resolve devuelve el dueño de p (Kind none si no pertenece a nada conocido).
func (r *Resolver) Resolve(p string) Owner {
	if pkg, ok := r.OSOwners[p]; ok && pkg != "" {
		return r.osOwner(p, pkg)
	}
	for _, f := range []func(string) (Owner, bool){r.pypi, r.gomod, r.goVendor, r.crates, r.maven, r.pathOnly} {
		if o, ok := f(p); ok {
			return o
		}
	}
	return Owner{Kind: rs.OwnerNone}
}

// fileHash calcula el hash del archivo con el algoritmo dado.
func (r *Resolver) fileHash(p string, h hash.Hash) ([]byte, bool) {
	f, err := r.FS.Open(p)
	if err != nil {
		return nil, false
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > MaxHashFile {
		return nil, false
	}
	if _, err := io.Copy(h, io.LimitReader(f, MaxHashFile)); err != nil {
		return nil, false
	}
	return h.Sum(nil), true
}

func newMD5() hash.Hash    { return md5.New() }  // #nosec G401 -- comparación con dpkg md5sums
func newSHA1() hash.Hash   { return sha1.New() } // #nosec G401 -- comparación con apk/Maven/rpm
func newSHA256() hash.Hash { return sha256.New() }

// rpm: PGPHASHALGO_* (rpm/rpmpgp.h).
func rpmHash(algo int) hash.Hash {
	switch algo {
	case 2:
		return newSHA1()
	case 8:
		return sha256.New()
	case 9:
		return sha512.New384()
	case 10:
		return sha512.New()
	}
	return newMD5()
}

func integrity(ok, match bool) string {
	switch {
	case !ok:
		return rs.IntegrityUnverifiable
	case match:
		return rs.IntegrityVerified
	}
	return rs.IntegrityModified
}

// usrAliases devuelve la ruta y su alias con /usr unificado.
func usrAliases(p string) []string {
	out := []string{p}
	for _, pre := range []string{"/bin/", "/sbin/", "/lib/", "/lib64/"} {
		if strings.HasPrefix(p, pre) {
			out = append(out, "/usr"+p)
		}
		if strings.HasPrefix(p, "/usr"+pre) {
			out = append(out, strings.TrimPrefix(p, "/usr"))
		}
	}
	return out
}
