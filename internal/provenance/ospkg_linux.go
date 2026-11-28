package provenance

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/hex"
	"io"
	"path"
	"strings"

	rpmdb "github.com/erikvarga/go-rpmdb/pkg"

	rs "server-analytic/pkg/reportschema"
)

type rpmEntry struct {
	digest string
	algo   int
}

// osOwner verifica un archivo de un paquete del SO contra la base de su gestor.
func (r *Resolver) osOwner(p, pkg string) Owner {
	o := Owner{Kind: rs.OwnerOSPackage, Name: pkg, Version: r.OSVersions[pkg], Integrity: rs.IntegrityUnverifiable}
	switch {
	case r.FS.Exists("/var/lib/dpkg/status"):
		o.Ecosystem = "debian"
		o.Integrity = r.verifyDpkg(p, pkg)
	case r.FS.Exists("/lib/apk/db/installed"):
		o.Ecosystem = "apk"
		o.Integrity = r.verifyAPK(p)
	case r.FS.Exists("/var/lib/pacman/local"):
		o.Ecosystem = "pacman"
		o.Integrity = r.verifyPacman(p, pkg)
	default:
		o.Ecosystem = "rpm"
		o.Integrity = r.verifyRPM(p, pkg)
	}
	return o
}

// verifyDpkg compara con /var/lib/dpkg/info/<pkg>[:arch].md5sums.
func (r *Resolver) verifyDpkg(p, pkg string) string {
	files := append([]string{"/var/lib/dpkg/info/" + pkg + ".md5sums"}, r.FS.Glob("/var/lib/dpkg/info/"+pkg+":*.md5sums")...)
	want := ""
	for _, mf := range files {
		b, err := r.FS.ReadFileMax(mf, 32<<20)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(bytes.NewReader(b))
		sc.Buffer(make([]byte, 64*1024), 1<<20)
		for sc.Scan() {
			f := strings.Fields(sc.Text())
			if len(f) < 2 {
				continue
			}
			rel := "/" + strings.TrimPrefix(strings.Join(f[1:], " "), "/")
			for _, a := range usrAliases(p) {
				if rel == a {
					want = strings.ToLower(f[0])
				}
			}
		}
	}
	if want == "" {
		return rs.IntegrityUnverifiable
	}
	sum, ok := r.fileHash(p, newMD5())
	return integrity(ok, ok && hex.EncodeToString(sum) == want)
}

// verifyAPK compara con las líneas Z: (SHA-1 base64 con prefijo Q1) de /lib/apk/db/installed.
func (r *Resolver) verifyAPK(p string) string {
	r.mu.Lock()
	if r.apk == nil {
		r.apk = map[string]string{}
		if b, err := r.FS.ReadFileMax("/lib/apk/db/installed", 128<<20); err == nil {
			dir, file := "", ""
			sc := bufio.NewScanner(bytes.NewReader(b))
			sc.Buffer(make([]byte, 64*1024), 1<<20)
			for sc.Scan() {
				l := sc.Text()
				switch {
				case l == "":
					dir, file = "", ""
				case strings.HasPrefix(l, "F:"):
					dir = l[2:]
				case strings.HasPrefix(l, "R:"):
					file = l[2:]
				case strings.HasPrefix(l, "Z:") && file != "":
					r.apk["/"+path.Join(dir, file)] = l[2:]
				}
			}
		}
	}
	want := ""
	for _, a := range usrAliases(p) {
		if z, ok := r.apk[a]; ok {
			want = z
		}
	}
	r.mu.Unlock()
	if !strings.HasPrefix(want, "Q1") {
		return rs.IntegrityUnverifiable
	}
	sum, ok := r.fileHash(p, newSHA1())
	return integrity(ok, ok && "Q1"+base64.StdEncoding.EncodeToString(sum) == want)
}

// verifyPacman compara con sha256digest del mtree (gzip) del paquete.
func (r *Resolver) verifyPacman(p, pkg string) string {
	var mtree string
	for _, d := range r.FS.Glob("/var/lib/pacman/local/" + pkg + "-*") {
		desc, err := r.FS.ReadFileMax(path.Join(d, "desc"), 1<<20)
		if err != nil {
			continue
		}
		if i := bytes.Index(desc, []byte("%NAME%\n")); i >= 0 {
			rest := desc[i+7:]
			if j := bytes.IndexByte(rest, '\n'); j >= 0 && string(rest[:j]) == pkg {
				mtree = path.Join(d, "mtree")
				break
			}
		}
	}
	if mtree == "" {
		return rs.IntegrityUnverifiable
	}
	b, err := r.FS.ReadFileMax(mtree, 64<<20)
	if err != nil {
		return rs.IntegrityUnverifiable
	}
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return rs.IntegrityUnverifiable
	}
	raw, err := io.ReadAll(io.LimitReader(zr, 128<<20))
	if err != nil {
		return rs.IntegrityUnverifiable
	}
	want := ""
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 0 || !strings.HasPrefix(f[0], "./") {
			continue
		}
		name := "/" + strings.ReplaceAll(strings.TrimPrefix(f[0], "./"), `\040`, " ")
		match := false
		for _, a := range usrAliases(p) {
			if name == a {
				match = true
			}
		}
		if !match {
			continue
		}
		for _, kv := range f[1:] {
			if strings.HasPrefix(kv, "sha256digest=") {
				want = strings.TrimPrefix(kv, "sha256digest=")
			}
		}
	}
	if want == "" {
		return rs.IntegrityUnverifiable
	}
	sum, ok := r.fileHash(p, newSHA256())
	return integrity(ok, ok && hex.EncodeToString(sum) == want)
}

// verifyRPM compara con los FileDigests de la base rpm (algoritmo del header).
func (r *Resolver) verifyRPM(p, pkg string) string {
	var e rpmEntry
	found := false
	if r.RPMFiles != nil {
		files, algo, err := r.RPMFiles(pkg)
		if err != nil {
			return rs.IntegrityUnverifiable
		}
		for _, a := range usrAliases(p) {
			if d, ok := files[a]; ok {
				e, found = rpmEntry{d, algo}, true
			}
		}
	} else {
		r.loadRPM()
		r.mu.Lock()
		for _, a := range usrAliases(p) {
			if x, ok := r.rpm[a]; ok {
				e, found = x, true
			}
		}
		r.mu.Unlock()
	}
	if !found || e.digest == "" {
		return rs.IntegrityUnverifiable
	}
	sum, ok := r.fileHash(p, rpmHash(e.algo))
	return integrity(ok, ok && hex.EncodeToString(sum) == strings.ToLower(e.digest))
}

func (r *Resolver) loadRPM() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.rpmDone {
		return
	}
	r.rpmDone = true
	r.rpm = map[string]rpmEntry{}
	for _, p := range []string{"/var/lib/rpm/rpmdb.sqlite", "/usr/lib/sysimage/rpm/rpmdb.sqlite", "/var/lib/rpm/Packages.db",
		"/usr/lib/sysimage/rpm/Packages.db", "/var/lib/rpm/Packages"} {
		if !r.FS.Exists(p) {
			continue
		}
		db, err := rpmdb.Open(r.FS.Real(p))
		if err != nil {
			return
		}
		defer func() { _ = db.Close() }()
		pkgs, err := db.ListPackages()
		if err != nil {
			return
		}
		for _, pk := range pkgs {
			files, err := pk.InstalledFiles()
			if err != nil {
				continue
			}
			for _, f := range files {
				r.rpm[f.Path] = rpmEntry{f.Digest, int(pk.DigestAlgorithm)}
			}
		}
		return
	}
}
