package inventory

import (
	"bufio"
	"bytes"
	"context"
	"path"
	"strings"

	rpmdb "github.com/erikvarga/go-rpmdb/pkg"

	"server-analytic/internal/sysfs"
)

func collectOS(ctx context.Context, fs *sysfs.FS, eco string, res *Result) {
	if fs.Exists("/var/lib/dpkg/status") {
		res.Managers = append(res.Managers, "dpkg")
		res.OS = append(res.OS, parseDpkg(fs, eco)...)
		ownersDpkg(fs, res.FileOwner)
	}
	if fs.Exists("/lib/apk/db/installed") {
		res.Managers = append(res.Managers, "apk")
		res.OS = append(res.OS, parseAPK(fs, eco, res.FileOwner)...)
	}
	if fs.Exists("/var/lib/pacman/local") {
		res.Managers = append(res.Managers, "pacman")
		res.OS = append(res.OS, parsePacman(fs, eco, res.FileOwner)...)
	}
	if p := rpmDBPath(fs); p != "" {
		res.Managers = append(res.Managers, "rpm")
		comps, err := parseRPM(fs, p, eco, res.FileOwner)
		if err != nil {
			res.Errors = append(res.Errors, "rpm: "+err.Error())
		}
		res.OS = append(res.OS, comps...)
	}
	_ = ctx
}

// parseDpkg lee /var/lib/dpkg/status (solo paquetes "install ok installed").
func parseDpkg(fs *sysfs.FS, eco string) []Component {
	b, err := fs.ReadFileMax("/var/lib/dpkg/status", 256<<20)
	if err != nil {
		return nil
	}
	var out []Component
	for _, para := range bytes.Split(b, []byte("\n\n")) {
		f := debFields(para)
		if f["Package"] == "" || !strings.HasSuffix(f["Status"], "installed") || strings.Contains(f["Status"], "not-installed") {
			continue
		}
		c := newComp(f["Package"], f["Version"], eco, "deb", "os", "/var/lib/dpkg/status")
		if src := f["Source"]; src != "" {
			// "Source: samba (2:4.23.6+dfsg-1)" → nombre y versión fuente para matching OSV.
			fields := strings.Fields(src)
			c.OwnerPackage = strPtr(fields[0])
			if len(fields) > 1 {
				c.SourceVersion = strings.Trim(fields[1], "()")
			}
		}
		out = append(out, c)
	}
	return out
}

func debFields(para []byte) map[string]string {
	m := map[string]string{}
	var last string
	for _, line := range strings.Split(string(para), "\n") {
		if line == "" {
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			if last != "" {
				m[last] += "\n" + strings.TrimSpace(line)
			}
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		last = k
		m[k] = strings.TrimSpace(v)
	}
	return m
}

// ownersDpkg lee /var/lib/dpkg/info/*.list.
func ownersDpkg(fs *sysfs.FS, m map[string]string) {
	for _, list := range fs.Glob("/var/lib/dpkg/info/*.list") {
		pkg := strings.SplitN(strings.TrimSuffix(path.Base(list), ".list"), ":", 2)[0]
		b, err := fs.ReadFileMax(list, 32<<20)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(bytes.NewReader(b))
		sc.Buffer(make([]byte, 64*1024), 1<<20)
		for sc.Scan() {
			if p := strings.TrimSpace(sc.Text()); p != "" && p != "/." {
				m[p] = pkg
			}
		}
	}
	addMergedUsr(m)
}

// addMergedUsr agrega alias /usr/bin ↔ /bin para sistemas con /usr unificado.
func addMergedUsr(m map[string]string) {
	add := map[string]string{}
	for p, pkg := range m {
		for _, pre := range []string{"/bin/", "/sbin/", "/lib/", "/lib64/"} {
			if strings.HasPrefix(p, pre) {
				add["/usr"+p] = pkg
			}
		}
		if strings.HasPrefix(p, "/usr/") {
			for _, pre := range []string{"/usr/bin/", "/usr/sbin/", "/usr/lib/", "/usr/lib64/"} {
				if strings.HasPrefix(p, pre) {
					add[strings.TrimPrefix(p, "/usr")] = pkg
				}
			}
		}
	}
	for k, v := range add {
		if _, ok := m[k]; !ok {
			m[k] = v
		}
	}
}

// parseAPK lee /lib/apk/db/installed (P: paquete, V: versión, o: origen, F: dir, R: archivo).
func parseAPK(fs *sysfs.FS, eco string, owners map[string]string) []Component {
	b, err := fs.ReadFileMax("/lib/apk/db/installed", 128<<20)
	if err != nil {
		return nil
	}
	var out []Component
	var name, ver, origin, dir string
	flush := func() {
		if name != "" {
			c := newComp(name, ver, eco, "apk", "os", "/lib/apk/db/installed")
			if origin != "" && origin != name {
				c.OwnerPackage = strPtr(origin)
			}
			out = append(out, c)
		}
		name, ver, origin, dir = "", "", "", ""
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			flush()
			continue
		}
		if len(line) < 2 || line[1] != ':' {
			continue
		}
		v := line[2:]
		switch line[0] {
		case 'P':
			name = v
		case 'V':
			ver = v
		case 'o':
			origin = v
		case 'F':
			dir = v
		case 'R':
			owners["/"+path.Join(dir, v)] = name
		}
	}
	flush()
	return out
}

// parsePacman lee /var/lib/pacman/local/*/desc y files.
func parsePacman(fs *sysfs.FS, eco string, owners map[string]string) []Component {
	if eco == "" {
		eco = "Arch Linux"
	}
	var out []Component
	for _, d := range fs.Glob("/var/lib/pacman/local/*/desc") {
		b, err := fs.ReadFileMax(d, 1<<20)
		if err != nil {
			continue
		}
		name, ver := pacmanField(b, "%NAME%"), pacmanField(b, "%VERSION%")
		if name == "" {
			continue
		}
		out = append(out, newComp(name, ver, eco, "alpm", "os", d))
		if fb, err := fs.ReadFileMax(path.Join(path.Dir(d), "files"), 32<<20); err == nil {
			in := false
			for _, line := range strings.Split(string(fb), "\n") {
				line = strings.TrimSpace(line)
				if strings.HasPrefix(line, "%") {
					in = line == "%FILES%"
					continue
				}
				if in && line != "" && !strings.HasSuffix(line, "/") {
					owners["/"+line] = name
				}
			}
		}
	}
	addMergedUsr(owners)
	return out
}

func pacmanField(desc []byte, key string) string {
	lines := strings.Split(string(desc), "\n")
	for i, l := range lines {
		if strings.TrimSpace(l) == key && i+1 < len(lines) {
			return strings.TrimSpace(lines[i+1])
		}
	}
	return ""
}

func rpmDBPath(fs *sysfs.FS) string {
	for _, p := range []string{
		"/var/lib/rpm/rpmdb.sqlite", "/usr/lib/sysimage/rpm/rpmdb.sqlite",
		"/var/lib/rpm/Packages.db", "/usr/lib/sysimage/rpm/Packages.db",
		"/var/lib/rpm/Packages",
	} {
		if fs.Exists(p) {
			return p
		}
	}
	return ""
}

// parseRPM lee la base rpm (sqlite, ndb o bdb) con go-rpmdb (Go puro, sin red).
func parseRPM(fs *sysfs.FS, p, eco string, owners map[string]string) ([]Component, error) {
	db, err := rpmdb.Open(fs.Real(p))
	if err != nil {
		return nil, err
	}
	defer func() { _ = db.Close() }()
	pkgs, err := db.ListPackages()
	if err != nil {
		return nil, err
	}
	var out []Component
	for _, pkg := range pkgs {
		if pkg.Name == "gpg-pubkey" {
			continue
		}
		ver := pkg.Version + "-" + pkg.Release
		if pkg.EpochNum() > 0 {
			ver = itoa(pkg.EpochNum()) + ":" + ver
		}
		c := newComp(pkg.Name, ver, eco, "rpm", "os", p)
		if pkg.SourceRpm != "" {
			c.OwnerPackage = strPtr(srcName(pkg.SourceRpm))
		}
		out = append(out, c)
		if files, err := pkg.InstalledFiles(); err == nil {
			for _, f := range files {
				owners[f.Path] = pkg.Name
			}
		}
	}
	addMergedUsr(owners)
	return out, nil
}

// srcName extrae el nombre de "openssl-3.0.7-25.el9.src.rpm".
func srcName(s string) string {
	s = strings.TrimSuffix(s, ".src.rpm")
	for i := 0; i < 2; i++ {
		if j := strings.LastIndex(s, "-"); j > 0 {
			s = s[:j]
		}
	}
	return s
}

func strPtr(s string) *string { return &s }

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
