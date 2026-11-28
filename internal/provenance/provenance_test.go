package provenance

import (
	"bytes"
	"compress/gzip"
	"crypto/md5" // #nosec G501 -- fixture dpkg
	"crypto/sha1" // #nosec G505 -- fixtures apk/Maven
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/mod/sumdb/dirhash"

	"server-analytic/internal/sysfs"
	rs "server-analytic/pkg/reportschema"
)

type fx struct {
	t    *testing.T
	root string
}

func newFx(t *testing.T) *fx { return &fx{t: t, root: t.TempDir()} }

func (f *fx) write(p string, data string) {
	f.t.Helper()
	full := filepath.Join(f.root, p)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(data), 0o644); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fx) tamper(p string) { f.write(p, "MODIFICADO") }

func (f *fx) resolver(owners map[string]string) *Resolver {
	return &Resolver{FS: sysfs.Dir(f.root), OSOwners: owners, OSVersions: map[string]string{"tree": "2.1.0-1", "busybox": "1.36", "bash": "5.2-1"}}
}

func hexSum(h []byte) string { return hex.EncodeToString(h) }

func expect(t *testing.T, name string, o Owner, kind, integ string) {
	t.Helper()
	if o.Kind != kind || o.Integrity != integ {
		t.Fatalf("%s: kind=%s integrity=%s, se esperaba %s/%s (%+v)", name, o.Kind, o.Integrity, kind, integ, o)
	}
}

func TestDpkg(t *testing.T) {
	f := newFx(t)
	f.write("var/lib/dpkg/status", "Package: tree\n")
	f.write("usr/bin/tree", "binario-tree")
	f.write("usr/bin/tree2", "binario-2")
	sum := md5.Sum([]byte("binario-tree")) // #nosec G401
	sum2 := md5.Sum([]byte("binario-2"))   // #nosec G401
	f.write("var/lib/dpkg/info/tree.md5sums", hexSum(sum[:])+"  usr/bin/tree\n"+hexSum(sum2[:])+"  usr/bin/tree2\n")
	r := f.resolver(map[string]string{"/usr/bin/tree": "tree", "/usr/bin/tree2": "tree"})
	o := r.Resolve("/usr/bin/tree")
	expect(t, "dpkg ok", o, rs.OwnerOSPackage, rs.IntegrityVerified)
	if o.Name != "tree" || o.Version != "2.1.0-1" || o.Ecosystem != "debian" {
		t.Fatalf("%+v", o)
	}
	f.tamper("usr/bin/tree2")
	expect(t, "dpkg modificado", r.Resolve("/usr/bin/tree2"), rs.OwnerOSPackage, rs.IntegrityModified)
}

func TestAPK(t *testing.T) {
	f := newFx(t)
	f.write("bin/busybox", "bb")
	f.write("bin/other", "oo")
	z := func(s string) string { h := sha1.Sum([]byte(s)); return "Q1" + base64.StdEncoding.EncodeToString(h[:]) } // #nosec G401
	f.write("lib/apk/db/installed", "P:busybox\nV:1.36\nF:bin\nR:busybox\nZ:"+z("bb")+"\nR:other\nZ:"+z("oo")+"\n\n")
	r := f.resolver(map[string]string{"/bin/busybox": "busybox", "/bin/other": "busybox"})
	expect(t, "apk ok", r.Resolve("/bin/busybox"), rs.OwnerOSPackage, rs.IntegrityVerified)
	f.tamper("bin/other")
	expect(t, "apk modificado", r.Resolve("/bin/other"), rs.OwnerOSPackage, rs.IntegrityModified)
}

func TestPacman(t *testing.T) {
	f := newFx(t)
	f.write("usr/bin/bash", "bash-bin")
	f.write("usr/bin/sh", "sh-bin")
	s1, s2 := sha256.Sum256([]byte("bash-bin")), sha256.Sum256([]byte("sh-bin"))
	var gz bytes.Buffer
	w := gzip.NewWriter(&gz)
	fmt.Fprintf(w, "#mtree\n/set type=file uid=0 gid=0 mode=644\n./usr/bin/bash time=1.0 size=8 sha256digest=%s\n./usr/bin/sh time=1.0 sha256digest=%s\n", hexSum(s1[:]), hexSum(s2[:]))
	_ = w.Close()
	f.write("var/lib/pacman/local/bash-5.2-1/desc", "%NAME%\nbash\n\n%VERSION%\n5.2-1\n")
	f.write("var/lib/pacman/local/bash-5.2-1/mtree", gz.String())
	r := f.resolver(map[string]string{"/usr/bin/bash": "bash", "/usr/bin/sh": "bash"})
	expect(t, "pacman ok", r.Resolve("/usr/bin/bash"), rs.OwnerOSPackage, rs.IntegrityVerified)
	f.tamper("usr/bin/sh")
	expect(t, "pacman modificado", r.Resolve("/usr/bin/sh"), rs.OwnerOSPackage, rs.IntegrityModified)
}

func TestRPMInjected(t *testing.T) {
	f := newFx(t)
	f.write("usr/bin/curl", "curl-bin")
	f.write("usr/bin/curl2", "curl-2")
	s1, s2 := sha256.Sum256([]byte("curl-bin")), sha256.Sum256([]byte("curl-2"))
	r := f.resolver(map[string]string{"/usr/bin/curl": "curl", "/usr/bin/curl2": "curl"})
	r.RPMFiles = func(string) (map[string]string, int, error) {
		return map[string]string{"/usr/bin/curl": hexSum(s1[:]), "/usr/bin/curl2": hexSum(s2[:])}, 8, nil
	}
	o := r.Resolve("/usr/bin/curl")
	expect(t, "rpm ok", o, rs.OwnerOSPackage, rs.IntegrityVerified)
	if o.Ecosystem != "rpm" {
		t.Fatal(o.Ecosystem)
	}
	f.tamper("usr/bin/curl2")
	expect(t, "rpm modificado", r.Resolve("/usr/bin/curl2"), rs.OwnerOSPackage, rs.IntegrityModified)
}

func TestPyPIRecord(t *testing.T) {
	f := newFx(t)
	site := "var/www/app/.venv/lib/python3.11/site-packages"
	f.write("var/www/app/requirements.txt", "Django==4.2.11\n")
	f.write(site+"/django/__init__.py", "VERSION = (4, 2, 11)\n")
	f.write(site+"/django/utils/x.py", "eval(base64_decode(\n")
	h := func(s string) string { x := sha256.Sum256([]byte(s)); return base64.RawURLEncoding.EncodeToString(x[:]) }
	f.write(site+"/Django-4.2.11.dist-info/RECORD", "django/__init__.py,sha256="+h("VERSION = (4, 2, 11)\n")+",21\n"+
		"django/utils/x.py,sha256="+h("eval(base64_decode(\n")+",20\nDjango-4.2.11.dist-info/RECORD,,\n")
	r := f.resolver(nil)
	o := r.Resolve("/" + site + "/django/utils/x.py")
	expect(t, "pypi ok", o, rs.OwnerDependency, rs.IntegrityVerified)
	if o.Name != "django" || o.Version != "4.2.11" || o.Project != "/var/www/app" || o.Ecosystem != "PyPI" {
		t.Fatalf("%+v", o)
	}
	f.tamper(site + "/django/utils/x.py")
	r = f.resolver(nil)
	expect(t, "pypi modificado", r.Resolve("/"+site+"/django/utils/x.py"), rs.OwnerDependency, rs.IntegrityModified)
	f.write(site+"/django/extra.php", "<?php")
	expect(t, "pypi archivo agregado", r.Resolve("/"+site+"/django/extra.php"), rs.OwnerDependency, rs.IntegrityModified)
}

func TestGoModuleCache(t *testing.T) {
	f := newFx(t)
	base := "root/go/pkg/mod"
	modDir := base + "/github.com/!foo/bar@v1.2.3"
	f.write(modDir+"/go.mod", "module github.com/Foo/bar\n")
	f.write(modDir+"/bar.go", "package bar\n")
	h, err := dirhash.HashDir(filepath.Join(f.root, modDir), "github.com/Foo/bar@v1.2.3", dirhash.Hash1)
	if err != nil {
		t.Fatal(err)
	}
	f.write(base+"/cache/download/github.com/!foo/bar/@v/v1.2.3.ziphash", h+"\n")
	r := f.resolver(nil)
	o := r.Resolve("/" + modDir + "/bar.go")
	expect(t, "go ok", o, rs.OwnerCache, rs.IntegrityVerified)
	if o.Name != "github.com/Foo/bar" || o.Version != "v1.2.3" || o.Project != "" {
		t.Fatalf("%+v", o)
	}
	f.tamper(modDir + "/bar.go")
	expect(t, "go modificado", r.Resolve("/"+modDir+"/bar.go"), rs.OwnerCache, rs.IntegrityModified)
}

func TestMaven(t *testing.T) {
	f := newFx(t)
	jar := "root/.m2/repository/org/example/lib/1.0/lib-1.0.jar"
	f.write(jar, "jar-bytes")
	s := sha1.Sum([]byte("jar-bytes")) // #nosec G401
	f.write(jar+".sha1", hexSum(s[:])+"  lib-1.0.jar\n")
	r := f.resolver(nil)
	o := r.Resolve("/" + jar)
	expect(t, "maven ok", o, rs.OwnerCache, rs.IntegrityVerified)
	if o.Name != "org.example:lib" || o.Version != "1.0" {
		t.Fatalf("%+v", o)
	}
	f.tamper(jar)
	expect(t, "maven modificado", r.Resolve("/"+jar), rs.OwnerCache, rs.IntegrityModified)
}

func TestCrates(t *testing.T) {
	f := newFx(t)
	f.write("srv/rs/Cargo.toml", "[package]\nname=\"app\"\n")
	f.write("srv/rs/vendor/serde/Cargo.toml", "[package]\nname = \"serde\"\nversion = \"1.0.200\"\n")
	f.write("srv/rs/vendor/serde/src/lib.rs", "pub fn x(){}")
	s := sha256.Sum256([]byte("pub fn x(){}"))
	f.write("srv/rs/vendor/serde/.cargo-checksum.json", `{"files":{"src/lib.rs":"`+hexSum(s[:])+`"},"package":"x"}`)
	r := f.resolver(nil)
	o := r.Resolve("/srv/rs/vendor/serde/src/lib.rs")
	expect(t, "crates ok", o, rs.OwnerDependency, rs.IntegrityVerified)
	if o.Name != "serde" || o.Version != "1.0.200" || o.Project != "/srv/rs" {
		t.Fatalf("%+v", o)
	}
	f.tamper("srv/rs/vendor/serde/src/lib.rs")
	expect(t, "crates modificado", r.Resolve("/srv/rs/vendor/serde/src/lib.rs"), rs.OwnerDependency, rs.IntegrityModified)
}

func TestPathOnlyEcosystems(t *testing.T) {
	f := newFx(t)
	f.write("srv/web/package.json", "{}")
	f.write("srv/web/node_modules/lodash/package.json", `{"version":"4.17.21"}`)
	f.write("srv/web/node_modules/lodash/index.js", "x")
	f.write("srv/web/node_modules/@scope/pkg/package.json", `{"version":"1.0.0"}`)
	f.write("srv/web/node_modules/@scope/pkg/lib/a.js", "x")
	f.write("root/.pub-cache/hosted/pub.dev/http-1.2.0/lib/http.dart", "x")
	f.write("srv/rb/Gemfile", "")
	f.write("srv/rb/vendor/bundle/ruby/3.2.0/gems/rack-3.0.8/lib/rack.rb", "x")
	f.write("root/.nuget/packages/newtonsoft.json/13.0.3/lib/x.dll", "x")
	f.write("srv/php/composer.json", "{}")
	f.write("srv/php/vendor/composer/installed.json", `{"packages":[{"name":"monolog/monolog","version":"v3.5.0"}]}`)
	f.write("srv/php/vendor/monolog/monolog/src/Logger.php", "x")
	r := f.resolver(nil)
	cases := []struct {
		p, kind, eco, name, ver, project string
	}{
		{"/srv/web/node_modules/lodash/index.js", rs.OwnerDependency, "npm", "lodash", "4.17.21", "/srv/web"},
		{"/srv/web/node_modules/@scope/pkg/lib/a.js", rs.OwnerDependency, "npm", "@scope/pkg", "1.0.0", "/srv/web"},
		{"/root/.pub-cache/hosted/pub.dev/http-1.2.0/lib/http.dart", rs.OwnerCache, "Pub", "http", "1.2.0", ""},
		{"/srv/rb/vendor/bundle/ruby/3.2.0/gems/rack-3.0.8/lib/rack.rb", rs.OwnerDependency, "RubyGems", "rack", "3.0.8", "/srv/rb"},
		{"/root/.nuget/packages/newtonsoft.json/13.0.3/lib/x.dll", rs.OwnerCache, "NuGet", "newtonsoft.json", "13.0.3", ""},
		{"/srv/php/vendor/monolog/monolog/src/Logger.php", rs.OwnerDependency, "Packagist", "monolog/monolog", "3.5.0", "/srv/php"},
	}
	for _, c := range cases {
		o := r.Resolve(c.p)
		if o.Kind != c.kind || o.Ecosystem != c.eco || o.Name != c.name || o.Version != c.ver || o.Project != c.project || o.Integrity != rs.IntegrityUnverifiable {
			t.Errorf("%s → %+v", c.p, o)
		}
	}
}

func TestNoOwner(t *testing.T) {
	f := newFx(t)
	f.write("tmp/.x/m", "x")
	if o := f.resolver(nil).Resolve("/tmp/.x/m"); o.Kind != rs.OwnerNone {
		t.Fatalf("%+v", o)
	}
}
