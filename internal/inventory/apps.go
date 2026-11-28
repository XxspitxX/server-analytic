package inventory

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"debug/buildinfo"
	"encoding/json"
	"encoding/xml"
	iofs "io/fs"
	"path"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"
	"golang.org/x/mod/modfile"

	"server-analytic/internal/sysfs"
)

// Directorios que no se recorren al buscar manifiestos.
var skipDirs = map[string]bool{
	"node_modules": true, ".git": true, ".hg": true, ".svn": true, "__pycache__": true,
	".cache": true, ".npm": true, ".cargo": true, ".rustup": true, ".m2": true, ".gradle": true, ".pub-cache": true,
	"proc": true, "sys": true, "dev": true, ".Trash": true, "Library": false,
}

const maxManifest = 32 << 20

func collectApps(ctx context.Context, fs *sysfs.FS, roots []string, maxDepth int, exclude []string, res *Result) {
	seen := map[string]bool{}
	sdk := map[string]string{} // carpeta → raíz de la instalación de Go que la contiene ("" = ninguna)
	add := func(cs []Component) {
		for _, c := range cs {
			k := c.Ecosystem + "|" + c.Name + "|" + c.Version + "|" + strings.Join(c.Locations, ",")
			if !seen[k] {
				seen[k] = true
				res.App = append(res.App, c)
			}
		}
	}
	for _, root := range roots {
		if !fs.Exists(root) {
			continue
		}
		base := strings.Count(path.Clean(root), "/")
		_ = fs.WalkDir(root, func(p string, d iofs.DirEntry, err error) error {
			if ctx.Err() != nil {
				return iofs.SkipAll
			}
			if err != nil {
				return nil
			}
			if excluded(p, exclude) {
				if d.IsDir() {
					return iofs.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				if p != root && (skipDirs[d.Name()] || strings.Count(p, "/")-base > maxDepth) {
					return iofs.SkipDir
				}
				// Caché de módulos de Go: no son proyectos del servidor (spec 006).
				if d.Name() == "mod" && path.Base(path.Dir(p)) == "pkg" {
					return iofs.SkipDir
				}
				return nil
			}
			if d.Type()&iofs.ModeSymlink != 0 {
				return nil
			}
			name := d.Name()
			var cs []Component
			switch {
			case name == "package-lock.json" || name == "npm-shrinkwrap.json":
				cs = parsePackageLock(fs, p)
			case name == "yarn.lock":
				cs = parseYarnLock(fs, p)
			case name == "pnpm-lock.yaml":
				cs = parsePnpmLock(fs, p)
			case name == "requirements.txt" || (strings.HasPrefix(name, "requirements") && strings.HasSuffix(name, ".txt")):
				cs = parseRequirements(fs, p)
			case name == "poetry.lock":
				cs = parseTOMLPackages(fs, p, "PyPI", "pypi")
			case name == "Pipfile.lock":
				cs = parsePipfileLock(fs, p)
			case name == "METADATA" && strings.HasSuffix(path.Dir(p), ".dist-info"):
				cs = parseDistInfo(fs, p)
			case name == "Cargo.lock":
				cs = parseTOMLPackages(fs, p, "crates.io", "cargo")
			case name == "Gemfile.lock":
				cs = parseGemfileLock(fs, p)
			case name == "composer.lock":
				cs = parseComposerLock(fs, p)
			case name == "packages.lock.json":
				cs = parseNuGetLock(fs, p)
			case strings.HasSuffix(name, ".deps.json"):
				cs = parseDepsJSON(fs, p)
			case name == "pom.xml":
				cs = parsePom(fs, p)
			case name == "pubspec.lock":
				cs = parsePubspecLock(fs, p)
			case name == "go.mod" && !strings.Contains(p, "/vendor/"):
				cs = parseGoMod(fs, p)
				if mp := modfile.ModulePath(read(fs, p)); mp != "" {
					res.goModules[mp] = path.Dir(p)
				}
			case strings.HasSuffix(name, ".jar") || strings.HasSuffix(name, ".war") || strings.HasSuffix(name, ".ear"):
				cs = parseJar(fs, p)
			default:
				if info, err := d.Info(); err == nil && info.Mode()&0o111 != 0 && info.Size() > 512*1024 && info.Size() < 300<<20 {
					cs = parseGoBinary(fs, p)
				} else if strings.HasSuffix(name, ".exe") {
					cs = parseGoBinary(fs, p)
				}
			}
			if cs != nil {
				res.AppFilesScanned++
				markOrigin(fs, cs, p, originOf(name), sdk)
				add(cs)
			}
			return nil
		})
	}
}

func excluded(p string, dirs []string) bool {
	for _, d := range dirs {
		if d != "" && (p == d || strings.HasPrefix(p, strings.TrimSuffix(d, "/")+"/")) {
			return true
		}
	}
	return false
}

func read(fs *sysfs.FS, p string) []byte {
	b, err := fs.ReadFileMax(p, maxManifest)
	if err != nil {
		return nil
	}
	return b
}

func app(name, version, eco, purlType, loc string) Component {
	return newComp(name, strings.TrimSpace(version), eco, purlType, "app", loc)
}

// npm

func parsePackageLock(fs *sysfs.FS, p string) []Component {
	var lock struct {
		Packages map[string]struct {
			Version string `json:"version"`
			Name    string `json:"name"`
			Link    bool   `json:"link"`
		} `json:"packages"`
		Dependencies map[string]json.RawMessage `json:"dependencies"`
	}
	if json.Unmarshal(read(fs, p), &lock) != nil {
		return nil
	}
	out := []Component{}
	if len(lock.Packages) > 0 {
		for k, v := range lock.Packages {
			if k == "" || v.Link || v.Version == "" {
				continue
			}
			name := v.Name
			if name == "" {
				i := strings.LastIndex(k, "node_modules/")
				name = k[i+len("node_modules/"):]
			}
			out = append(out, app(name, v.Version, "npm", "npm", p))
		}
		return out
	}
	var walk func(map[string]json.RawMessage)
	walk = func(deps map[string]json.RawMessage) {
		for name, raw := range deps {
			var d struct {
				Version      string                     `json:"version"`
				Dependencies map[string]json.RawMessage `json:"dependencies"`
			}
			if json.Unmarshal(raw, &d) == nil && d.Version != "" {
				out = append(out, app(name, d.Version, "npm", "npm", p))
				walk(d.Dependencies)
			}
		}
	}
	walk(lock.Dependencies)
	return out
}

var reYarnHeader = regexp.MustCompile(`^"?(@?[^@\s"]+)@`)

func parseYarnLock(fs *sysfs.FS, p string) []Component {
	out := []Component{}
	var cur string
	sc := bufio.NewScanner(bytes.NewReader(read(fs, p)))
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if line[0] != ' ' {
			if m := reYarnHeader.FindStringSubmatch(line); m != nil {
				cur = m[1]
			} else {
				cur = ""
			}
			continue
		}
		t := strings.TrimSpace(line)
		if cur != "" && (strings.HasPrefix(t, "version ") || strings.HasPrefix(t, "version:")) {
			v := strings.Trim(strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(t, "version:"), "version")), `"`)
			out = append(out, app(cur, v, "npm", "npm", p))
			cur = ""
		}
	}
	return out
}

var rePnpm = regexp.MustCompile(`^\s{2}'?/?(@?[^@\s(']+)[@/]([0-9][^:('\s]*)`)

func parsePnpmLock(fs *sysfs.FS, p string) []Component {
	out := []Component{}
	inPackages := false
	for _, line := range strings.Split(string(read(fs, p)), "\n") {
		if !strings.HasPrefix(line, " ") {
			inPackages = strings.HasPrefix(line, "packages:")
			continue
		}
		if inPackages {
			if m := rePnpm.FindStringSubmatch(line); m != nil {
				out = append(out, app(m[1], m[2], "npm", "npm", p))
			}
		}
	}
	return out
}

// Python

var reReq = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*==\s*([A-Za-z0-9.*+!_-]+)`)

func parseRequirements(fs *sysfs.FS, p string) []Component {
	out := []Component{}
	for _, raw := range strings.Split(string(read(fs, p)), "\n") {
		line := strings.TrimSpace(strings.SplitN(raw, "#", 2)[0])
		if m := reReq.FindStringSubmatch(line); m != nil {
			c := app(normPy(m[1]), m[3], "PyPI", "pypi", p)
			c.ManifestLine = strings.TrimSpace(raw)
			out = append(out, c)
		}
	}
	return out
}

func parsePipfileLock(fs *sysfs.FS, p string) []Component {
	var lock map[string]map[string]struct {
		Version string `json:"version"`
	}
	if json.Unmarshal(read(fs, p), &lock) != nil {
		return nil
	}
	out := []Component{}
	for _, sec := range []string{"default", "develop"} {
		for name, v := range lock[sec] {
			if ver := strings.TrimPrefix(v.Version, "=="); ver != "" {
				out = append(out, app(normPy(name), ver, "PyPI", "pypi", p))
			}
		}
	}
	return out
}

func parseDistInfo(fs *sysfs.FS, p string) []Component {
	var name, ver string
	for _, line := range strings.Split(string(read(fs, p)), "\n") {
		if line == "" {
			break
		}
		if v, ok := strings.CutPrefix(line, "Name: "); ok {
			name = strings.TrimSpace(v)
		} else if v, ok := strings.CutPrefix(line, "Version: "); ok {
			ver = strings.TrimSpace(v)
		}
	}
	if name == "" || ver == "" {
		return nil
	}
	return []Component{app(normPy(name), ver, "PyPI", "pypi", p)}
}

func normPy(n string) string {
	return strings.ToLower(regexp.MustCompile(`[-_.]+`).ReplaceAllString(n, "-"))
}

// parseTOMLPackages lee bloques [[package]] con name/version (poetry.lock, Cargo.lock).
func parseTOMLPackages(fs *sysfs.FS, p, eco, purlType string) []Component {
	out := []Component{}
	var name, ver string
	flush := func() {
		if name != "" && ver != "" {
			n := name
			if eco == "PyPI" {
				n = normPy(n)
			}
			out = append(out, app(n, ver, eco, purlType, p))
		}
		name, ver = "", ""
	}
	for _, line := range strings.Split(string(read(fs, p)), "\n") {
		t := strings.TrimSpace(line)
		if t == "[[package]]" {
			flush()
			continue
		}
		if strings.HasPrefix(t, "[") {
			flush()
			continue
		}
		if k, v, ok := strings.Cut(t, "="); ok {
			k, v = strings.TrimSpace(k), strings.Trim(strings.TrimSpace(v), `"`)
			switch k {
			case "name":
				name = v
			case "version":
				ver = v
			}
		}
	}
	flush()
	return out
}

// Ruby

var reGem = regexp.MustCompile(`^ {4}([A-Za-z0-9_.-]+) \(([^)]+)\)$`)

func parseGemfileLock(fs *sysfs.FS, p string) []Component {
	out := []Component{}
	inSpecs := false
	for _, line := range strings.Split(string(read(fs, p)), "\n") {
		if strings.TrimSpace(line) == "specs:" {
			inSpecs = true
			continue
		}
		if line != "" && line[0] != ' ' {
			inSpecs = false
		}
		if inSpecs {
			if m := reGem.FindStringSubmatch(line); m != nil {
				ver := strings.SplitN(m[2], "-", 2)[0] // quitar plataforma
				out = append(out, app(m[1], ver, "RubyGems", "gem", p))
			}
		}
	}
	return out
}

// PHP

func parseComposerLock(fs *sysfs.FS, p string) []Component {
	var lock struct {
		Packages    []struct{ Name, Version string } `json:"packages"`
		PackagesDev []struct{ Name, Version string } `json:"packages-dev"`
	}
	if json.Unmarshal(read(fs, p), &lock) != nil {
		return nil
	}
	out := []Component{}
	for _, pk := range append(lock.Packages, lock.PackagesDev...) {
		out = append(out, app(pk.Name, strings.TrimPrefix(pk.Version, "v"), "Packagist", "composer", p))
	}
	return out
}

// .NET

func parseNuGetLock(fs *sysfs.FS, p string) []Component {
	var lock struct {
		Dependencies map[string]map[string]struct {
			Resolved string `json:"resolved"`
			Type     string `json:"type"`
		} `json:"dependencies"`
	}
	if json.Unmarshal(read(fs, p), &lock) != nil {
		return nil
	}
	out := []Component{}
	for _, fw := range lock.Dependencies {
		for name, d := range fw {
			if d.Resolved != "" && d.Type != "Project" {
				out = append(out, app(name, d.Resolved, "NuGet", "nuget", p))
			}
		}
	}
	return out
}

func parseDepsJSON(fs *sysfs.FS, p string) []Component {
	var deps struct {
		Libraries map[string]struct {
			Type string `json:"type"`
		} `json:"libraries"`
	}
	if json.Unmarshal(read(fs, p), &deps) != nil {
		return nil
	}
	out := []Component{}
	for k, v := range deps.Libraries {
		if v.Type != "package" {
			continue
		}
		if name, ver, ok := strings.Cut(k, "/"); ok {
			out = append(out, app(name, ver, "NuGet", "nuget", p))
		}
	}
	return out
}

// Java

type pomDep struct {
	GroupID    string `xml:"groupId"`
	ArtifactID string `xml:"artifactId"`
	Version    string `xml:"version"`
}

func parsePom(fs *sysfs.FS, p string) []Component {
	var pom struct {
		Dependencies []pomDep `xml:"dependencies>dependency"`
	}
	if xml.Unmarshal(read(fs, p), &pom) != nil {
		return nil
	}
	out := []Component{}
	for _, d := range pom.Dependencies {
		if d.Version == "" || strings.Contains(d.Version, "${") {
			continue // versiones por propiedad/BOM no resolubles sin red
		}
		out = append(out, app(d.GroupID+":"+d.ArtifactID, d.Version, "Maven", "maven", p))
	}
	return out
}

func parseJar(fs *sysfs.FS, p string) []Component {
	st, err := fs.Stat(p)
	if err != nil || st.Size() > 200<<20 {
		return nil
	}
	zr, err := zip.OpenReader(fs.Real(p))
	if err != nil {
		return nil
	}
	defer func() { _ = zr.Close() }()
	out := []Component{}
	for _, f := range zr.File {
		if !strings.HasPrefix(f.Name, "META-INF/maven/") || !strings.HasSuffix(f.Name, "/pom.properties") || f.UncompressedSize64 > 1<<20 {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			continue
		}
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(rc)
		_ = rc.Close()
		props := map[string]string{}
		for _, line := range strings.Split(buf.String(), "\n") {
			if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
				props[k] = v
			}
		}
		if props["groupId"] != "" && props["artifactId"] != "" && props["version"] != "" {
			out = append(out, app(props["groupId"]+":"+props["artifactId"], props["version"], "Maven", "maven", p))
		}
	}
	return out
}

// Go

func parseGoBinary(fs *sysfs.FS, p string) []Component {
	f, err := fs.Open(p)
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	var magic [4]byte
	if _, err := f.Read(magic[:]); err != nil {
		return nil
	}
	isExec := bytes.Equal(magic[:], []byte("\x7fELF")) || bytes.Equal(magic[:2], []byte("MZ")) ||
		bytes.Equal(magic[:], []byte{0xcf, 0xfa, 0xed, 0xfe}) || bytes.Equal(magic[:], []byte{0xce, 0xfa, 0xed, 0xfe})
	if !isExec {
		return nil
	}
	bi, err := buildinfo.Read(f)
	if err != nil {
		return nil
	}
	out := []Component{}
	if gv := strings.TrimPrefix(bi.GoVersion, "go"); gv != "" {
		out = append(out, app("stdlib", gv, "Go", "golang", p))
	}
	defer func() {
		for i := range out {
			out[i].MainModule = bi.Main.Path
		}
	}()
	for _, d := range bi.Deps {
		m := d
		if d.Replace != nil {
			m = d.Replace
		}
		if m.Version == "" || m.Version == "(devel)" {
			continue
		}
		out = append(out, app(m.Path, strings.TrimPrefix(m.Version, "v"), "Go", "golang", p))
	}
	return out
}

// Pub (Flutter/Dart): pubspec.lock. Solo los paquetes "hosted" (spec 006, research R10).
func parsePubspecLock(fs *sysfs.FS, p string) []Component {
	b := read(fs, p)
	if b == nil {
		return nil
	}
	var lock struct {
		Packages map[string]struct {
			Source  string `yaml:"source"`
			Version string `yaml:"version"`
		} `yaml:"packages"`
	}
	if yaml.Unmarshal(b, &lock) != nil {
		return nil
	}
	out := []Component{}
	for name, pk := range lock.Packages {
		if pk.Source != "hosted" || pk.Version == "" {
			continue
		}
		out = append(out, app(name, pk.Version, "Pub", "pub", p))
	}
	return out
}

// Go fuente: go.mod (bloques require completos desde Go 1.17). Se aplican replace y
// exclude; los replace a rutas locales se ignoran (spec 006, research R10).
func parseGoMod(fs *sysfs.FS, p string) []Component {
	b := read(fs, p)
	if b == nil {
		return nil
	}
	mf, err := modfile.Parse(p, b, nil)
	if err != nil {
		return nil
	}
	excluded := map[string]bool{}
	for _, e := range mf.Exclude {
		excluded[e.Mod.Path+"@"+e.Mod.Version] = true
	}
	out := []Component{}
	for _, r := range mf.Require {
		m := r.Mod
		if excluded[m.Path+"@"+m.Version] {
			continue
		}
		local := false
		for _, rep := range mf.Replace {
			if rep.Old.Path == m.Path && (rep.Old.Version == "" || rep.Old.Version == m.Version) {
				if rep.New.Version == "" {
					local = true
				} else {
					m = rep.New
				}
			}
		}
		if local || m.Version == "" {
			continue
		}
		c := app(m.Path, strings.TrimPrefix(m.Version, "v"), "Go", "golang", p)
		if mf.Module != nil {
			c.ModulePath = mf.Module.Mod.Path
		}
		out = append(out, c)
	}
	return out
}
