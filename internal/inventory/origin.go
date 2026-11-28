package inventory

// Origen, dueño y entorno de las dependencias de aplicaciones (spec 007, research R1–R3, R9).
// Todo se decide con lo que ya está en disco: no se ejecuta ningún gestor ni intérprete.

import (
	"path"
	"strings"

	"server-analytic/internal/sysfs"
	rs "server-analytic/pkg/reportschema"
)

// originOf devuelve el origen según el archivo que leyó el parser (R1).
func originOf(name string) string {
	switch {
	case name == "METADATA":
		return rs.OriginInstalled
	case strings.HasSuffix(name, ".jar") || strings.HasSuffix(name, ".war") || strings.HasSuffix(name, ".ear"),
		strings.HasSuffix(name, ".deps.json"):
		return rs.OriginBinary
	case isManifestName(name):
		return rs.OriginManifest
	}
	return rs.OriginBinary // ejecutables (binarios Go)
}

func isManifestName(name string) bool {
	switch name {
	case "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock",
		"Pipfile.lock", "Cargo.lock", "Gemfile.lock", "composer.lock", "packages.lock.json",
		"pom.xml", "pubspec.lock", "go.mod":
		return true
	}
	return strings.HasPrefix(name, "requirements") && strings.HasSuffix(name, ".txt")
}

// markOrigin fija el origen, la carpeta del proyecto y la marca de prueba de los componentes
// leídos de p. Las dependencias dentro de una instalación de Go son de origen toolchain.
func markOrigin(fs *sysfs.FS, cs []Component, p, origin string, sdk map[string]string) {
	root := goSDKRoot(fs, path.Dir(p), sdk)
	test := IsTestFixture(p)
	for i := range cs {
		cs[i].Origin = origin
		if root != "" {
			cs[i].Origin = rs.OriginToolchain
			cs[i].Owner = &rs.DepOwner{Kind: rs.OwnerToolchain, Name: "Go", Dir: root}
		} else if origin == rs.OriginManifest {
			cs[i].ProjectDir = path.Dir(p)
		}
		cs[i].TestFixture = test
	}
}

// goSDKRoot sube desde dir buscando la raíz de una instalación de Go (VERSION + src/go.mod +
// bin/go). Guarda el resultado por carpeta.
func goSDKRoot(fs *sysfs.FS, dir string, cache map[string]string) string {
	var walked []string
	root := ""
	for d := dir; d != "" && d != "/" && d != "."; d = path.Dir(d) {
		if r, ok := cache[d]; ok {
			root = r
			break
		}
		walked = append(walked, d)
		if fs.Exists(path.Join(d, "VERSION")) && fs.Exists(path.Join(d, "src", "go.mod")) &&
			(fs.Exists(path.Join(d, "bin", "go")) || fs.Exists(path.Join(d, "bin", "go.exe"))) {
			root = d
			break
		}
		if d == path.Dir(d) {
			break
		}
	}
	for _, w := range walked {
		cache[w] = root
	}
	return root
}

// testDirs son los nombres de carpeta que marcan archivos de prueba (R9).
var testDirs = map[string]bool{"testdata": true, "__fixtures__": true, "test-fixtures": true}

// IsTestFixture indica si la ruta está dentro de una carpeta de prueba: un segmento testdata,
// __fixtures__ o test-fixtures, o fixtures (en cualquier lugar, incluido bajo test/, tests/ o
// spec/).
func IsTestFixture(p string) bool {
	for _, seg := range strings.Split(path.Dir(p), "/") {
		if testDirs[seg] || seg == "fixtures" {
			return true
		}
	}
	return false
}

// resolveOrigins completa dueño, entorno y directa/transitiva de las dependencias (R2, R3, R5).
// Se llama al terminar de recolectar paquetes del SO y dependencias.
func resolveOrigins(fs *sysfs.FS, res *Result) {
	winApps := map[string]string{} // carpeta lógica → DisplayName
	for _, c := range res.OS {
		if c.InstallDir != "" && c.Name != "" {
			winApps[c.InstallDir] = c.Name
		}
	}
	direct := map[string]map[string]bool{} // archivo → nombres directos (nil = no se sabe)
	for i := range res.App {
		c := &res.App[i]
		loc := ""
		if len(c.Locations) > 0 {
			loc = c.Locations[0]
		}
		switch c.Origin {
		case rs.OriginBinary:
			if c.Owner == nil {
				c.Owner = ResolveOwner(fs, c, loc, res.FileOwner, res.goModules, winApps)
				if c.Owner.Kind == rs.OwnerSource {
					c.ProjectDir = c.Owner.Dir
				}
			}
		case rs.OriginInstalled:
			if c.Ecosystem == "PyPI" {
				c.Env, c.Owner = ResolveEnv(fs, loc, res.FileOwner)
				if c.Env != nil && c.Env.Kind == "broken" {
					c.ProjectDir = brokenProject(fs, c.Env.Root)
				}
			}
		case rs.OriginManifest:
			set, ok := direct[loc]
			if !ok {
				set = DirectSet(fs, loc)
				direct[loc] = set
			}
			if set != nil {
				d := set[directKey(c.Ecosystem, c.Name)]
				c.Direct = &d
			}
		}
	}
}

// --- dueño de un programa (R2) -------------------------------------------------------------

// ResolveOwner decide quién provee el programa p: paquete del SO, gestor de aplicaciones,
// código en el equipo o proveedor.
func ResolveOwner(fs *sysfs.FS, c *Component, p string, fileOwner, goModules, winApps map[string]string) *rs.DepOwner {
	if pkg := fileOwner[p]; pkg != "" {
		return &rs.DepOwner{Kind: rs.OwnerOSPackage, Name: pkg}
	}
	segs := strings.Split(strings.TrimPrefix(p, "/"), "/")
	// snap: /snap/<nombre>/<revisión>/...
	if len(segs) > 3 && segs[0] == "snap" {
		return &rs.DepOwner{Kind: rs.OwnerSnap, Name: segs[1], Dir: "/snap/" + segs[1], Scope: "system"}
	}
	// flatpak: .../flatpak/app/<id>/...
	for i := 0; i+2 < len(segs); i++ {
		if segs[i] == "flatpak" && segs[i+1] == "app" {
			scope := "system"
			if segs[0] == "home" || segs[0] == "root" {
				scope = "user"
			}
			return &rs.DepOwner{Kind: rs.OwnerFlatpak, Name: segs[i+2], Dir: "/" + path.Join(segs[:i+3]...), Scope: scope}
		}
	}
	// Homebrew: .../Cellar/<fórmula>/<versión>/...
	for i := 0; i+2 < len(segs); i++ {
		if segs[i] == "Cellar" {
			return &rs.DepOwner{Kind: rs.OwnerHomebrew, Name: segs[i+1], Dir: "/" + path.Join(segs[:i+2]...)}
		}
	}
	// Código en el equipo: módulo principal de un binario Go con su go.mod en el análisis.
	if c.MainModule != "" && c.MainModule != "command-line-arguments" {
		if dir, ok := goModules[c.MainModule]; ok {
			return &rs.DepOwner{Kind: rs.OwnerSource, Name: c.MainModule, Dir: dir}
		}
	}
	// .jar dentro de target/ o build/ de un proyecto Maven o Gradle.
	if strings.HasSuffix(p, ".jar") || strings.HasSuffix(p, ".war") || strings.HasSuffix(p, ".ear") {
		for d := path.Dir(p); d != "/" && d != "."; d = path.Dir(d) {
			if b := path.Base(d); b == "target" || b == "build" {
				proj := path.Dir(d)
				for _, m := range []string{"pom.xml", "build.gradle", "build.gradle.kts"} {
					if fs.Exists(path.Join(proj, m)) {
						return &rs.DepOwner{Kind: rs.OwnerSource, Name: path.Base(proj), Dir: proj}
					}
				}
				break
			}
		}
	}
	return vendorOwner(p, winApps)
}

// vendorOwner busca la carpeta de la aplicación del proveedor que instaló el programa.
func vendorOwner(p string, winApps map[string]string) *rs.DepOwner {
	best := ""
	for dir := range winApps {
		if strings.HasPrefix(p, dir+"/") && len(dir) > len(best) {
			best = dir
		}
	}
	if best != "" {
		return &rs.DepOwner{Kind: rs.OwnerVendor, Name: winApps[best], Dir: best}
	}
	segs := strings.Split(strings.TrimPrefix(p, "/"), "/")
	at := func(n int) *rs.DepOwner { // la aplicación es el segmento n
		if n < len(segs)-1 {
			return &rs.DepOwner{Kind: rs.OwnerVendor, Name: segs[n], Dir: "/" + path.Join(segs[:n+1]...)}
		}
		return nil
	}
	var o *rs.DepOwner
	switch {
	case len(segs) > 2 && segs[0] == "opt":
		o = at(1)
	case len(segs) > 2 && (segs[0] == "Applications"):
		o = at(1)
	case len(segs) > 2 && (segs[0] == "Program Files" || segs[0] == "Program Files (x86)"):
		o = at(1)
	case len(segs) > 5 && (segs[0] == "home" || segs[0] == "Users") && segs[2] == ".local" && segs[3] == "share":
		o = at(4)
	case len(segs) > 4 && segs[0] == "Users" && segs[2] == "Applications":
		o = at(3)
	case len(segs) > 6 && segs[0] == "Users" && segs[2] == "AppData" && segs[3] == "Local" && segs[4] == "Programs":
		o = at(5)
	}
	if o != nil {
		return o
	}
	// Cachés de gestores de paquetes: no son aplicaciones, se limpian.
	for i, s := range segs {
		if cacheDirs[s] && i < len(segs)-1 {
			return &rs.DepOwner{Kind: rs.OwnerCache, Name: s, Dir: "/" + path.Join(segs[:i+1]...)}
		}
		if s == ".cache" && i+1 < len(segs)-1 {
			return &rs.DepOwner{Kind: rs.OwnerCache, Name: ".cache/" + segs[i+1], Dir: "/" + path.Join(segs[:i+2]...)}
		}
	}
	dir := path.Dir(p)
	// Programas sueltos en una carpeta bin (~/.local/bin, ~/go/bin…): cada uno es su propia
	// aplicación.
	if b := path.Base(dir); b == "bin" || b == "sbin" {
		return &rs.DepOwner{Kind: rs.OwnerVendor, Name: path.Base(p), Dir: p}
	}
	return &rs.DepOwner{Kind: rs.OwnerVendor, Name: path.Base(dir), Dir: dir}
}

// cacheDirs son carpetas de caché de gestores de paquetes.
var cacheDirs = map[string]bool{".pnpm-store": true, "_cacache": true, ".yarn-cache": true, "UV_CACHE_DIR": true, "pip-cache": true}

// --- entorno de un paquete Python instalado (R3) -------------------------------------------

// ResolveEnv devuelve el entorno del paquete cuyo METADATA está en meta. Si el paquete es de
// un paquete del SO, el entorno es "system" y el dueño es ese paquete.
func ResolveEnv(fs *sysfs.FS, meta string, fileOwner map[string]string) (*rs.DepEnv, *rs.DepOwner) {
	site := path.Dir(path.Dir(meta)) // .../site-packages
	if b := path.Base(site); b != "site-packages" && b != "dist-packages" {
		return nil, nil
	}
	parent := path.Dir(site) // pythonX.Y (Unix) o Lib (Windows)
	winLayout := path.Base(parent) == "Lib"
	root := path.Dir(parent)
	pyver := ""
	if !winLayout {
		root = path.Dir(root) // <root>/lib/pythonX.Y
		pyver = strings.TrimPrefix(path.Base(parent), "python")
	}
	scope := "system"
	if userPath(meta) {
		scope = "user"
	}
	if pkg := ownerOf(fileOwner, meta, path.Dir(meta)); pkg != "" {
		return &rs.DepEnv{Kind: "system", Root: site, Scope: "system"}, &rs.DepOwner{Kind: rs.OwnerOSPackage, Name: pkg}
	}
	env := &rs.DepEnv{Root: root, Scope: scope}
	interp := func(cands ...string) string {
		for _, c := range cands {
			if fs.Exists(c) {
				return c
			}
		}
		return ""
	}
	unix := []string{path.Join(root, "bin", "python"), path.Join(root, "bin", "python3")}
	if pyver != "" {
		unix = append(unix, path.Join(root, "bin", "python"+pyver))
	}
	win := []string{path.Join(root, "Scripts", "python.exe"), path.Join(root, "python.exe")}
	switch {
	case fs.Exists(path.Join(root, "pyvenv.cfg")):
		env.Kind = "venv"
		env.Interpreter = interp(append(unix, win...)...)
	case fs.Exists(path.Join(root, "conda-meta")):
		env.Kind = "conda"
		env.Interpreter = interp(append(unix, path.Join(root, "python.exe"))...)
	case strings.Contains(root, "/.pyenv/versions/"):
		env.Kind = "pyenv"
		env.Interpreter = interp(unix...)
	case strings.Contains(root, "/Python.framework/Versions/"):
		env.Kind = "framework"
		env.Interpreter = interp(path.Join(root, "bin", "python3"), path.Join(root, "bin", "python"+pyver))
	case winLayout:
		env.Kind = "base"
		env.Interpreter = interp(path.Join(root, "python.exe"))
	case root == "/usr" && path.Base(site) == "dist-packages":
		// Python de la distribución (Debian/Ubuntu): lo gestiona el gestor de paquetes aunque
		// el inventario de paquetes no esté disponible.
		return &rs.DepEnv{Kind: "system", Root: site, Scope: "system"}, nil
	case root == "/usr/local" || root == "/usr":
		env.Kind = "local"
		env.Interpreter = interp(path.Join(root, "bin", "python"+pyver), path.Join(root, "bin", "python3"))
	default:
		env.Kind = "base"
		env.Interpreter = interp(unix...)
	}
	if env.Interpreter == "" {
		env.Kind = "broken"
	}
	// Un entorno virtual, de conda o de pyenv es de su usuario dueño aunque esté fuera de
	// $HOME (por ejemplo /srv/app/.venv): nunca se actualiza con sudo (FR-011).
	switch env.Kind {
	case "venv", "conda", "pyenv":
		env.Scope = "user"
	}
	return env, nil
}

// ownerOf busca el paquete del SO dueño del archivo o de su carpeta.
func ownerOf(fileOwner map[string]string, paths ...string) string {
	for _, p := range paths {
		if pkg := fileOwner[p]; pkg != "" {
			return pkg
		}
	}
	return ""
}

// userPath indica si la ruta está en la carpeta de un usuario.
func userPath(p string) bool {
	return strings.HasPrefix(p, "/home/") || strings.HasPrefix(p, "/root/") || strings.HasPrefix(p, "/Users/")
}

// brokenProject busca el proyecto de un entorno roto: la carpeta de arriba si tiene un archivo
// de dependencias de Python, o la del propio entorno.
func brokenProject(fs *sysfs.FS, root string) string {
	for _, d := range []string{root, path.Dir(root)} {
		for _, m := range []string{"requirements.txt", "pyproject.toml", "Pipfile", "setup.py"} {
			if fs.Exists(path.Join(d, m)) {
				return d
			}
		}
	}
	return ""
}

// ProjectPython devuelve el intérprete del entorno virtual del proyecto (.venv, venv o env con
// pyvenv.cfg), o "" si no hay.
func ProjectPython(fs *sysfs.FS, dir string) string {
	for _, v := range []string{".venv", "venv", "env"} {
		root := path.Join(dir, v)
		if !fs.Exists(path.Join(root, "pyvenv.cfg")) {
			continue
		}
		for _, c := range []string{path.Join(root, "bin", "python"), path.Join(root, "bin", "python3"), path.Join(root, "Scripts", "python.exe")} {
			if fs.Exists(c) {
				return c
			}
		}
	}
	return ""
}
