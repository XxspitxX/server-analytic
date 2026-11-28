package inventory

import (
	"context"
	"testing"

	"server-analytic/internal/sysfs"
	rs "server-analytic/pkg/reportschema"
)

const depfixRoot = "../../testdata/depfix/root"

func depfixInventory(t *testing.T, osFamily string) *Result {
	t.Helper()
	roots := []string{"/home", "/usr", "/snap", "/var", "/opt", "/Users", "/Program Files", "/Library"}
	res, err := Collect(context.Background(), sysfs.Dir(depfixRoot), Options{SkipOS: true, AppRoots: roots})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func byLoc(res *Result, name, loc string) *Component {
	for i := range res.App {
		c := &res.App[i]
		if c.Name == name && len(c.Locations) > 0 && c.Locations[0] == loc {
			return c
		}
	}
	return nil
}

func TestIsTestFixture(t *testing.T) {
	yes := []string{"/home/u/proj-x/testdata/requirements.txt", "/srv/app/test/fixtures/package-lock.json",
		"/srv/app/spec/fixtures/Gemfile.lock", "/srv/app/__fixtures__/yarn.lock", "/srv/app/fixtures/go.mod",
		"/srv/app/test-fixtures/requirements.txt"}
	no := []string{"/srv/attestdata/requirements.txt", "/srv/app/requirements.txt", "/srv/testdata.txt", "/srv/mytestdata/go.mod"}
	for _, p := range yes {
		if !IsTestFixture(p) {
			t.Errorf("%s debería ser archivo de prueba", p)
		}
	}
	for _, p := range no {
		if IsTestFixture(p) {
			t.Errorf("%s no es archivo de prueba", p)
		}
	}
}

// T006: el parser fija el origen; la instalación de Go da toolchain; testdata/ marca la prueba.
func TestOriginByParser(t *testing.T) {
	res := depfixInventory(t, "linux")
	cases := []struct{ name, loc, origin, projectDir string }{
		{"sa-demo-py", "/home/u/proj/.venv/lib/python3.12/site-packages/sa_demo_py-1.0.0.dist-info/METADATA", rs.OriginInstalled, ""},
		{"sa-demo-py", "/home/u/proj-req/requirements.txt", rs.OriginManifest, "/home/u/proj-req"},
		{"sa-demo-js", "/home/u/proj-npm/package-lock.json", rs.OriginManifest, "/home/u/proj-npm"},
		{"example.com/sademo/lib", "/home/u/proj-go/go.mod", rs.OriginManifest, "/home/u/proj-go"},
		{"golang.org/x/crypto", "/home/u/sdk/go1.20.14/src/go.mod", rs.OriginToolchain, ""},
	}
	for _, c := range cases {
		got := byLoc(res, c.name, c.loc)
		if got == nil {
			t.Fatalf("falta %s en %s", c.name, c.loc)
		}
		if got.Origin != c.origin || got.ProjectDir != c.projectDir {
			t.Errorf("%s: origin=%q project_dir=%q, want %q %q", c.loc, got.Origin, got.ProjectDir, c.origin, c.projectDir)
		}
	}
	tc := byLoc(res, "golang.org/x/crypto", "/home/u/sdk/go1.20.14/src/go.mod")
	if tc.Owner == nil || tc.Owner.Kind != rs.OwnerToolchain || tc.Owner.Dir != "/home/u/sdk/go1.20.14" {
		t.Errorf("toolchain sin dueño correcto: %+v", tc.Owner)
	}
	if m := byLoc(res, "example.com/sademo/lib", "/home/u/proj-go/go.mod"); m.ModulePath != "example.com/sademo" {
		t.Errorf("ModulePath = %q", m.ModulePath)
	}
	if f := byLoc(res, "sa-demo-py", "/home/u/proj-x/testdata/requirements.txt"); f == nil || !f.TestFixture {
		t.Errorf("testdata/ debe marcarse como archivo de prueba: %+v", f)
	}
	if f := byLoc(res, "sa-demo-py", "/home/u/proj-req/requirements.txt"); f.TestFixture {
		t.Error("un proyecto normal no es archivo de prueba")
	}
}

func TestOriginOfNames(t *testing.T) {
	for name, want := range map[string]string{
		"METADATA": rs.OriginInstalled, "app.jar": rs.OriginBinary, "App.deps.json": rs.OriginBinary,
		"server": rs.OriginBinary, "tool.exe": rs.OriginBinary, "requirements-dev.txt": rs.OriginManifest,
		"package-lock.json": rs.OriginManifest, "go.mod": rs.OriginManifest, "Cargo.lock": rs.OriginManifest,
	} {
		if got := originOf(name); got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
}

// T011: dueño de un programa compilado.
func TestResolveOwner(t *testing.T) {
	fs := sysfs.Dir(depfixRoot)
	fileOwner := map[string]string{"/usr/bin/sademo": "sa-demo-bin"}
	goModules := map[string]string{"example.com/sademo": "/home/u/proj-go"}
	winApps := map[string]string{"/Program Files/Demo Suite": "Demo Suite 2"}
	cases := []struct {
		p, main            string
		kind, name, dir, s string
	}{
		{"/usr/bin/sademo", "", rs.OwnerOSPackage, "sa-demo-bin", "", ""},
		{"/snap/demo/12/bin/demo", "", rs.OwnerSnap, "demo", "/snap/demo", "system"},
		{"/var/lib/flatpak/app/org.demo.App/current/active/files/bin/demo", "", rs.OwnerFlatpak, "org.demo.App", "/var/lib/flatpak/app/org.demo.App", "system"},
		{"/home/u/.local/share/flatpak/app/org.demo.App/x/files/bin/demo", "", rs.OwnerFlatpak, "org.demo.App", "/home/u/.local/share/flatpak/app/org.demo.App", "user"},
		{"/opt/homebrew/Cellar/demo/1.0/bin/demo", "", rs.OwnerHomebrew, "demo", "/opt/homebrew/Cellar/demo", ""},
		{"/home/u/proj-go/dist/sademo_linux_amd64", "example.com/sademo", rs.OwnerSource, "example.com/sademo", "/home/u/proj-go", ""},
		{"/home/u/.local/share/DemoCLI/versions/1/demo", "github.com/vendor/demo", rs.OwnerVendor, "DemoCLI", "/home/u/.local/share/DemoCLI", ""},
		{"/opt/acme/bin/agent", "", rs.OwnerVendor, "acme", "/opt/acme", ""},
		{"/Program Files/Demo Suite/bin/demo.exe", "", rs.OwnerVendor, "Demo Suite 2", "/Program Files/Demo Suite", ""},
		{"/Users/u/AppData/Local/Programs/Tool/tool.exe", "", rs.OwnerVendor, "Tool", "/Users/u/AppData/Local/Programs/Tool", ""},
		{"/home/u/.config/Code/User/globalStorage/eamodio.gitlens/gk", "", rs.OwnerVendor, "eamodio.gitlens", "/home/u/.config/Code/User/globalStorage/eamodio.gitlens", ""},
		// Validación con el reporte real: cachés y programas sueltos en carpetas bin.
		{"/home/u/web/.pnpm-store/v10/files/bf/80506992de-exec", "", rs.OwnerCache, ".pnpm-store", "/home/u/web/.pnpm-store", ""},
		{"/home/u/.cache/ms-playwright/chromium/chrome", "", rs.OwnerCache, ".cache/ms-playwright", "/home/u/.cache/ms-playwright", ""},
		{"/home/u/.local/bin/heygen", "", rs.OwnerVendor, "heygen", "/home/u/.local/bin/heygen", ""},
		{"/home/u/go/bin/staticcheck", "honnef.co/go/tools", rs.OwnerVendor, "staticcheck", "/home/u/go/bin/staticcheck", ""},
	}
	for _, c := range cases {
		comp := &Component{MainModule: c.main}
		o := ResolveOwner(fs, comp, c.p, fileOwner, goModules, winApps)
		if o.Kind != c.kind || o.Name != c.name || (c.dir != "" && o.Dir != c.dir) || o.Scope != c.s {
			t.Errorf("%s: %+v, want %s %s %s %s", c.p, *o, c.kind, c.name, c.dir, c.s)
		}
	}
}

// T018: entorno de un paquete Python instalado.
func TestResolveEnv(t *testing.T) {
	fs := sysfs.Dir(depfixRoot)
	md := "/sa_demo_py-1.0.0.dist-info/METADATA"
	sys := "/usr/lib/python3/dist-packages" + md
	fileOwner := map[string]string{sys: "python3-sa-demo"}
	cases := []struct {
		site, kind, interp, scope string
	}{
		{"/home/u/proj/.venv/lib/python3.12/site-packages", "venv", "/home/u/proj/.venv/bin/python", "user"},
		{"/home/u/miniforge/envs/ml/lib/python3.11/site-packages", "conda", "/home/u/miniforge/envs/ml/bin/python", "user"},
		{"/home/u/.pyenv/versions/3.13.3/lib/python3.13/site-packages", "pyenv", "/home/u/.pyenv/versions/3.13.3/bin/python", "user"},
		{"/Library/Frameworks/Python.framework/Versions/3.12/lib/python3.12/site-packages", "framework", "/Library/Frameworks/Python.framework/Versions/3.12/bin/python3", "system"},
		{"/Users/u/proj/.venv/Lib/site-packages", "venv", "/Users/u/proj/.venv/Scripts/python.exe", "user"},
		{"/Program Files/Python312/Lib/site-packages", "base", "/Program Files/Python312/python.exe", "system"},
		{"/usr/local/lib/python3.12/dist-packages", "local", "/usr/local/bin/python3.12", "system"},
		{"/home/u/broken/lib/python3.12/site-packages", "broken", "", "user"},
	}
	for _, c := range cases {
		env, owner := ResolveEnv(fs, c.site+md, fileOwner)
		if env == nil || env.Kind != c.kind || env.Interpreter != c.interp || env.Scope != c.scope || owner != nil {
			t.Errorf("%s: %+v owner=%+v, want %s %s %s", c.site, env, owner, c.kind, c.interp, c.scope)
		}
	}
	env, owner := ResolveEnv(fs, sys, fileOwner)
	if env == nil || env.Kind != "system" || env.Interpreter != "" || owner == nil || owner.Name != "python3-sa-demo" {
		t.Errorf("Python del sistema: %+v %+v", env, owner)
	}
	// Sin inventario de paquetes, el Python de la distribución sigue siendo "system".
	if env, owner := ResolveEnv(fs, sys, nil); env == nil || env.Kind != "system" || owner != nil {
		t.Errorf("Python de la distribución sin dueño conocido: %+v %+v", env, owner)
	}
	if p := brokenProject(fs, "/home/u/broken"); p != "/home/u/broken" {
		t.Errorf("proyecto del entorno roto: %q", p)
	}
	if p := ProjectPython(fs, "/home/u/proj-req"); p != "/home/u/proj-req/.venv/bin/python" {
		t.Errorf("ProjectPython: %q", p)
	}
	if p := ProjectPython(fs, "/home/u/proj-npm"); p != "" {
		t.Errorf("sin venv: %q", p)
	}
}

// La resolución corre dentro de Collect.
func TestCollectResolvesOrigins(t *testing.T) {
	res := depfixInventory(t, "linux")
	v := byLoc(res, "sa-demo-py", "/home/u/proj/.venv/lib/python3.12/site-packages/sa_demo_py-1.0.0.dist-info/METADATA")
	if v.Env == nil || v.Env.Kind != "venv" {
		t.Fatalf("venv: %+v", v.Env)
	}
	js := byLoc(res, "sa-demo-js", "/home/u/proj-npm/package-lock.json")
	dep := byLoc(res, "sa-demo-dep", "/home/u/proj-npm/package-lock.json")
	if js.Direct == nil || !*js.Direct || dep.Direct == nil || *dep.Direct {
		t.Fatalf("directa/transitiva npm: %v %v", js.Direct, dep.Direct)
	}
	req := byLoc(res, "sa-demo-py", "/home/u/proj-req/requirements.txt")
	if req.ManifestLine != "sa-demo-py==1.0.0  # pinned" || req.Direct != nil {
		t.Fatalf("requirements: %q %v", req.ManifestLine, req.Direct)
	}
	other := byLoc(res, "example.com/other", "/home/u/proj-go/go.mod")
	if other.Direct == nil || *other.Direct {
		t.Fatalf("// indirect debe ser transitiva: %v", other.Direct)
	}
	if res.goModules["example.com/sademo"] != "/home/u/proj-go" {
		t.Fatalf("goModules: %v", res.goModules)
	}
}
