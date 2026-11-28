package trustbaseline

import "testing"

func TestExcluderDir(t *testing.T) {
	e := &Excluder{} // sin selfDir para aislar el set semilla
	excl := []string{
		"/home/u/.claude/file-history/9e/abc@v2",
		"/home/u/proj/.git/objects/xx",
		"/home/u/Android/Sdk/platforms/android-34/lib.so",
		"/home/u/go/pkg/mod/golang.org/x/crypto@v0.1.0/cipher.go",
	}
	for _, p := range excl {
		if _, ok := e.Dir(p); !ok {
			t.Errorf("debería excluirse: %s", p)
		}
	}
	keep := []string{
		"/home/u/.github/workflows/ci.yml", // NO es .git
		"/usr/bin/svchost",
		"/srv/app/deploy/server",
	}
	for _, p := range keep {
		if _, ok := e.Dir(p); ok {
			t.Errorf("NO debería excluirse: %s", p)
		}
	}
}

func TestExcluderComponentSelf(t *testing.T) {
	e := &Excluder{selfMod: "server-analytic"}
	if _, ok := e.Component("server-analytic"); !ok {
		t.Error("la propia herramienta debe auto-excluirse")
	}
	if _, ok := e.Component("server-analytic/internal/x"); !ok {
		t.Error("subpaquete propio debe auto-excluirse")
	}
	if _, ok := e.Component("golang.org/x/crypto"); ok {
		t.Error("una dep ajena no debe auto-excluirse")
	}
}

// TestSelfBinary (spec 013 FR-017, auto-detección de binarios propios): el escáner no reporta sus
// propios binarios (incluidos los legacy en la Papelera).
func TestSelfBinary(t *testing.T) {
	e := &Excluder{selfMod: "server-analytic"}
	self := []string{
		"/home/u/.local/share/Trash/files/dist/bin/server-analytic-legacy_windows_386.exe",
		"/opt/server-analytic/bin/server-analytic",
		"/x/server-analytic-console_linux_amd64",
	}
	for _, p := range self {
		if !e.SelfBinary(p) {
			t.Errorf("debería reconocerse como binario propio: %s", p)
		}
	}
	for _, p := range []string{"/usr/bin/nginx", "/srv/app/myserver", "/x/analytic-tool"} {
		if e.SelfBinary(p) {
			t.Errorf("NO es binario propio: %s", p)
		}
	}
	if (&Excluder{}).SelfBinary("/x/server-analytic") { // selfMod vacío → false
		t.Error("con selfMod vacío no debe marcar nada")
	}
}
