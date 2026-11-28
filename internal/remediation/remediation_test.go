package remediation

import (
	"strings"
	"testing"

	"server-analytic/internal/platform"
)

const testYAML = `
- rule_id: SA-TEST-X-001
  risk: "Riesgo de {{.Package}}"
  verification:
    description: "Verificar versión"
    command: "rpm -q {{.Package}}"
  variants:
    debian:
      steps:
        - description: "Actualizar {{.Package}} a {{.FixedVersion}}"
          command: "sudo apt-get install --only-upgrade {{.Package}}"
          requires_admin: true
      verification:
        description: "Verificar con dpkg"
        command: "dpkg-query -W {{.Package}}"
    rhel:
      steps:
        - description: "Actualizar {{.Package}}"
          command: "sudo {{.PkgMgr}} upgrade {{.Package}}"
          requires_admin: true
    generic:
      steps:
        - description: "Actualice {{.Package}} con el gestor de paquetes del sistema"
`

func host(family, id, version string) platform.Host {
	return platform.Host{OSFamily: "linux", Distro: platform.Distro{Family: family, ID: id, VersionID: version, Major: strings.SplitN(version, ".", 2)[0]}}
}

func eng(t *testing.T) *Engine {
	e, err := NewFromYAML([]byte(testYAML))
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestExactDistroVariant(t *testing.T) {
	r, err := eng(t).Render("SA-TEST-X-001", host("debian", "ubuntu", "22.04"), Vars{"Package": "openssl", "FixedVersion": "3.0.2-1"})
	if err != nil {
		t.Fatal(err)
	}
	if r.Remediation.Generic || *r.Remediation.Steps[0].Command != "sudo apt-get install --only-upgrade openssl" {
		t.Fatalf("variante debian incorrecta: %+v", r.Remediation.Steps[0])
	}
	if *r.Verification.Command != "dpkg-query -W openssl" {
		t.Fatalf("verificación por variante: %v", *r.Verification.Command)
	}
	if r.Risk != "Riesgo de openssl" {
		t.Fatal(r.Risk)
	}
}

func TestYumVsDnf(t *testing.T) {
	e := eng(t)
	r7, _ := e.Render("SA-TEST-X-001", host("rhel", "rhel", "7.9"), Vars{"Package": "sudo"})
	r9, _ := e.Render("SA-TEST-X-001", host("rhel", "rocky", "9.4"), Vars{"Package": "sudo"})
	if *r7.Remediation.Steps[0].Command != "sudo yum upgrade sudo" || *r9.Remediation.Steps[0].Command != "sudo dnf upgrade sudo" {
		t.Fatalf("yum/dnf: %s | %s", *r7.Remediation.Steps[0].Command, *r9.Remediation.Steps[0].Command)
	}
	if *r9.Verification.Command != "rpm -q sudo" {
		t.Fatal("verificación por defecto")
	}
}

func TestGenericFallback(t *testing.T) {
	r, err := eng(t).Render("SA-TEST-X-001", host("alpine", "alpine", "3.20"), Vars{"Package": "x"})
	if err != nil {
		t.Fatal(err)
	}
	if !r.Remediation.Generic {
		t.Fatal("debe marcarse generic=true")
	}
}

func TestUnknownRule(t *testing.T) {
	if _, err := eng(t).Render("SA-NOPE-X-001", host("debian", "debian", "12"), nil); err == nil {
		t.Fatal("regla inexistente debe dar error")
	}
}

func TestEmbeddedTemplatesLoad(t *testing.T) {
	if _, err := Default(); err != nil {
		t.Fatalf("plantillas embebidas inválidas: %v", err)
	}
}
