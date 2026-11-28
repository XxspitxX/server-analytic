// Package appdeps detecta dependencias de aplicaciones vulnerables (FR-009).
package appdeps

import (
	"context"
	"encoding/json"
	"fmt"
	"path"
	"strings"

	"server-analytic/internal/detectors"
	"server-analytic/internal/trustbaseline"
	"server-analytic/internal/detectors/ospackages"
	"server-analytic/internal/findings"
	"server-analytic/internal/i18n"
	"server-analytic/internal/inventory"
	"server-analytic/internal/remediation"
	"server-analytic/internal/vulndb"
	rs "server-analytic/pkg/reportschema"
	"server-analytic/pkg/reportschema/fixplan"
)

// RuleID de la regla de dependencia vulnerable.
const RuleID = "SA-VULN-APP-001"

// Detector de dependencias de aplicaciones.
type Detector struct{}

// Domain implementa detectors.Detector.
func (Detector) Domain() string { return rs.DomainAppDependencies }

// Applicable implementa detectors.Detector.
func (Detector) Applicable(*detectors.Env) (bool, string) { return true, "" }

// Run implementa detectors.Detector.
func (Detector) Run(ctx context.Context, env *detectors.Env, emit detectors.Emitter) error {
	inv, err := env.Inventory.Get(ctx)
	if err != nil {
		return err
	}
	// spec 011 US4: CMS/app web desactualizados por archivos de versión (corre con o sin base).
	scanCMS(ctx, env, emit)
	total := len(inv.App)
	emit.Progress(0, &total)
	if env.DB == nil {
		emit.Limit(rs.LimitedNoVulnDB, i18n.T("reason.no_vulndb"))
		emit.Progress(total, &total)
		return nil
	}
	excluder := trustbaseline.NewExcluder() // spec 013: auto-exclusión + dirs no desplegados
	for i, c := range inv.App {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if i%100 == 0 {
			emit.Progress(i, &total)
		}
		// spec 013 FR-017: no reportar la propia herramienta ni sus dependencias empaquetadas.
		if _, ok := excluder.Component(c.Name); ok {
			continue
		}
		// spec 013 FR-015: no reportar dependencias de código NO desplegado (módulos del toolchain,
		// SDKs, snapshots, archivos propios). Solo se excluye si TODAS las ubicaciones son dirs
		// excluidos: si alguna copia está desplegada fuera de ellos, se reporta (no perder una vuln).
		if len(c.Locations) > 0 {
			allExcluded := true
			for _, loc := range c.Locations {
				_, inDir := excluder.Dir(loc)
				// FR-017: una dependencia hallada dentro de un binario PROPIO de la herramienta no
				// se reporta (el escáner no se detecta a sí mismo, ni sus binarios en la Papelera).
				if !inDir && !excluder.SelfBinary(loc) {
					allExcluded = false
					break
				}
			}
			if allExcluded {
				continue
			}
		}
		ms := ospackages.MatchComponent(env.DB, c.Component, "")
		if len(ms) == 0 {
			continue
		}
		t := targetOf(ms)
		for _, m := range ms {
			emit.Finding(build(env, c, m, t))
		}
	}
	emit.Progress(total, &total)
	return nil
}

// target es la versión de la solución de un componente: la mínima que corrige todos sus
// avisos (spec 007, R6). Es la misma para todos sus hallazgos.
type target struct {
	version, hint string
	dev           bool
}

func targetOf(ms []vulndb.Match) target {
	var vs []string
	for _, m := range ms {
		vs = append(vs, m.FixedVersion)
	}
	v := fixplan.PickVersion(vs, "")
	if v == "" { // versiones no comparables: la del aviso más grave (primero)
		for _, m := range ms {
			if m.FixedVersion != "" {
				v = m.FixedVersion
				break
			}
		}
	}
	return target{version: v, dev: v != "" && fixplan.IsDevVersion(v), hint: fixplan.ReleaseHint(v)}
}

func build(env *detectors.Env, ic inventory.Component, m vulndb.Match, t target) rs.Finding {
	c := ic.Component
	loc := ""
	if len(c.Locations) > 0 {
		loc = c.Locations[0]
	}
	ids := m.AllIDs()
	refs := []rs.Reference{}
	for _, id := range ids {
		t := "vendor"
		if strings.HasPrefix(id, "CVE-") {
			t = "cve"
		} else if strings.HasPrefix(id, "GHSA-") {
			t = "ghsa"
		}
		refs = append(refs, rs.Reference{Type: t, ID: id})
	}
	sev := m.EffectiveSeverity()
	evComp := map[string]any{"name": c.Name, "version": c.Version, "ecosystem": c.Ecosystem, "purl": c.PURL, "location": loc}
	evidence := map[string]any{
		"component":     evComp,
		"vuln_id":       m.ID,
		"fixed_version": m.FixedVersion,
	}
	var rem *rs.Remediation
	var verif *rs.Verification
	if c.Origin != "" { // spec 007: guía según el origen y el sistema
		evComp["origin"] = c.Origin
		if c.Direct != nil {
			evComp["direct"] = *c.Direct
		}
		if c.Owner != nil {
			evComp["owner"] = asMap(c.Owner)
		}
		if c.Env != nil {
			evComp["env"] = asMap(c.Env)
		}
		if c.ProjectDir != "" {
			evComp["project_dir"] = c.ProjectDir
		}
		if t.version != "" {
			evidence["target_version"] = t.version
			evidence["target_dev"] = t.dev
			if t.hint != "" {
				evidence["target_release_hint"] = t.hint
			}
		}
		in := remediation.DepInput{Comp: c, Path: loc, Target: t.version, Dev: t.dev, Hint: t.hint,
			ManifestLine: ic.ManifestLine, WinDrive: winDrive(env)}
		if c.Origin == rs.OriginManifest && c.Ecosystem == "PyPI" && env.FS != nil {
			in.ProjectPython = inventory.ProjectPython(env.FS, c.ProjectDir)
		}
		rem, verif = remediation.DepRemediation(env.Host, in)
	}
	if c.TestFixture { // spec 007, FR-009: archivo de prueba → Info, fuera del plan
		evComp["test_fixture"] = true
		evidence["test_fixture"] = true
		evidence["original_severity"] = sev
		rem, verif = testFixtureGuide(env, sev, loc)
		sev = rs.SeverityInfo
	}
	return env.Build(findings.Spec{
		RuleID:         RuleID,
		Domain:         rs.DomainAppDependencies,
		Category:       "Dependencia vulnerable",
		Title:          fmt.Sprintf("%s %s (%s) vulnerable: %s", c.Name, c.Version, c.Ecosystem, m.ID),
		Severity:       sev,
		EvidenceKey:    c.Ecosystem + "|" + c.Name + "|" + m.ID + "|" + loc,
		Evidence:       evidence,
		Remediation:    rem,
		Verification:   verif,
		CVSS:           m.CVSS,
		KnownExploited: m.KnownExploited,
		EPSS:           m.EPSS,
		Exposure:       rs.ExposureUnknown,
		References:     refs,
		VulnIDs:        ids,
	}, remediation.Vars{
		"Package": c.Name, "Version": c.Version, "Ecosystem": c.Ecosystem, "FixedVersion": m.FixedVersion,
		"VulnID": m.ID, "Summary": m.Summary, "Path": loc, "ProjectDir": path.Dir(loc),
		"FixCommand": FixCommand(c.Ecosystem, c.Name, m.FixedVersion, path.Base(loc)),
	})
}

// asMap convierte un valor en el mapa que tendrá al releer el reporte JSON, para que el plan
// de soluciones lo lea igual en el mismo análisis y al cargar un reporte guardado.
func asMap(v any) map[string]any {
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	return m
}

// winDrive devuelve la unidad del sistema en Windows ("C:") a partir de la raíz del análisis.
func winDrive(env *detectors.Env) string {
	if env.FS == nil || !env.Host.IsWindows() {
		return ""
	}
	if r := env.FS.Root(); len(r) >= 2 && r[1] == ':' {
		return r[:2]
	}
	return ""
}

// testFixtureGuide es la guía de un archivo de prueba (spec 007, contrato §5).
func testFixtureGuide(env *detectors.Env, sev, loc string) (*rs.Remediation, *rs.Verification) {
	rem := &rs.Remediation{OSFamily: env.Host.OSFamily, Steps: []rs.RemediationStep{{Order: 1,
		Description: fmt.Sprintf("Archivo de prueba (%s): no requiere acción si no se usa en producción. Si esta carpeta se despliega, trátelo como un hallazgo %s y actualice la dependencia en el proyecto.", loc, strings.ToLower(i18n.SeverityLabel(sev)))}}}
	if env.Host.IsLinux() {
		fam := env.Host.Distro.Family
		rem.DistroFamily = &fam
	}
	return rem, &rs.Verification{Description: "Confirme que la carpeta no se despliega en producción; si se despliega, vuelva a analizar tras actualizar la dependencia."}
}

// FixCommand genera el comando de actualización propio del ecosistema.
func FixCommand(eco, name, fixed, manifest string) string {
	if fixed == "" {
		fixed = "<versión corregida>"
	}
	switch eco {
	case "npm":
		if manifest == "yarn.lock" {
			return fmt.Sprintf("yarn upgrade %s@%s", name, fixed)
		}
		if manifest == "pnpm-lock.yaml" {
			return fmt.Sprintf("pnpm update %s@%s", name, fixed)
		}
		return fmt.Sprintf("npm install %s@%s", name, fixed)
	case "PyPI":
		if manifest == "poetry.lock" {
			return fmt.Sprintf("poetry add '%s>=%s'", name, fixed)
		}
		return fmt.Sprintf("pip install '%s>=%s'", name, fixed)
	case "Go":
		if name == "stdlib" {
			return fmt.Sprintf("recompilar el binario con Go %s o posterior", fixed)
		}
		return fmt.Sprintf("go get %s@v%s && go mod tidy", name, fixed)
	case "Maven":
		parts := strings.SplitN(name, ":", 2)
		if len(parts) == 2 {
			return fmt.Sprintf("mvn versions:use-dep-version -Dincludes=%s:%s -DdepVersion=%s", parts[0], parts[1], fixed)
		}
	case "RubyGems":
		return fmt.Sprintf("bundle update %s", name)
	case "Packagist":
		return fmt.Sprintf("composer require %s:^%s", name, fixed)
	case "NuGet":
		return fmt.Sprintf("dotnet add package %s --version %s", name, fixed)
	case "crates.io":
		return fmt.Sprintf("cargo update -p %s --precise %s", name, fixed)
	}
	return fmt.Sprintf("actualizar %s a %s", name, fixed)
}
