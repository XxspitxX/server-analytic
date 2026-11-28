package appdeps

import (
	"context"
	"fmt"
	"regexp"

	"server-analytic/internal/detectors"
	"server-analytic/internal/findings"
	"server-analytic/internal/remediation"
	rs "server-analytic/pkg/reportschema"
)

// Clase CMS/app web (spec 011, US4): detecta CMS desactualizados por sus archivos de versión
// (lectura, offline). No se conecta al sitio web. Si la base offline tiene el componente, se
// adjuntan sus CVE; si no, se reporta la versión para que el operador la verifique.
const RuleCMSOutdated = "SA-DEP-CMS-001"

// cmsRule describe cómo extraer la versión de un CMS de un archivo conocido.
type cmsRule struct {
	name  string
	eco   string
	globs []string
	re    *regexp.Regexp // captura la versión en el grupo 1
}

var cmsRules = []cmsRule{
	{
		name: "WordPress", eco: "WordPress",
		globs: []string{"/var/www/html/wp-includes/version.php", "/var/www/*/wp-includes/version.php", "/srv/www/*/wp-includes/version.php", "/usr/share/wordpress/wp-includes/version.php"},
		re:    regexp.MustCompile(`\$wp_version\s*=\s*'([0-9][0-9.]*)'`),
	},
	{
		name: "Drupal", eco: "Drupal",
		globs: []string{"/var/www/html/core/lib/Drupal.php", "/var/www/*/core/lib/Drupal.php"},
		re:    regexp.MustCompile(`const\s+VERSION\s*=\s*'([0-9][0-9.]*)'`),
	},
}

// cmsVersion extrae (nombre, versión) de un contenido, según una regla; versión vacía = no coincide.
func cmsVersion(r cmsRule, content string) string {
	if m := r.re.FindStringSubmatch(content); len(m) == 2 {
		return m[1]
	}
	return ""
}

func scanCMS(ctx context.Context, env *detectors.Env, emit detectors.Emitter) {
	if env.FS == nil {
		return
	}
	seen := map[string]bool{}
	for _, r := range cmsRules {
		for _, g := range r.globs {
			for _, p := range env.FS.Glob(g) {
				if ctx.Err() != nil {
					return
				}
				if seen[p] {
					continue
				}
				seen[p] = true
				b, err := env.FS.ReadFileMax(p, 1<<20)
				if err != nil {
					continue
				}
				if v := cmsVersion(r, string(b)); v != "" {
					emit.Finding(cmsFinding(env, r, v, p))
				}
			}
		}
	}
}

func cmsFinding(env *detectors.Env, r cmsRule, version, path string) rs.Finding {
	ev := map[string]any{"cms": r.name, "version": version, "path": path, "ecosystem": r.eco}
	sev := rs.SeverityMedium
	var vulnIDs []string
	if env.DB != nil {
		if ms, err := env.DB.Match(r.eco, r.name, version); err == nil {
			seenID := map[string]bool{}
			for _, m := range ms {
				if m.ID != "" && !seenID[m.ID] {
					seenID[m.ID] = true
					vulnIDs = append(vulnIDs, m.ID)
				}
				if rs.SeverityRank(m.Severity) > rs.SeverityRank(sev) {
					sev = m.Severity
				}
			}
		}
	}
	risk := fmt.Sprintf("Se detectó %s %s instalado. Verifique que esté en la última versión con parches de seguridad.", r.name, version)
	if len(vulnIDs) > 0 {
		risk = fmt.Sprintf("%s %s tiene vulnerabilidades conocidas en la base offline: actualícelo de inmediato.", r.name, version)
	}
	rem := &rs.Remediation{Generic: true, Steps: []rs.RemediationStep{{Order: 1,
		Description: fmt.Sprintf("Actualice %s a la última versión estable con parches de seguridad (incluya temas/plugins) y respalde antes de actualizar.", r.name)}}}
	ver := &rs.Verification{Description: fmt.Sprintf("Confirme la versión de %s tras actualizar (archivo de versión en %s).", r.name, path)}
	f := env.Build(findings.Spec{
		RuleID: RuleCMSOutdated, Domain: rs.DomainAppDependencies, Category: "Aplicación web/CMS",
		Title:    fmt.Sprintf("%s %s (revisar versión)", r.name, version),
		Severity: sev, Exposure: rs.ExposureUnknown, Evidence: ev, Risk: risk,
		EvidenceKey: RuleCMSOutdated + "|" + r.name + "|" + path, Remediation: rem, Verification: ver,
	}, remediation.Vars{"Name": r.name, "Version": version, "Path": path})
	if len(vulnIDs) > 0 {
		f.VulnIDs = vulnIDs
	}
	return f
}
