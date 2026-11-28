// Package ospackages detecta paquetes del sistema operativo con vulnerabilidades
// conocidas (FR-008) cruzando el inventario con la base offline.
package ospackages

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"server-analytic/internal/detectors"
	"server-analytic/internal/findings"
	"server-analytic/internal/i18n"
	"server-analytic/internal/remediation"
	"server-analytic/internal/vulndb"
	rs "server-analytic/pkg/reportschema"
)

// Reglas.
const (
	RuleID        = "SA-VULN-OS-001"
	RuleOldKernel = "SA-VULN-OS-002"
	RuleUnfixed   = "SA-VULN-OS-003"
)

// DetailUnfixed lista cada vulnerabilidad sin corrección por separado (por defecto se
// agrupan en un hallazgo por paquete para que el plan siga siendo accionable).
var DetailUnfixed = false

// BuildUnfixed agrupa las vulnerabilidades sin corrección publicada de un paquete.
func BuildUnfixed(env *detectors.Env, c rs.Component, ms []vulndb.Match, running, exposed bool) rs.Finding {
	sev, kev := rs.SeverityLow, false
	var epss *float64
	var cvss *rs.CVSS
	var ids []string
	refs := []rs.Reference{}
	for _, m := range ms {
		if s := m.EffectiveSeverity(); rs.SeverityRank(s) > rs.SeverityRank(sev) {
			sev = s
		}
		kev = kev || m.KnownExploited
		if m.EPSS != nil && (epss == nil || *m.EPSS > *epss) {
			epss = m.EPSS
		}
		if m.CVSS != nil && (cvss == nil || m.CVSS.Score > cvss.Score) {
			cvss = m.CVSS
		}
		ids = append(ids, m.ID)
		if len(refs) < 20 {
			refs = append(refs, rs.Reference{Type: refType(m.ID), ID: m.ID})
		}
	}
	exp := rs.ExposureNone
	if exposed {
		exp = rs.ExposureNetwork
	} else if running {
		exp = rs.ExposureLocalOnly
	}
	return env.Build(findings.Spec{
		RuleID: RuleUnfixed, Domain: rs.DomainOSPackages, Category: "Vulnerabilidades sin corrección",
		Title:       fmt.Sprintf("%s %s: %d vulnerabilidades sin corrección publicada", c.Name, c.Version, len(ms)),
		Severity:    sev,
		EvidenceKey: c.Name + "|unfixed",
		Evidence: map[string]any{
			"component":     map[string]any{"name": c.Name, "version": c.Version, "ecosystem": c.Ecosystem, "purl": c.PURL, "location": first(c.Locations)},
			"unfixed_count": len(ms),
		},
		CVSS: cvss, KnownExploited: kev, EPSS: epss, Exposure: exp, ProcessActive: running, References: refs, VulnIDs: ids,
	}, remediation.Vars{"Package": c.Name, "Version": c.Version, "Count": fmt.Sprint(len(ms))})
}

var reKernelVer = regexp.MustCompile(`(\d+\.\d+\.\d+-\d+)`)

// InactiveKernel indica si un paquete de kernel corresponde a una versión distinta de la
// que está en ejecución (kernels antiguos que quedaron instalados).
func InactiveKernel(name, version, running string) bool {
	if running == "" {
		return false
	}
	isKernel := strings.HasPrefix(name, "linux-image-") || strings.HasPrefix(name, "linux-headers-") ||
		strings.HasPrefix(name, "linux-modules-") || strings.HasPrefix(name, "linux-tools-") ||
		name == "kernel" || name == "kernel-core" || name == "kernel-modules" || name == "kernel-modules-core" || name == "kernel-devel" || name == "kernel-default"
	if !isKernel {
		return false
	}
	rv := reKernelVer.FindString(running)
	if rv == "" {
		return false
	}
	if m := reKernelVer.FindString(name); m != "" {
		return m != rv // nombre con versión (Debian/Ubuntu)
	}
	if strings.HasPrefix(name, "kernel") {
		return !strings.Contains(running, strings.SplitN(version, ":", 2)[len(strings.SplitN(version, ":", 2))-1])
	}
	return false
}

// Detector de paquetes del SO.
type Detector struct{}

// Domain implementa detectors.Detector.
func (Detector) Domain() string { return rs.DomainOSPackages }

// Applicable implementa detectors.Detector.
func (Detector) Applicable(*detectors.Env) (bool, string) { return true, "" }

// Run implementa detectors.Detector.
func (Detector) Run(ctx context.Context, env *detectors.Env, emit detectors.Emitter) error {
	if env.Host.IsLinux() && env.Host.Distro.Family == "generic" {
		emit.Limit(rs.LimitedGenericMode, i18n.T("reason.generic_mode"))
	}
	inv, err := env.Inventory.Get(ctx)
	if err != nil {
		return err
	}
	total := len(inv.OS)
	emit.Progress(0, &total)
	if env.DB == nil {
		emit.Limit(rs.LimitedNoVulnDB, i18n.T("reason.no_vulndb"))
		emit.Progress(total, &total)
		return nil
	}
	running := detectors.RunningPackages(ctx, env)
	exposed := detectors.ExposedPackages(ctx, env)
	var oldKernels []string
	for i, c := range inv.OS {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if i%50 == 0 {
			emit.Progress(i, &total)
		}
		if InactiveKernel(c.Name, c.Version, env.Host.Kernel) {
			oldKernels = append(oldKernels, c.Name+" "+c.Version)
			continue
		}
		var unfixed, unverif []vulndb.Match
		for _, m := range MatchComponent(env.DB, c.Component, c.SourceVersion) {
			switch {
			case m.Unverifiable:
				unverif = append(unverif, m) // spec 012 FR-008: no verificable, no afirmado
			case m.FixedVersion == "" && !DetailUnfixed:
				unfixed = append(unfixed, m)
			default:
				emit.Finding(Build(env, c.Component, m, running[c.Name], exposed[c.Name]))
			}
		}
		if len(unfixed) > 0 {
			emit.Finding(BuildUnfixed(env, c.Component, unfixed, running[c.Name], exposed[c.Name]))
		}
		if len(unverif) > 0 {
			emit.Finding(buildUnverifiable(env, c.Component, unverif))
		}
	}
	if len(oldKernels) > 0 {
		emit.Finding(env.Build(findings.Spec{
			RuleID: RuleOldKernel, Domain: rs.DomainOSPackages, Category: "Paquetes obsoletos",
			Title:       fmt.Sprintf("%d paquetes de kernels antiguos instalados (no en ejecución)", len(oldKernels)),
			Severity:    rs.SeverityLow,
			EvidenceKey: "old-kernels",
			Evidence:    map[string]any{"packages": oldKernels, "running_kernel": env.Host.Kernel},
			Exposure:    rs.ExposureNone,
		}, remediation.Vars{"Running": env.Host.Kernel}))
	}
	emit.Progress(total, &total)
	return nil
}

// MatchComponent busca vulnerabilidades por nombre binario (con su versión) y por nombre
// fuente (con la versión fuente si se conoce), deduplicando por id.
func MatchComponent(db *vulndb.DB, c rs.Component, sourceVersion string) []vulndb.Match {
	type q struct{ name, ver string }
	qs := []q{{c.Name, c.Version}}
	if c.OwnerPackage != nil && *c.OwnerPackage != c.Name {
		v := c.Version
		if sourceVersion != "" {
			v = sourceVersion
		}
		qs = append(qs, q{*c.OwnerPackage, v})
	}
	seen := map[string]bool{}
	var out []vulndb.Match
	for _, qq := range qs {
		ms, err := db.Match(c.Ecosystem, qq.name, qq.ver)
		if err != nil {
			continue
		}
		for _, m := range ms {
			if seen[m.ID] {
				continue
			}
			dup := false
			for _, a := range m.Aliases {
				if seen[a] {
					dup = true
				}
			}
			seen[m.ID] = true
			for _, a := range m.Aliases {
				seen[a] = true
			}
			if !dup {
				out = append(out, m)
			}
		}
	}
	return out
}

// Build construye el hallazgo de una vulnerabilidad de paquete.
func Build(env *detectors.Env, c rs.Component, m vulndb.Match, running, exposed bool) rs.Finding {
	ids := m.AllIDs()
	exp := rs.ExposureNone
	if exposed {
		exp = rs.ExposureNetwork
	} else if running {
		exp = rs.ExposureLocalOnly
	}
	refs := []rs.Reference{}
	for _, id := range ids {
		refs = append(refs, rs.Reference{Type: refType(id), ID: id})
	}
	for _, u := range m.Refs {
		refs = append(refs, rs.Reference{Type: "vendor", URL: u})
	}
	title := fmt.Sprintf("%s %s vulnerable: %s", c.Name, c.Version, m.ID)
	if cve := firstCVE(ids); cve != "" && cve != m.ID {
		title += " (" + cve + ")"
	}
	ev := map[string]any{
		"component": map[string]any{"name": c.Name, "version": c.Version, "ecosystem": c.Ecosystem, "purl": c.PURL, "location": first(c.Locations)},
		"vuln_id":   m.ID,
	}
	if m.FixedVersion != "" {
		ev["fixed_version"] = m.FixedVersion
	}
	return env.Build(findings.Spec{
		RuleID:         RuleID,
		Domain:         rs.DomainOSPackages,
		Category:       "Paquete vulnerable",
		Title:          title,
		Severity:       m.EffectiveSeverity(),
		EvidenceKey:    c.Name + "|" + m.ID,
		Evidence:       ev,
		CVSS:           m.CVSS,
		KnownExploited: m.KnownExploited,
		EPSS:           m.EPSS,
		Exposure:       exp,
		ProcessActive:  running,
		References:     refs,
		VulnIDs:        ids,
	}, remediation.Vars{
		"Package": c.Name, "Version": c.Version, "FixedVersion": m.FixedVersion,
		"VulnID": m.ID, "Summary": truncate(m.Summary, 140),
	})
}

func refType(id string) string {
	switch {
	case strings.HasPrefix(id, "CVE-"):
		return "cve"
	case strings.HasPrefix(id, "GHSA-"):
		return "ghsa"
	}
	return "vendor"
}

func firstCVE(ids []string) string {
	for _, id := range ids {
		if strings.HasPrefix(id, "CVE-") {
			return id
		}
	}
	return ""
}

func first(s []string) string {
	if len(s) == 0 {
		return ""
	}
	return s[0]
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

// buildUnverifiable emite un hallazgo informativo para una componente cuya versión instalada no se
// pudo comparar con los rangos de sus avisos (spec 012, FR-008): no se afirma que esté afectada; se
// marca con confianza "unverifiable" y severidad Info para que el operador la revise a mano.
func buildUnverifiable(env *detectors.Env, c rs.Component, ms []vulndb.Match) rs.Finding {
	var ids []string
	seen := map[string]bool{}
	for _, m := range ms {
		if m.ID != "" && !seen[m.ID] {
			seen[m.ID] = true
			ids = append(ids, m.ID)
		}
	}
	f := env.Build(findings.Spec{
		RuleID: "SA-VULN-UNVERIF-001", Domain: rs.DomainOSPackages, Category: "No verificable",
		Title:    fmt.Sprintf("Versión no comparable: %s %s (%d avisos sin verificar)", c.Name, c.Version, len(ids)),
		Severity: rs.SeverityInfo, Exposure: rs.ExposureNone,
		Evidence: map[string]any{
			"component":    map[string]any{"name": c.Name, "version": c.Version, "ecosystem": c.Ecosystem},
			"unverifiable": true, "advisories": ids,
		},
		Risk: fmt.Sprintf("La versión instalada (%s) de %s no se pudo comparar con los rangos de %d avisos: la herramienta NO pudo verificar si está afectada. Revise manualmente.", c.Version, c.Name, len(ids)),
	}, remediation.Vars{})
	f.Confidence = rs.ConfidenceUnverifiable
	f.EvidenceSignals = []rs.Signal{{Kind: "version_not_comparable", Source: "osv", Strength: rs.StrengthWeak}}
	return f
}
