// Package patchlevel reporta el nivel de parches: sistema fuera de soporte (EOL, Crítico),
// reinicio pendiente y actualizaciones acumulativas faltantes en Windows (FR-016).
package patchlevel

import (
	"context"
	"fmt"
	"strings"
	"time"

	"server-analytic/internal/detectors"
	"server-analytic/internal/findings"
	"server-analytic/internal/i18n"
	"server-analytic/internal/platform"
	"server-analytic/internal/remediation"
	rs "server-analytic/pkg/reportschema"
)

// Reglas.
const (
	RuleEOL    = "SA-PATCH-EOL-001"
	RuleReboot = "SA-PATCH-RBT-001"
	RuleWinKB  = "SA-PATCH-WIN-001"
)

// Detector de nivel de parches.
type Detector struct{}

// Domain implementa detectors.Detector.
func (Detector) Domain() string { return rs.DomainPatchLevel }

// Applicable implementa detectors.Detector.
func (Detector) Applicable(*detectors.Env) (bool, string) { return true, "" }

// Run implementa detectors.Detector.
func (Detector) Run(ctx context.Context, env *detectors.Env, emit detectors.Emitter) error {
	n := 0
	eol := HostEOL(env)
	if eol != nil && eol.IsEOL {
		emit.Finding(eolFinding(env, eol))
	}
	if env.DB == nil {
		emit.Limit(rs.LimitedNoVulnDB, i18n.T("reason.no_vulndb"))
	}
	n++
	if pending, why := rebootPending(ctx, env); pending {
		emit.Finding(env.Build(findings.Spec{
			RuleID: RuleReboot, Domain: rs.DomainPatchLevel, Category: "Nivel de parches",
			Title:       "Reinicio pendiente para aplicar actualizaciones: " + why,
			Severity:    rs.SeverityMedium,
			EvidenceKey: "reboot",
			Evidence:    map[string]any{"os_version": env.Host.OSVersion, "kernel": env.Host.Kernel, "reboot_required": true, "detail": why},
			Exposure:    rs.ExposureNone,
		}, remediation.Vars{"Detail": why}))
	}
	n++
	if env.Host.IsWindows() && env.DB != nil {
		if f, ok := windowsUpdates(env); ok {
			emit.Finding(f)
		}
	}
	n++
	emit.Progress(n, &n)
	return nil
}

func eolFinding(env *detectors.Env, eol *rs.EOL) rs.Finding {
	name := strings.TrimSpace(env.Host.OSName + " " + env.Host.OSVersion)
	date := ""
	if eol.EOLDate != nil {
		date = *eol.EOLDate
	}
	return env.Build(findings.Spec{
		RuleID: RuleEOL, Domain: rs.DomainPatchLevel, Category: "Sistema fuera de soporte",
		Title:       fmt.Sprintf("Sistema fuera de soporte: %s (fin de soporte %s)", name, date),
		Severity:    rs.SeverityCritical,
		EvidenceKey: "eol|" + name,
		Evidence:    map[string]any{"os_version": name, "kernel": env.Host.Kernel, "eol_date": date, "source": eol.Source},
		Exposure:    rs.ExposureUnknown,
		References:  []rs.Reference{{Type: "vendor", URL: "https://endoflife.date"}},
	}, remediation.Vars{"OS": name, "EOLDate": date})
}

// HostEOL calcula (una vez por análisis) el estado de fin de soporte del host.
func HostEOL(env *detectors.Env) *rs.EOL {
	v, _ := env.Cached("eol", func() (any, error) {
		product, cycle := productCycle(env)
		if product == "" {
			return (*rs.EOL)(nil), nil
		}
		if env.DB != nil {
			if st := env.DB.EOL(product, cycle); st.Known {
				var d *string
				if st.Date != "" {
					dd := st.Date
					d = &dd
				}
				return &rs.EOL{IsEOL: st.IsEOL, EOLDate: d, Source: st.Source}, nil
			}
		}
		if date, ok := fallbackEOL[product+"|"+cycle]; ok {
			t, _ := time.Parse("2006-01-02", date)
			d := date
			return &rs.EOL{IsEOL: time.Now().After(t), EOLDate: &d, Source: "tabla interna"}, nil
		}
		return (*rs.EOL)(nil), nil
	})
	e, _ := v.(*rs.EOL)
	return e
}

// productCycle mapea el host al producto/ciclo de endoflife.date.
func productCycle(env *detectors.Env) (string, string) {
	h := env.Host
	switch h.OSFamily {
	case "linux":
		d := h.Distro
		mm := majorMinor(d.VersionID)
		switch d.ID {
		case "ubuntu":
			return "ubuntu", mm
		case "debian":
			return "debian", d.Major
		case "rhel":
			return "rhel", d.Major
		case "centos":
			return "centos", d.Major
		case "rocky":
			return "rocky-linux", d.Major
		case "almalinux":
			return "almalinux", d.Major
		case "ol":
			return "oracle-linux", d.Major
		case "amzn":
			return "amazon-linux", d.Major
		case "fedora":
			return "fedora", d.Major
		case "alpine":
			return "alpine", mm
		case "sles":
			return "sles", d.VersionID
		case "opensuse-leap":
			return "opensuse", d.VersionID
		}
	case "windows":
		if h.WinServer {
			if c, ok := serverCycles[h.WinBuild]; ok {
				return "windows-server", c
			}
			return "", ""
		}
		major := "10"
		if h.WinBuild >= 22000 {
			major = "11"
		}
		if h.WinDisplay != "" {
			return "windows", major + "-" + strings.ToLower(h.WinDisplay)
		}
		return "windows", major
	case "darwin":
		return "macos", strings.SplitN(h.OSVersion, ".", 2)[0]
	}
	return "", ""
}

var serverCycles = map[int]string{6001: "2008", 6002: "2008", 7601: "2008-r2", 9200: "2012", 9600: "2012-r2", 14393: "2016", 17763: "2019", 20348: "2022", 26100: "2025"}

// fallbackEOL se usa cuando no hay base (o el producto no está en ella): sistemas EOL
// frecuentes en flotas antiguas.
var fallbackEOL = map[string]string{
	"centos|6": "2020-11-30", "centos|7": "2024-06-30", "centos|8": "2021-12-31",
	"rhel|5": "2017-03-31", "rhel|6": "2020-11-30", "rhel|7": "2024-06-30",
	"ubuntu|14.04": "2019-04-30", "ubuntu|16.04": "2021-04-30", "ubuntu|18.04": "2023-05-31", "ubuntu|20.04": "2025-05-31",
	"debian|8": "2018-06-17", "debian|9": "2020-07-06", "debian|10": "2022-09-10", "debian|11": "2024-08-14",
	"amazon-linux|1": "2023-12-31", "amazon-linux|2": "2026-06-30",
	"oracle-linux|6": "2021-03-01", "oracle-linux|7": "2024-12-31",
	"windows-server|2008": "2020-01-14", "windows-server|2008-r2": "2020-01-14",
	"windows-server|2012": "2023-10-10", "windows-server|2012-r2": "2023-10-10",
	"macos|10": "2020-12-01", "macos|11": "2023-09-26", "macos|12": "2024-09-16",
}

func majorMinor(v string) string {
	p := strings.Split(v, ".")
	if len(p) >= 2 {
		return p[0] + "." + p[1]
	}
	return v
}

func windowsUpdates(env *detectors.Env) (rs.Finding, bool) {
	h := env.Host
	product := windowsProduct(h)
	ups, err := env.DB.WindowsMissing(product, h.WinBuild, h.WinUBR)
	if err != nil || len(ups) == 0 {
		return rs.Finding{}, false
	}
	latest := ups[len(ups)-1]
	var kbs, cves []string
	seen := map[string]bool{}
	for _, u := range ups {
		kbs = append(kbs, u.KB)
		for _, c := range u.CVEs {
			if !seen[c] {
				seen[c] = true
				cves = append(cves, c)
			}
		}
	}
	kev := env.DB.IsKEV(cves...)
	refs := []rs.Reference{}
	for _, c := range cves {
		if len(refs) >= 20 {
			break
		}
		refs = append(refs, rs.Reference{Type: "cve", ID: c})
	}
	return env.Build(findings.Spec{
		RuleID: RuleWinKB, Domain: rs.DomainPatchLevel, Category: "Actualizaciones faltantes",
		Title:          fmt.Sprintf("Faltan actualizaciones acumulativas de Windows (build %d.%d < %d.%d, %d CVE)", h.WinBuild, h.WinUBR, h.WinBuild, latest.FixedUBR, len(cves)),
		Severity:       rs.SeverityHigh,
		KnownExploited: kev,
		EvidenceKey:    "winkb|" + product,
		Evidence: map[string]any{"os_version": h.OSVersion, "kernel": h.Kernel, "missing_updates": kbs,
			"latest_kb": latest.KB, "fixed_ubr": latest.FixedUBR, "cve_count": len(cves)},
		Exposure:   rs.ExposureUnknown,
		References: refs,
		VulnIDs:    cves,
	}, remediation.Vars{"KB": latest.KB, "KBs": strings.Join(kbs, ", ")}), true
}

// windowsProduct devuelve la clave de producto del bucket "win" de la base.
func windowsProduct(h platform.Host) string {
	if h.WinServer {
		if c, ok := serverCycles[h.WinBuild]; ok {
			return "windows-server-" + c
		}
		return fmt.Sprintf("windows-server-%d", h.WinBuild)
	}
	if h.WinBuild >= 22000 {
		return "windows-11"
	}
	return "windows-10"
}
