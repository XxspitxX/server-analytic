package remediation_test

import (
	"testing"

	"server-analytic/internal/platform"
	"server-analytic/internal/rules"
	rs "server-analytic/pkg/reportschema"
)

// Reglas emitidas por los detectores con su severidad máxima posible (las de hardening
// salen de los rule packs). Se mantiene sincronizada con los detectores.
var detectorRules = map[string]string{
	"SA-VULN-OS-001": "critical", "SA-VULN-OS-003": "critical", "SA-VULN-APP-001": "critical",
	"SA-NET-EXP-001": "medium", "SA-NET-EXP-002": "high",
	"SA-PROC-SUS-001": "low", "SA-PROC-SUS-002": "high", "SA-PROC-SUS-003": "critical", "SA-PROC-SUS-004": "high", "SA-PROC-SUS-005": "critical", "SA-PROC-SUS-006": "medium",
	"SA-MAL-HASH-001": "critical", "SA-MAL-YARA-001": "high", "SA-MAL-HEUR-001": "high",
	"SA-PERS-LNX-001": "critical", "SA-PERS-LNX-002": "critical", "SA-PERS-LNX-003": "critical", "SA-PERS-LNX-004": "high", "SA-PERS-LNX-005": "critical", "SA-PERS-LNX-006": "critical",
	"SA-PERS-WIN-001": "critical", "SA-PERS-WIN-002": "critical", "SA-PERS-WIN-003": "critical", "SA-PERS-WIN-004": "high", "SA-PERS-WIN-005": "low", "SA-PERS-MAC-001": "critical",
	"SA-ACCT-LNX-001": "critical", "SA-ACCT-LNX-002": "high", "SA-ACCT-LNX-003": "medium", "SA-ACCT-LNX-004": "medium", "SA-ACCT-LNX-005": "low",
	"SA-ACCT-WIN-002": "high", "SA-ACCT-WIN-003": "medium", "SA-ACCT-MAC-001": "medium",
	"SA-FS-SUID-001": "critical", "SA-FS-WW-001": "high", "SA-FS-SEC-001": "high", "SA-FS-SEC-002": "high", "SA-FS-SEC-003": "medium",
	"SA-PATCH-EOL-001": "critical", "SA-PATCH-RBT-001": "medium", "SA-PATCH-WIN-001": "high",
}

var families = map[string][]platform.Host{
	"linux": {
		host("debian"), host("rhel"), host("suse"), host("alpine"), host("arch"), host("amazon"), host("oracle"),
	},
	"windows": {{OSFamily: "windows"}},
	"darwin":  {{OSFamily: "darwin"}},
}

func host(fam string) platform.Host {
	return platform.Host{OSFamily: "linux", Distro: platform.Distro{Family: fam, ID: fam, VersionID: "9", Major: "9"}}
}

// TestRemediationCoverage (SC-005): toda regla de severidad media o superior tiene una
// variante NO genérica con verificación para cada familia de SO donde aplica.
func TestRemediationCoverage(t *testing.T) {
	eng, err := rules.RemediationEngine()
	if err != nil {
		t.Fatal(err)
	}
	all := map[string]string{}
	for k, v := range detectorRules {
		all[k] = v
	}
	rl, _ := rules.All()
	for _, r := range rl {
		all[r.ID] = r.Severity
	}
	for id, sev := range all {
		if rs.SeverityRank(sev) < rs.SeverityRank(rs.SeverityMedium) {
			continue
		}
		tpl, ok := eng.Template(id)
		if !ok {
			t.Errorf("%s: sin plantilla de remediación", id)
			continue
		}
		applies := tpl.AppliesTo
		if len(applies) == 0 {
			applies = []string{"linux", "windows", "darwin"}
		}
		for _, osf := range applies {
			for _, h := range families[osf] {
				// Reglas de hardening limitadas a ciertas distribuciones.
				if r := findRule(rl, id); r != nil && len(r.AppliesTo.DistroFamily) > 0 && !in(r.AppliesTo.DistroFamily, h.Distro.Family) {
					continue
				}
				res, err := eng.Render(id, h, nil)
				if err != nil {
					t.Errorf("%s/%s/%s: %v", id, osf, h.Distro.Family, err)
					continue
				}
				if res.Remediation.Generic || len(res.Remediation.Steps) == 0 {
					t.Errorf("%s: sin variante específica para %s/%s", id, osf, h.Distro.Family)
				}
				if res.Verification == nil || res.Verification.Description == "" {
					t.Errorf("%s: sin verificación para %s/%s", id, osf, h.Distro.Family)
				}
			}
		}
	}
}

func findRule(rl []rules.Rule, id string) *rules.Rule {
	for i := range rl {
		if rl[i].ID == id {
			return &rl[i]
		}
	}
	return nil
}

func in(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
