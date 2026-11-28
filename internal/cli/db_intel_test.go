package cli

import (
	"bytes"
	"strings"
	"testing"

	"server-analytic/internal/vulndb"
)

func TestPrintIntelCounters(t *testing.T) {
	var b bytes.Buffer
	m := vulndb.Manifest{Malware: vulndb.MalwareInfo{FamilySource: "malwarebazaar-csv", Families: 120, CuratedFamilies: 60, RulesMapped: 300,
		MaliciousPackages: map[string]int{"PyPI": 7, "npm": 40}}}
	printIntelCounters(&b, m)
	printIntelWarnings(&b, []string{vulndb.WarnMalwareIntelPartial})
	out := b.String()
	for _, want := range []string{"120 (60 curadas)", "malwarebazaar-csv", "300 reglas mapeadas", "PyPI 7", "npm 40", "Pub 0", "hashinfo.bin no coincide"} {
		if !strings.Contains(out, want) {
			t.Errorf("falta %q en:\n%s", want, out)
		}
	}
}
