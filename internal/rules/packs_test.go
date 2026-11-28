package rules

import (
	"testing"
	"unicode/utf8"

	"server-analytic/internal/remediation"
	rs "server-analytic/pkg/reportschema"
)

var knownTypes = map[string]bool{"file_regex": true, "file_perm": true, "sysctl": true, "service_state": true, "registry_value": true,
	"plist_value": true, "command_output": true, "package_absent": true, "package_present": true, "mount_option": true}

func TestPacksLint(t *testing.T) {
	all, err := All()
	if err != nil {
		t.Fatal(err)
	}
	if len(all) < 80 {
		t.Fatalf("se esperaban al menos 80 reglas, hay %d", len(all))
	}
	seen := map[string]bool{}
	for _, r := range all {
		if !ValidID(r.ID) {
			t.Errorf("%s: id inválido", r.ID)
		}
		if seen[r.ID] {
			t.Errorf("%s: id duplicado", r.ID)
		}
		seen[r.ID] = true
		if rs.SeverityRank(r.Severity) < 0 {
			t.Errorf("%s: severidad inválida %q", r.ID, r.Severity)
		}
		if r.Title == "" || utf8.RuneCountInString(r.Title) > 120 {
			t.Errorf("%s: título vacío o > 120", r.ID)
		}
		if r.Risk == "" {
			t.Errorf("%s: risk vacío", r.ID)
		}
		if !knownTypes[r.Check.Type] {
			t.Errorf("%s: tipo de verificación desconocido %q", r.ID, r.Check.Type)
		}
		if r.AppliesTo.OSFamily == "" {
			t.Errorf("%s: applies_to.os_family obligatorio", r.ID)
		}
		if r.Verification == nil || r.Verification.Description == "" {
			t.Errorf("%s: verificación obligatoria", r.ID)
		}
		if len(r.Remediation) == 0 {
			t.Errorf("%s: sin remediación", r.ID)
		}
	}
}

func TestTemplatesMergeIntoRemediation(t *testing.T) {
	ts, err := Templates()
	if err != nil {
		t.Fatal(err)
	}
	base, err := remediation.Default()
	if err != nil {
		t.Fatal(err)
	}
	e := base.Clone()
	if err := e.AddTemplates(ts); err != nil {
		t.Fatal(err)
	}
	if !e.Has("SA-HARD-LNX-001") || !e.Has("SA-HARD-WIN-001") || !e.Has("SA-HARD-MAC-001") {
		t.Fatal("faltan plantillas de hardening")
	}
}
