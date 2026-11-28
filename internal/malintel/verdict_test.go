package malintel

import (
	"strings"
	"testing"

	"server-analytic/internal/vulndb"
	rs "server-analytic/pkg/reportschema"
)

func hashM() []rs.MalwareMatch {
	return []rs.MalwareMatch{{Engine: rs.EngineHash, Confidence: rs.ConfidenceExact, Type: rs.MalwareMiner}}
}
func sigM() []rs.MalwareMatch {
	return []rs.MalwareMatch{{Engine: rs.EngineYara, Confidence: rs.ConfidenceSignature, Type: rs.MalwareWebshell}}
}
func heurM() []rs.MalwareMatch {
	return []rs.MalwareMatch{{Engine: rs.EngineHeuristic, Confidence: rs.ConfidenceHeuristic, Type: rs.MalwareWebshell}}
}

func dep(integrity string) rs.FileOwner {
	return rs.FileOwner{Kind: rs.OwnerDependency, Ecosystem: "PyPI", Name: "django", Version: "4.2.11", Project: "/var/www/app", Integrity: integrity}
}
func osPkg(integrity string) rs.FileOwner {
	return rs.FileOwner{Kind: rs.OwnerOSPackage, Ecosystem: "debian", Name: "tree", Version: "2.1.0-1", Integrity: integrity}
}

func TestDecideTable(t *testing.T) {
	ctxOwner := rs.FileOwner{Kind: rs.OwnerDependency, Ecosystem: "PyPI", Name: "ctx", Version: "0.2.6", Project: "/srv/api", Integrity: rs.IntegrityVerified}
	withFix := &vulndb.Match{Record: vulndb.Record{ID: "MAL-2022-1", Malicious: true, Ranges: []vulndb.Range{{Type: "ECOSYSTEM", Events: []vulndb.Event{{Introduced: "0.2.6"}, {Fixed: "0.2.7"}}}}}, FixedVersion: "0.2.7"}
	whole := &vulndb.Match{Record: vulndb.Record{ID: "MAL-2024-9", Malicious: true, Imitates: "requests", Ranges: []vulndb.Range{{Type: "ECOSYSTEM", Events: []vulndb.Event{{Introduced: "0"}}}}}}
	explicit := &vulndb.Match{Record: vulndb.Record{ID: "MAL-2024-7", Malicious: true, Versions: []string{"0.2.6", "0.2.5"}}}
	test := []rs.MalwareMatch{{Engine: rs.EngineYara, Confidence: rs.ConfidenceSignature, Type: rs.MalwareTest}}

	cases := []struct {
		name      string
		ms        []rs.MalwareMatch
		owner     rs.FileOwner
		mal       *vulndb.Match
		verdict   string
		severity  string
		reasonHas string
	}{
		{"EICAR", test, rs.FileOwner{Kind: rs.OwnerNone}, nil, rs.VerdictRemove, rs.SeverityInfo, "prueba"},
		{"malicioso con versión limpia", hashM(), ctxOwner, withFix, rs.VerdictUpdateDependency, rs.SeverityCritical, "0.2.7"},
		{"malicioso sin versión limpia", hashM(), ctxOwner, whole, rs.VerdictRemoveDependency, rs.SeverityCritical, "malicioso"},
		{"versiones afectadas explícitas", hashM(), ctxOwner, explicit, rs.VerdictUpdateDependency, rs.SeverityCritical, "0.2.5"},
		{"dependencia modificada", heurM(), dep(rs.IntegrityModified), nil, rs.VerdictReinstallDependency, rs.SeverityHigh, "no coincide"},
		{"paquete del SO modificado", heurM(), osPkg(rs.IntegrityModified), nil, rs.VerdictReinstallPackage, rs.SeverityHigh, "no coincide"},
		{"verificada + solo heurística", heurM(), dep(rs.IntegrityVerified), nil, rs.VerdictNoAction, rs.SeverityInfo, "hash coincide"},
		{"SO verificado + solo heurística", heurM(), osPkg(rs.IntegrityVerified), nil, rs.VerdictNoAction, rs.SeverityInfo, "tree"},
		{"verificada + hash", hashM(), dep(rs.IntegrityVerified), nil, rs.VerdictReinstallDependency, rs.SeverityHigh, "no catalogada"},
		{"verificada + firma", sigM(), dep(rs.IntegrityVerified), nil, rs.VerdictReinstallDependency, rs.SeverityHigh, "no catalogada"},
		{"SO verificado + firma", sigM(), osPkg(rs.IntegrityVerified), nil, rs.VerdictReinstallPackage, rs.SeverityHigh, "no catalogada"},
		{"no verificable nunca es no_action", heurM(), dep(rs.IntegrityUnverifiable), nil, rs.VerdictReinstallDependency, rs.SeverityHigh, "no verificable"},
		{"caché no verificable", heurM(), rs.FileOwner{Kind: rs.OwnerCache, Ecosystem: "Pub", Name: "x", Version: "1.0.0", Integrity: rs.IntegrityUnverifiable}, nil, rs.VerdictReinstallDependency, rs.SeverityHigh, "caché global"},
		{"sin dueño", hashM(), rs.FileOwner{Kind: rs.OwnerNone}, nil, rs.VerdictRemove, rs.SeverityHigh, ""},
	}
	for _, c := range cases {
		v, reason, sev, d := Decide(c.ms, c.owner, c.mal, rs.SeverityHigh)
		if v != c.verdict || sev != c.severity {
			t.Errorf("%s: veredicto %s/%s, se esperaba %s/%s", c.name, v, sev, c.verdict, c.severity)
		}
		if c.reasonHas != "" && !strings.Contains(reason, c.reasonHas) {
			t.Errorf("%s: el motivo %q no menciona %q", c.name, reason, c.reasonHas)
		}
		for _, bad := range []string{"sudo ", "pip install", "apt-get", "$("} {
			if strings.Contains(reason, bad) {
				t.Errorf("%s: el motivo no debe tener comandos: %q", c.name, reason)
			}
		}
		switch v {
		case rs.VerdictUpdateDependency, rs.VerdictRemoveDependency:
			if d == nil || d.Name != "ctx" || d.InstalledVersion != "0.2.6" || len(d.Projects) != 1 {
				t.Errorf("%s: dependency %+v", c.name, d)
			}
		}
	}
	_, _, _, d := Decide(hashM(), ctxOwner, withFix, rs.SeverityHigh)
	if d.CleanVersion != "0.2.7" {
		t.Fatalf("clean_version: %+v", d)
	}
	_, _, _, d = Decide(hashM(), ctxOwner, whole, rs.SeverityHigh)
	if d.Imitates != "requests" || d.CleanVersion != "" {
		t.Fatalf("imitates: %+v", d)
	}
	_, _, _, d = Decide(hashM(), ctxOwner, explicit, rs.SeverityHigh)
	if len(d.AffectedVersions) != 2 || d.CleanVersion != "" {
		t.Fatalf("affected_versions: %+v", d)
	}
}
