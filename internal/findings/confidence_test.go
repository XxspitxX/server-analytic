package findings

import (
	"testing"

	rs "server-analytic/pkg/reportschema"
)

// TestMalwareConfidence (spec 012, US1 T007): hash/firma → confirmed con evidencia; solo heurística →
// suspected (nunca confirmed, FR-004); varias señales se listan.
func TestMalwareConfidence(t *testing.T) {
	// Hash conocido → confirmed.
	c, sig := MalwareConfidence(&rs.MalwareIntel{Matches: []rs.MalwareMatch{{Engine: rs.EngineHash, Source: "malwarebazaar"}}})
	if c != rs.ConfidenceConfirmed || len(sig) != 1 || sig[0].Strength != rs.StrengthStrong {
		t.Fatalf("hash conocido debería ser confirmed con señal fuerte: %q %+v", c, sig)
	}
	// Solo heurística → suspected, nunca confirmed.
	c, _ = MalwareConfidence(&rs.MalwareIntel{Matches: []rs.MalwareMatch{{Engine: rs.EngineHeuristic, Source: "heuristic"}}})
	if c != rs.ConfidenceSuspected {
		t.Fatalf("solo heurística debería ser suspected, got %q", c)
	}
	if c == rs.ConfidenceConfirmed {
		t.Fatal("sin hash/firma NUNCA debe ser confirmed (FR-004)")
	}
	// Hash + YARA → confirmed, evidencia lista ambas (FR-002).
	c, sig = MalwareConfidence(&rs.MalwareIntel{Matches: []rs.MalwareMatch{
		{Engine: rs.EngineHash, Source: "malwarebazaar"}, {Engine: rs.EngineYara, Source: "yara-forge"}}})
	if c != rs.ConfidenceConfirmed || len(sig) != 2 {
		t.Fatalf("hash+yara: esperaba confirmed con 2 señales, got %q %+v", c, sig)
	}
	// Sin ficha → sin confianza.
	if c, _ := MalwareConfidence(nil); c != "" {
		t.Errorf("sin ficha no debería dar confianza, got %q", c)
	}
}

// TestAnnotateMalware (US1): Annotate fija la confianza de los hallazgos de malware.
func TestAnnotateMalware(t *testing.T) {
	fs := []rs.Finding{
		{Fingerprint: "a", MalwareIntel: &rs.MalwareIntel{Matches: []rs.MalwareMatch{{Engine: rs.EngineHash, Source: "mb"}}}},
		{Fingerprint: "b"}, // no malware → sin confianza por ahora
	}
	Annotate(fs)
	if fs[0].Confidence != rs.ConfidenceConfirmed || len(fs[0].EvidenceSignals) == 0 {
		t.Fatalf("hallazgo de malware debería anotarse: %+v", fs[0])
	}
}

// TestAnnotateVuln (spec 012, US2 T012): un hallazgo de vulnerabilidad emitido (pasó el rango) se
// anota como confirmed con evidencia consistente (version_in_range + advisory [+ kev]).
func TestAnnotateVuln(t *testing.T) {
	fs := []rs.Finding{
		{Fingerprint: "v1", Domain: rs.DomainOSPackages, VulnIDs: []string{"CVE-1"}, KnownExploited: true},
		{Fingerprint: "v2", Domain: rs.DomainAppDependencies, VulnIDs: []string{"CVE-2"}},
		{Fingerprint: "x", Domain: rs.DomainHardening}, // no es vuln → sin confianza
	}
	Annotate(fs)
	if fs[0].Confidence != rs.ConfidenceConfirmed {
		t.Fatalf("vuln con CVE debería ser confirmed, got %q", fs[0].Confidence)
	}
	hasKEV := false
	for _, s := range fs[0].EvidenceSignals {
		if s.Kind == "kev" {
			hasKEV = true
		}
	}
	if !hasKEV {
		t.Error("una vuln con explotación conocida debería listar la señal kev")
	}
	if fs[1].Confidence != rs.ConfidenceConfirmed {
		t.Errorf("vuln de app también confirmed, got %q", fs[1].Confidence)
	}
	if fs[2].Confidence != "" {
		t.Errorf("un hallazgo no-vuln/no-malware no debería anotarse, got %q", fs[2].Confidence)
	}
}

// TestFalsePositiveGuards (spec 012, SC-006): invariantes deterministas que reducen falsos positivos
// — un hallazgo sin señal fuerte NUNCA es confirmado; un no verificable no cuenta como confirmado.
func TestFalsePositiveGuards(t *testing.T) {
	// Malware solo heurístico: nunca confirmed (no es un falso positivo "confirmado").
	for _, eng := range []string{rs.EngineHeuristic, "otro"} {
		if c, _ := MalwareConfidence(&rs.MalwareIntel{Matches: []rs.MalwareMatch{{Engine: eng}}}); c == rs.ConfidenceConfirmed {
			t.Errorf("engine %q sin hash/firma no debe ser confirmed", eng)
		}
	}
	// Un hallazgo no verificable (confianza ya fijada) no se reclasifica a confirmed por Annotate.
	fs := []rs.Finding{{Fingerprint: "u", Domain: rs.DomainOSPackages, VulnIDs: []string{"CVE-X"}, Confidence: rs.ConfidenceUnverifiable}}
	Annotate(fs)
	if fs[0].Confidence != rs.ConfidenceUnverifiable {
		t.Errorf("un no verificable no debe pasar a %q", fs[0].Confidence)
	}
}
