package findings

import (
	"regexp"
	"strings"
	"testing"

	rs "server-analytic/pkg/reportschema"
)

var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

func TestFingerprint(t *testing.T) {
	a := Fingerprint("SA-VULN-OS-001", "host1", "openssl|CVE-2024-1")
	if !hex64.MatchString(a) {
		t.Fatalf("fingerprint debe ser hex de 64: %q", a)
	}
	if a != Fingerprint("SA-VULN-OS-001", "host1", "openssl|CVE-2024-1") {
		t.Fatal("fingerprint debe ser determinista")
	}
	if a == Fingerprint("SA-VULN-OS-001", "host2", "openssl|CVE-2024-1") {
		t.Fatal("host distinto debe cambiar fingerprint")
	}
}

func TestFingerprintIgnoresInstalledVersion(t *testing.T) {
	f1 := New(Spec{RuleID: "SA-VULN-OS-001", HostID: "h", Domain: rs.DomainOSPackages, Severity: rs.SeverityHigh,
		Title: "x", Risk: "r", EvidenceKey: "openssl|CVE-1", Evidence: map[string]any{"version": "1.0"}})
	f2 := New(Spec{RuleID: "SA-VULN-OS-001", HostID: "h", Domain: rs.DomainOSPackages, Severity: rs.SeverityHigh,
		Title: "x", Risk: "r", EvidenceKey: "openssl|CVE-1", Evidence: map[string]any{"version": "1.1"}})
	if f1.Fingerprint != f2.Fingerprint {
		t.Fatal("la versión instalada no debe afectar el fingerprint")
	}
}

func TestSeverityOrder(t *testing.T) {
	order := []string{rs.SeverityCritical, rs.SeverityHigh, rs.SeverityMedium, rs.SeverityLow, rs.SeverityInfo}
	for i := 0; i < len(order)-1; i++ {
		if rs.SeverityRank(order[i]) <= rs.SeverityRank(order[i+1]) {
			t.Fatalf("%s debe ser mayor que %s", order[i], order[i+1])
		}
	}
}

func TestMergeKeepsHighestSeverityAndUnionsRefs(t *testing.T) {
	a := New(Spec{RuleID: "SA-X-Y-001", HostID: "h", Domain: rs.DomainProcesses, Severity: rs.SeverityMedium,
		Title: "t", Risk: "r", EvidenceKey: "k", References: []rs.Reference{{Type: "cve", ID: "CVE-1"}}})
	b := New(Spec{RuleID: "SA-X-Y-001", HostID: "h", Domain: rs.DomainProcesses, Severity: rs.SeverityCritical,
		Title: "t", Risk: "r", EvidenceKey: "k", References: []rs.Reference{{Type: "cve", ID: "CVE-1"}, {Type: "cve", ID: "CVE-2"}}})
	m := Merge(a, b)
	if m.Severity != rs.SeverityCritical {
		t.Fatalf("severidad esperada critical, got %s", m.Severity)
	}
	if len(m.References) != 2 {
		t.Fatalf("referencias esperadas 2 (unión), got %d", len(m.References))
	}
}

func TestTitleTruncated(t *testing.T) {
	f := New(Spec{RuleID: "SA-X-Y-001", HostID: "h", Domain: rs.DomainProcesses, Severity: rs.SeverityLow,
		Title: strings.Repeat("á", 130), Risk: "r", EvidenceKey: "k"})
	if n := len([]rune(f.Title)); n > 120 {
		t.Fatalf("título debe tener <= 120 caracteres, tiene %d", n)
	}
	if !strings.HasSuffix(f.Title, "…") {
		t.Fatal("título truncado debe terminar en …")
	}
}

func TestFingerprintIgnoresMalwareIntel(t *testing.T) {
	base := Spec{RuleID: "SA-MAL-HASH-001", HostID: "h", EvidenceKey: "/tmp/x|hash|sha256", Title: "t", Severity: rs.SeverityCritical}
	with := base
	with.MalwareIntel = &rs.MalwareIntel{Type: rs.MalwareMiner, Verdict: rs.VerdictRemove}
	with.Guides = []string{"type/miner"}
	a, b := New(base), New(with)
	if a.Fingerprint != b.Fingerprint {
		t.Fatalf("el fingerprint cambió con MalwareIntel: %s != %s", a.Fingerprint, b.Fingerprint)
	}
	if b.MalwareIntel == nil || b.MalwareIntel.Type != rs.MalwareMiner {
		t.Fatal("New debe copiar MalwareIntel")
	}
}
