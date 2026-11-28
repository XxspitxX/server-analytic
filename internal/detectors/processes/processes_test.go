package processes

import (
	"crypto/sha256"
	"strings"
	"testing"

	"server-analytic/internal/detectors"
	"server-analytic/internal/detectors/detectortest"
	"server-analytic/internal/platform"
	"server-analytic/internal/vulndb/vulndbtest"
	rs "server-analytic/pkg/reportschema"
)

func reasons(f rs.Finding) []string { return f.Evidence["reasons"].([]string) }

func has(f rs.Finding, r string) bool {
	for _, x := range reasons(f) {
		if x == r {
			return true
		}
	}
	return false
}

func TestSuspiciousProcesses(t *testing.T) {
	db := vulndbtest.Open(t, vulndbtest.Spec{MalwareHashes: [][32]byte{sha256.Sum256([]byte("binario-malo"))}})
	sys := detectortest.FakeSystem{
		Procs: []detectors.Proc{
			{PID: 1, Name: "bash", Exe: "/usr/bin/bash", HasTTY: true},                                                   // legítimo (paquete bash)
			{PID: 2, Name: "kworkerd", Exe: "/tmp/.x/kworkerd", Cmdline: "/tmp/.x/kworkerd --token=abc123 -o pool:3333"}, // temp + ioc + red
			{PID: 3, Name: "sshd", Exe: "/home/bob/.local/sshd"},                                                         // masquerade + sin paquete
			{PID: 4, Name: "miner", Exe: "/var/lib/x/miner", Deleted: true},                                              // borrado
			{PID: 5, Name: "custom", Exe: "/usr/bin/custom"},                                                             // sin paquete
			{PID: 6, Name: "app", Exe: "/opt/vendor/app"},                                                                // /opt: no sospechoso
		},
		Socks: []detectors.Socket{{Proto: "tcp", LocalAddr: "10.0.0.5", LocalPort: 40000, RemoteAddr: "45.1.2.3", RemotePort: 3333, State: "ESTABLISHED", PID: 2}},
	}
	env := detectortest.Env(t, "../../../testdata/procs", platform.Host{}, db, sys)
	r := detectortest.Run(t, Detector{}, env)
	by := map[int32]rs.Finding{}
	for _, f := range r.Findings {
		by[f.Evidence["pid"].(int32)] = f
	}
	if _, ok := by[1]; ok {
		t.Error("bash con paquete no debe reportarse")
	}
	if _, ok := by[6]; ok {
		t.Error("/opt no debe reportarse")
	}
	f2 := by[2]
	if !has(f2, ReasonTempPath) || !has(f2, ReasonIOC) || !has(f2, ReasonSuspiciousNet) || f2.Severity != rs.SeverityCritical || f2.RuleID != "SA-PROC-SUS-005" {
		t.Fatalf("pid 2: %+v", f2)
	}
	if c := f2.Evidence["cmdline"].(string); strings.Contains(c, "abc123") || !strings.Contains(c, "--token=****") {
		t.Fatalf("cmdline no redactada: %s", c)
	}
	if f2.Evidence["sha256"] == nil {
		t.Fatal("sha256 faltante")
	}
	if f := by[3]; !has(f, ReasonMasquerade) || f.Severity != rs.SeverityHigh {
		t.Fatalf("pid 3: %+v", f)
	}
	if f := by[4]; !has(f, ReasonDeleted) || f.Severity != rs.SeverityHigh {
		t.Fatalf("pid 4: %+v", f)
	}
	if f := by[5]; !has(f, ReasonUnpackaged) || f.Severity != rs.SeverityLow {
		t.Fatalf("pid 5: %+v", f)
	}
	for _, f := range r.Findings {
		if f.Remediation == nil || f.Verification == nil {
			t.Fatalf("sin remediación: %+v", f.RuleID)
		}
	}
}

func TestRedactAndTruncate(t *testing.T) {
	c := RedactCmdline("mysql -u root -pS3cret --password=x2 " + strings.Repeat("a", 600))
	if strings.Contains(c, "S3cret") || strings.Contains(c, "x2 ") || len([]rune(c)) > 512 {
		t.Fatalf("%q", c[:80])
	}
}

func TestMasquerade(t *testing.T) {
	if !masquerade("svchost.exe", `c:\users\public\svchost.exe`) || masquerade("svchost.exe", `c:\windows\system32\svchost.exe`) {
		t.Fatal("svchost")
	}
	if !masquerade("sshdd", "/tmp/sshdd") {
		t.Fatal("distancia 1")
	}
}
