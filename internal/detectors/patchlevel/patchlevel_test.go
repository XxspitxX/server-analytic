package patchlevel

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"server-analytic/internal/detectors/detectortest"
	"server-analytic/internal/platform"
	"server-analytic/internal/vulndb"
	"server-analytic/internal/vulndb/vulndbtest"
	rs "server-analytic/pkg/reportschema"
)

func w(t *testing.T, root, p, data string) {
	full := filepath.Join(root, p)
	_ = os.MkdirAll(filepath.Dir(full), 0o755)
	_ = os.WriteFile(full, []byte(data), 0o644)
}

func db(t *testing.T) *vulndb.DB {
	d := vulndbtest.Open(t, vulndbtest.Spec{
		EOL: []vulndb.EOLEntry{{Product: "centos", Cycle: "7", EOL: "2024-06-30"}, {Product: "ubuntu", Cycle: "22.04", EOL: "2032-04-01"}, {Product: "macos", Cycle: "12", EOL: "2024-09-16"}},
		KEV: []string{"CVE-2024-38063"},
		Win: []vulndbtest.Win{{Product: "windows-server-2019", Build: 17763, Updates: []vulndb.WinUpdate{
			{KB: "KB5039217", FixedUBR: 5936, CVEs: []string{"CVE-2024-30080"}},
			{KB: "KB5040430", FixedUBR: 6054, CVEs: []string{"CVE-2024-38063"}},
		}}},
	})
	d.SetNow(func() time.Time { return time.Date(2026, 11, 19, 0, 0, 0, 0, time.UTC) })
	return d
}

func TestCentOS7EOL(t *testing.T) {
	root := t.TempDir()
	w(t, root, "etc/redhat-release", "CentOS Linux release 7.9.2009 (Core)\n")
	env := detectortest.Env(t, root, platform.Host{}, db(t), nil)
	r := detectortest.Run(t, Detector{}, env)
	f := r.ByRule(RuleEOL)
	if len(f) != 1 || f[0].Severity != rs.SeverityCritical || f[0].Evidence["eol_date"] != "2024-06-30" {
		t.Fatalf("%+v", r.Findings)
	}
	if f[0].Remediation == nil || len(f[0].Remediation.Steps) == 0 {
		t.Fatal("remediación de migración")
	}
	if e := HostEOL(env); e == nil || !e.IsEOL {
		t.Fatal("HostEOL")
	}
}

func TestEOLFallbackWithoutDB(t *testing.T) {
	root := t.TempDir()
	w(t, root, "etc/redhat-release", "CentOS release 6.10 (Final)\n")
	env := detectortest.Env(t, root, platform.Host{}, nil, nil)
	r := detectortest.Run(t, Detector{}, env)
	if len(r.ByRule(RuleEOL)) != 1 || !r.HasLimit(rs.LimitedNoVulnDB) {
		t.Fatalf("sin base debe usar la tabla interna: %+v", r.Findings)
	}
}

func TestSupportedNotEOL(t *testing.T) {
	root := t.TempDir()
	w(t, root, "etc/os-release", "ID=ubuntu\nVERSION_ID=\"22.04\"\nNAME=Ubuntu\n")
	env := detectortest.Env(t, root, platform.Host{}, db(t), nil)
	r := detectortest.Run(t, Detector{}, env)
	if len(r.ByRule(RuleEOL)) != 0 {
		t.Fatal("ubuntu 22.04 tiene soporte")
	}
}

func TestRebootRequiredDebian(t *testing.T) {
	root := t.TempDir()
	w(t, root, "etc/os-release", "ID=debian\nVERSION_ID=12\n")
	w(t, root, "var/run/reboot-required", "*** System restart required ***\n")
	w(t, root, "var/run/reboot-required.pkgs", "linux-image-6.1.0-25-amd64\n")
	env := detectortest.Env(t, root, platform.Host{}, db(t), nil)
	r := detectortest.Run(t, Detector{}, env)
	f := r.ByRule(RuleReboot)
	if len(f) != 1 || f[0].Severity != rs.SeverityMedium || f[0].Remediation.Generic {
		t.Fatalf("%+v", r.Findings)
	}
}

func TestRebootRequiredRHELKernel(t *testing.T) {
	root := t.TempDir()
	w(t, root, "etc/os-release", "ID=rocky\nVERSION_ID=9.4\nID_LIKE=rhel\n")
	env := detectortest.Env(t, root, platform.Host{Kernel: "5.14.0-362.8.1.el9_3.x86_64"}, db(t), nil)
	// Inyecta un inventario con un kernel más nuevo.
	env.Inventory = fakeInventory(t, env, "kernel-core", "5.14.0-427.13.1.el9_4")
	r := detectortest.Run(t, Detector{}, env)
	if len(r.ByRule(RuleReboot)) != 1 {
		t.Fatalf("%+v", r.Findings)
	}
}

func TestWindowsMissingKB(t *testing.T) {
	env := detectortest.Env(t, t.TempDir(), platform.Host{OSFamily: "windows", WinServer: true, WinBuild: 17763, WinUBR: 5900, OSName: "Windows Server 2019"}, db(t), nil)
	r := detectortest.Run(t, Detector{}, env)
	f := r.ByRule(RuleWinKB)
	if len(f) != 1 || f[0].Severity != rs.SeverityHigh || !f[0].KnownExploited || f[0].Evidence["latest_kb"] != "KB5040430" {
		t.Fatalf("%+v", r.Findings)
	}
	if len(f[0].Evidence["missing_updates"].([]string)) != 2 {
		t.Fatal("deben listarse los 2 KB faltantes")
	}
}

func TestMacOSEOL(t *testing.T) {
	env := detectortest.Env(t, t.TempDir(), platform.Host{OSFamily: "darwin", OSName: "macOS", OSVersion: "12.7.6"}, db(t), nil)
	r := detectortest.Run(t, Detector{}, env)
	if len(r.ByRule(RuleEOL)) != 1 {
		t.Fatalf("macOS 12 es EOL: %+v", r.Findings)
	}
}
