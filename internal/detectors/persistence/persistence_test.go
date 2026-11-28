package persistence

import (
	"strings"
	"testing"

	"server-analytic/internal/detectors/detectortest"
	"server-analytic/internal/platform"
	rs "server-analytic/pkg/reportschema"
)

func find(fs []rs.Finding, mech, locContains string) *rs.Finding {
	for i, f := range fs {
		if f.Evidence["mechanism"] == mech && strings.Contains(f.Evidence["location"].(string), locContains) {
			return &fs[i]
		}
	}
	return nil
}

func TestLinuxPersistence(t *testing.T) {
	env := detectortest.Env(t, "../../../testdata/persistence/linux", platform.Host{}, nil, nil)
	r := detectortest.Run(t, Detector{}, env)
	cases := []struct {
		mech, loc, sev string
	}{
		{"systemd", "updater.service", rs.SeverityHigh},
		{"cron", "/etc/cron.d/sysupdate", rs.SeverityHigh},
		{"ld.so.preload", "/etc/ld.so.preload", rs.SeverityCritical},
		{"kernel-module", "/proc/modules", rs.SeverityHigh},
		{"ssh-forced-command", "authorized_keys", rs.SeverityMedium},
		{"cron", "crontabs/bob", rs.SeverityLow},
	}
	for _, c := range cases {
		f := find(r.Findings, c.mech, c.loc)
		if f == nil {
			t.Errorf("falta %s en %s", c.mech, c.loc)
			continue
		}
		if f.Severity != c.sev {
			t.Errorf("%s %s: severidad %s want %s", c.mech, c.loc, f.Severity, c.sev)
		}
		if f.Remediation == nil || f.Remediation.Generic {
			t.Errorf("%s: remediación linux faltante", c.mech)
		}
	}
	if find(r.Findings, "systemd", "ssh.service") != nil {
		t.Error("ssh.service con paquete no debe reportarse")
	}
	if f := find(r.Findings, "cron", "/etc/crontab"); f != nil {
		t.Errorf("/etc/crontab estándar no debe reportarse: %+v", f.Evidence)
	}
	if f := find(r.Findings, "kernel-module", "/proc/modules"); !strings.Contains(f.Evidence["target"].(string), "rootkit") {
		t.Error("módulo rootkit")
	}
}

func TestWindowsTasks(t *testing.T) {
	env := detectortest.Env(t, "../../../testdata/persistence/windows", platform.Host{OSFamily: "windows"}, nil, nil)
	r := detectortest.Run(t, Detector{}, env)
	f := find(r.Findings, "scheduled-task", "Updater")
	if f == nil || f.Severity != rs.SeverityHigh || f.Evidence["user"] != "S-1-5-18" {
		t.Fatalf("tarea maliciosa: %+v", r.Findings)
	}
	if find(r.Findings, "scheduled-task", "Defrag") != nil {
		t.Error("tarea del sistema no debe reportarse")
	}
}

func TestDarwinLaunchd(t *testing.T) {
	env := detectortest.Env(t, "../../../testdata/persistence/darwin", platform.Host{OSFamily: "darwin"}, nil, nil)
	r := detectortest.Run(t, Detector{}, env)
	f := find(r.Findings, "launchd", "com.evil.helper")
	if f == nil || f.Severity != rs.SeverityHigh || f.Remediation == nil || f.Remediation.Generic {
		t.Fatalf("%+v", r.Findings)
	}
}
