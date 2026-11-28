package hardening

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"server-analytic/internal/detectors/detectortest"
	"server-analytic/internal/platform"
	"server-analytic/internal/rules"
)

func eval(t *testing.T, c rules.Check) Result {
	e := detectortest.Env(t, "../../../testdata/hardening", platform.Host{}, nil, nil)
	return Evaluate(context.Background(), e, rules.Rule{ID: "SA-TEST-X-001", Check: c})
}

func TestCheckTypes(t *testing.T) {
	cases := []struct {
		name string
		c    rules.Check
		want string
	}{
		{"file_regex absent falla", rules.Check{Type: "file_regex", Path: "/etc/ssh/sshd_config", Paths: []string{"/etc/ssh/sshd_config.d/*.conf"}, Pattern: `^\s*PermitRootLogin\s+yes`, Expect: "absent"}, Fail},
		{"file_regex absent pasa (comentado)", rules.Check{Type: "file_regex", Path: "/etc/ssh/sshd_config", Pattern: `^\s*PermitRootLogin\s+no`, Expect: "absent"}, Pass},
		{"file_regex en drop-in", rules.Check{Type: "file_regex", Path: "/etc/ssh/sshd_config", Paths: []string{"/etc/ssh/sshd_config.d/*.conf"}, Pattern: `^\s*X11Forwarding\s+yes`, Expect: "absent"}, Fail},
		{"file_regex present pasa", rules.Check{Type: "file_regex", Path: "/etc/ssh/sshd_config", Pattern: `^\s*PasswordAuthentication\s+no`, Expect: "present"}, Pass},
		{"file_regex present falla", rules.Check{Type: "file_regex", Path: "/etc/ssh/sshd_config", Pattern: `^\s*MaxAuthTries\s+[1-4]\b`, Expect: "present"}, Fail},
		{"file_regex archivo ausente skip", rules.Check{Type: "file_regex", Path: "/etc/no", Pattern: "x", Expect: "present"}, Skip},
		{"file_regex archivo ausente fail", rules.Check{Type: "file_regex", Path: "/etc/no", Pattern: "x", Expect: "present", Missing: "fail"}, Fail},
		{"sysctl falla", rules.Check{Type: "sysctl", Key: "net.ipv4.ip_forward", Expect: "0"}, Fail},
		{"sysctl pasa", rules.Check{Type: "sysctl", Key: "kernel.randomize_va_space", Expect: "2"}, Pass},
		{"service disabled falla", rules.Check{Type: "service_state", Service: "telnet.socket", Expect: "disabled"}, Fail},
		{"service enabled falla", rules.Check{Type: "service_state", Service: "auditd", Expect: "enabled"}, Fail},
		{"service no instalado pasa disabled", rules.Check{Type: "service_state", Service: "rsh", Expect: "disabled"}, Pass},
		{"plist falla", rules.Check{Type: "plist_value", Path: "/Library/Preferences/com.apple.alf.plist", Key: "globalstate", Expect: "1", Op: "ge"}, Fail},
		{"registry fuera de windows skip", rules.Check{Type: "registry_value", Key: `HKLM\X`, Name: "y", Expect: "1"}, Skip},
		{"package_absent falla", rules.Check{Type: "package_absent", Packages: []string{"telnetd", "rsh-server"}}, Fail},
		{"package_present falla", rules.Check{Type: "package_present", Packages: []string{"auditd"}}, Fail},
		{"mount falla", rules.Check{Type: "mount_option", Mount: "/tmp", Options: []string{"nodev", "nosuid", "noexec"}}, Fail},
		{"mount pasa", rules.Check{Type: "mount_option", Mount: "/tmp", Options: []string{"nodev", "nosuid"}}, Pass},
		{"command sin allowlist skip", rules.Check{Type: "command_output", Command: "nada", Pattern: "x"}, Skip},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := eval(t, c.c)
			if r.Status != c.want {
				t.Fatalf("got %s want %s (%+v)", r.Status, c.want, r)
			}
			if r.Status == Fail && (r.Expected == "" || r.Actual == "") {
				t.Fatalf("fail sin expected/actual: %+v", r)
			}
		})
	}
}

// Los permisos se crean en tiempo de prueba (git no conserva modos).
func TestFilePerm(t *testing.T) {
	root := t.TempDir()
	_ = os.MkdirAll(filepath.Join(root, "etc"), 0o755)
	_ = os.WriteFile(filepath.Join(root, "etc/shadow"), []byte("x"), 0o644)
	_ = os.WriteFile(filepath.Join(root, "etc/passwd"), []byte("root:x:0:0::/root:/bin/sh\n"), 0o644)
	_ = os.Chmod(filepath.Join(root, "etc/shadow"), 0o644)
	_ = os.Chmod(filepath.Join(root, "etc/passwd"), 0o644)
	e := detectortest.Env(t, root, platform.Host{OSFamily: "linux", Distro: platform.Distro{Family: "debian", ID: "debian"}}, nil, nil)
	if r := Evaluate(context.Background(), e, rules.Rule{Check: rules.Check{Type: "file_perm", Path: "/etc/shadow", MaxMode: "0640"}}); r.Status != Fail || r.Actual != "modo 0644" {
		t.Fatalf("shadow: %+v", r)
	}
	if r := Evaluate(context.Background(), e, rules.Rule{Check: rules.Check{Type: "file_perm", Path: "/etc/passwd", MaxMode: "0644"}}); r.Status != Pass {
		t.Fatalf("passwd: %+v", r)
	}
}

func TestAppliesTo(t *testing.T) {
	e := detectortest.Env(t, "../../../testdata/hardening", platform.Host{}, nil, nil)
	if Applies(rules.Rule{AppliesTo: rules.AppliesTo{OSFamily: "windows"}}, e) {
		t.Fatal("regla windows no aplica en linux")
	}
	if Applies(rules.Rule{AppliesTo: rules.AppliesTo{OSFamily: "linux", DistroFamily: []string{"rhel"}}}, e) {
		t.Fatal("regla rhel no aplica en debian")
	}
	if !Applies(rules.Rule{AppliesTo: rules.AppliesTo{OSFamily: "linux", DistroFamily: []string{"debian"}}}, e) {
		t.Fatal("regla debian aplica")
	}
}

func TestDetectorEmitsEvidence(t *testing.T) {
	e := detectortest.Env(t, "../../../testdata/hardening", platform.Host{}, nil, nil)
	d := Detector{Rules: []rules.Rule{{ID: "SA-HARD-TST-001", CISRef: "5.2.10", Title: "SSH permite root", Severity: "high", Risk: "r",
		AppliesTo: rules.AppliesTo{OSFamily: "linux"},
		Check:     rules.Check{Type: "file_regex", Path: "/etc/ssh/sshd_config", Pattern: `^\s*PermitRootLogin\s+yes`, Expect: "absent"}}}}
	r := detectortest.Run(t, d, e)
	if len(r.Findings) != 1 {
		t.Fatalf("%+v", r.Findings)
	}
	ev := r.Findings[0].Evidence
	if ev["control_ref"] != "5.2.10" || ev["check_type"] != "file_regex" || ev["target"] != "/etc/ssh/sshd_config" || ev["expected"] == "" || ev["actual"] == "" {
		t.Fatalf("evidencia: %+v", ev)
	}
}
