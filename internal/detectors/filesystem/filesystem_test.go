package filesystem

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"server-analytic/internal/detectors/detectortest"
	"server-analytic/internal/platform"
	rs "server-analytic/pkg/reportschema"
)

const (
	awsKey    = "AKIAIOSFODNN7EXAMPLQ"
	awsSecret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
	ghToken   = "ghp_1234567890abcdefghijklmnopqrstuvwxyzAB"
	dbPass    = "SuperS3cretDB!"
)

func mk(t *testing.T, root, p string, data string, mode os.FileMode) {
	t.Helper()
	full := filepath.Join(root, p)
	_ = os.MkdirAll(filepath.Dir(full), 0o755)
	if err := os.WriteFile(full, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(full, mode); err != nil {
		t.Fatal(err)
	}
}

func fixture(t *testing.T) string {
	root := t.TempDir()
	mk(t, root, "etc/os-release", "ID=debian\nVERSION_ID=12\n", 0o644)
	mk(t, root, "var/lib/dpkg/status", "Package: passwd\nStatus: install ok installed\nVersion: 1\n\n", 0o644)
	mk(t, root, "var/lib/dpkg/info/passwd.list", "/usr/bin/passwd\n", 0o644)
	mk(t, root, "usr/bin/passwd", "bin", 0o755|os.ModeSetuid)
	mk(t, root, "usr/local/bin/helper", "bin", 0o755|os.ModeSetuid)
	mk(t, root, "tmp/.x/rootsh", "bin", 0o755|os.ModeSetuid)
	mk(t, root, "etc/cron.d/job", "* * * * * root true\n", 0o666)
	mk(t, root, "home/app/.env", "AWS_ACCESS_KEY_ID="+awsKey+"\nAWS_SECRET_ACCESS_KEY="+awsSecret+"\nDEBUG=true\nAPI_KEY=changeme\n", 0o644)
	mk(t, root, "home/app/.ssh/id_rsa", "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmU=\n-----END OPENSSH PRIVATE KEY-----\n", 0o600)
	mk(t, root, "srv/app/config.yml", "db:\n  url: postgres://app:"+dbPass+"@db:5432/app\ngithub: "+ghToken+"\n", 0o644)
	_ = os.MkdirAll(filepath.Join(root, "tmp"), 0o777)
	_ = os.Chmod(filepath.Join(root, "tmp"), 0o777|os.ModeSticky)
	return root
}

func TestFilesystem(t *testing.T) {
	root := fixture(t)
	env := detectortest.Env(t, root, platform.Host{}, nil, nil)
	r := detectortest.Run(t, Detector{}, env)
	got := map[string]rs.Finding{}
	for _, f := range r.Findings {
		k := f.Evidence["path"].(string) + "|" + f.Evidence["issue"].(string)
		if s, ok := f.Evidence["secret"].(map[string]any); ok {
			k += "|" + s["type"].(string)
		}
		got[k] = f
	}
	want := map[string]string{
		"/usr/local/bin/helper|suid_unusual":                    rs.SeverityHigh,
		"/tmp/.x/rootsh|suid_unusual":                           rs.SeverityCritical,
		"/etc/cron.d/job|world_writable":                        rs.SeverityHigh,
		"/home/app/.env|secret_exposed|aws_access_key":          rs.SeverityHigh,
		"/home/app/.env|secret_exposed|aws_secret_key":          rs.SeverityHigh,
		"/home/app/.ssh/id_rsa|secret_exposed|private_key":      rs.SeverityHigh,
		"/srv/app/config.yml|secret_exposed|db_url_credentials": rs.SeverityMedium,
		"/srv/app/config.yml|secret_exposed|github_token":       rs.SeverityHigh,
	}
	for k, sev := range want {
		f, ok := got[k]
		if !ok {
			t.Errorf("falta %s", k)
			continue
		}
		if f.Severity != sev {
			t.Errorf("%s: %s want %s", k, f.Severity, sev)
		}
		if f.Remediation == nil || f.Verification == nil {
			t.Errorf("%s: sin remediación", k)
		}
	}
	if _, ok := got["/usr/bin/passwd|suid_unusual"]; ok {
		t.Error("passwd con paquete no debe reportarse")
	}
	if _, ok := got["/tmp|world_writable"]; ok {
		t.Error("/tmp con sticky bit no debe reportarse")
	}
	for k := range got {
		if strings.Contains(k, "password_assignment") && strings.Contains(k, ".env") {
			t.Errorf("placeholder 'changeme' no debe reportarse: %s", k)
		}
	}
	// Test de redacción: ningún valor secreto aparece en la serialización.
	b, _ := json.Marshal(r.Findings)
	for _, s := range []string{awsKey, awsSecret, ghToken, dbPass, "b3BlbnNzaC1rZXktdjEAAAAABG5vbmU"} {
		if strings.Contains(string(b), s) {
			t.Fatalf("secreto filtrado en el reporte: %s", s[:6])
		}
	}
	sec := got["/home/app/.env|secret_exposed|aws_access_key"].Evidence["secret"].(map[string]any)
	if sec["prefix"] != "AKIA" || sec["length"] != 20 || sec["line"] != 1 {
		t.Fatalf("metadatos del secreto: %+v", sec)
	}
}
