//go:build integration && linux

package nonet

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestNoNetworkSyscalls ejecuta el análisis completo bajo strace y verifica que no haya
// connect/bind/listen sobre AF_INET/AF_INET6 (SC-003). Si unshare --net está disponible,
// además corre aislado sin red.
func TestNoNetworkSyscalls(t *testing.T) {
	if _, err := exec.LookPath("strace"); err != nil {
		t.Skip("strace no disponible")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "server-analytic")
	b := exec.Command("go", "build", "-o", bin, "./cmd/server-analytic")
	b.Dir = "../.."
	b.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := b.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	trace := filepath.Join(dir, "trace.txt")
	args := []string{"-f", "-qq", "-e", "trace=connect,bind,listen", "-o", trace, bin, "scan", "--plain",
		"--output-dir", filepath.Join(dir, "out"), "--data-dir", filepath.Join(dir, "data"), "--skip", "malware,filesystem", "--timeout", "90s"}
	cmd := exec.Command("strace", args...)
	if u, err := exec.LookPath("unshare"); err == nil && exec.Command(u, "--net", "--map-root-user", "true").Run() == nil {
		cmd = exec.Command(u, append([]string{"--net", "--map-root-user", "strace"}, args...)...)
		t.Log("ejecutando aislado con unshare --net")
	}
	out, _ := cmd.CombinedOutput()
	tr, err := os.ReadFile(trace)
	if err != nil {
		t.Fatalf("sin traza: %v\n%s", err, out)
	}
	bad := regexp.MustCompile(`(connect|bind|listen)\(.*(AF_INET|AF_INET6)`)
	var hits []string
	for _, l := range strings.Split(string(tr), "\n") {
		if bad.MatchString(l) {
			hits = append(hits, l)
		}
	}
	if len(hits) > 0 {
		t.Fatalf("llamadas de red detectadas (Principio I):\n%s", strings.Join(hits, "\n"))
	}
	t.Logf("0 llamadas connect/bind/listen sobre AF_INET/AF_INET6 (traza: %d líneas)", strings.Count(string(tr), "\n"))
}
