//go:build integration && linux

package nonet

import (
	"bufio"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestConsoleOnlyLoopback (spec 008, SC-008; constitución, puerta "Pruebas de red"): la
// consola solo hace bind/listen en 127.0.0.1 y solo se conecta a 127.0.0.1 (el proveedor de IA
// configurado). Sin proveedor, no hace ningún connect a la red. Al cerrarse no queda el broker.
func TestConsoleOnlyLoopback(t *testing.T) {
	for _, tool := range []string{"strace", "script"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " no disponible")
		}
	}
	dir := t.TempDir()
	for _, p := range []string{"server-analytic", "server-analytic-console"} {
		b := exec.Command("go", "build", "-o", filepath.Join(dir, p), "./cmd/"+p)
		b.Dir = "../.."
		b.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, err := b.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
	}
	ai := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/models" {
			_, _ = io.WriteString(w, `{"data":[{"id":"m1"}]}`)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}\n\ndata: [DONE]\n\n")
	}))
	defer ai.Close()

	for _, withAI := range []bool{true, false} {
		t.Run(fmt.Sprintf("ia=%v", withAI), func(t *testing.T) {
			cfg := filepath.Join(dir, "console.yaml")
			y := "ai:\n  provider: \"\"\n"
			if withAI {
				y = "ai:\n  provider: local\n  providers:\n    local:\n      base-url: \"" + ai.URL + "\"\n      model: m1\n"
			}
			_ = os.WriteFile(cfg, []byte(y), 0o600)
			trace := filepath.Join(dir, fmt.Sprintf("trace-%v.txt", withAI))
			// La consola exige una terminal interactiva: script(1) le da una pty.
			inner := []string{"strace", "-f", "-qq", "-e", "trace=connect,bind,listen", "-o", trace,
				filepath.Join(dir, "server-analytic-console"), "--exe", filepath.Join(dir, "server-analytic"), "--no-browser", "--no-sudo",
				"--config", cfg, "--output-dir", filepath.Join(dir, "out"), "--data-dir", filepath.Join(dir, "data")}
			cmd := exec.Command("script", "-qfec", strings.Join(inner, " "), "/dev/null")
			cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
			stdout, _ := cmd.StdoutPipe()
			cmd.Stderr = os.Stderr
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			re := regexp.MustCompile(`(http://127\.0\.0\.1:\d+/)auth\?t=(\S+)`)
			sc := bufio.NewScanner(stdout)
			var base, token string
			deadline := time.Now().Add(30 * time.Second)
			for sc.Scan() && time.Now().Before(deadline) {
				if m := re.FindStringSubmatch(sc.Text()); m != nil {
					base, token = m[1], m[2]
					break
				}
			}
			go func() { _, _ = io.Copy(io.Discard, stdout) }()
			if base == "" {
				_ = cmd.Process.Kill()
				t.Fatal("la consola no imprimió su dirección")
			}
			jar, _ := cookiejar.New(nil)
			cl := &http.Client{Jar: jar, Timeout: 20 * time.Second}
			resp, err := cl.Get(base + "auth?t=" + token)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if withAI {
				var csrf string
				r2, err := cl.Get(base + "api/session")
				if err == nil {
					b, _ := io.ReadAll(r2.Body)
					_ = r2.Body.Close()
					if m := regexp.MustCompile(`"csrf":"([^"]+)"`).FindSubmatch(b); m != nil {
						csrf = string(m[1])
					}
				}
				_, _ = cl.Get(base + "api/reports")
				req, _ := http.NewRequest("POST", base+"api/ai/ask", strings.NewReader(`{"scope":"report","id":"x","question":"hola"}`))
				req.Header.Set("X-SA-CSRF", csrf)
				req.Header.Set("Content-Type", "application/json")
				if r3, err := cl.Do(req); err == nil {
					_ = r3.Body.Close()
				}
			}
			// Ctrl+C llega a todo el grupo de procesos de la terminal (strace y la consola).
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGINT)
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			select {
			case <-done:
			case <-time.After(20 * time.Second):
				_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
				t.Fatal("la consola no se cerró con Ctrl+C")
			}
			time.Sleep(time.Second)
			tr, err := os.ReadFile(trace)
			if err != nil {
				t.Fatal(err)
			}
			inet := regexp.MustCompile(`(connect|bind|listen)\(.*AF_INET6?`)
			loop := regexp.MustCompile(`inet_addr\("127\.0\.0\.1"\)|inet_pton\(AF_INET6, "(::1|::ffff:127\.0\.0\.1)"`)
			connects := 0
			for _, l := range strings.Split(string(tr), "\n") {
				if !inet.MatchString(l) {
					continue
				}
				if strings.Contains(l, "connect(") {
					connects++
				}
				if !loop.MatchString(l) && !strings.Contains(l, "listen(") {
					t.Errorf("llamada de red fuera de loopback: %s", l)
				}
			}
			if !withAI && connects > 0 {
				t.Errorf("sin IA no debe haber connect (hubo %d)", connects)
			}
			for _, pat := range []string{filepath.Join(dir, "server-analytic") + " console-broker", filepath.Join(dir, "server-analytic-console")} {
				if out, _ := exec.Command("pgrep", "-f", pat).Output(); len(out) > 0 {
					t.Errorf("quedó un proceso vivo (%s): %s", pat, out)
				}
			}
		})
	}
}
