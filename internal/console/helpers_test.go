package console

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"server-analytic/internal/broker"
	"server-analytic/internal/broker/serve"
	"server-analytic/internal/console/ai"
	"server-analytic/internal/outfs"
	rs "server-analytic/pkg/reportschema"
)

var (
	tHost  = strings.Repeat("a", 64)
	tOther = strings.Repeat("b", 64)
	tFPMal = strings.Repeat("1", 64)
	tFPDep = strings.Repeat("2", 64)
	tSHA   = strings.Repeat("c", 64)
	// Secretos de prueba armados por partes (para que los escáneres de secretos no los tomen).
	tAWS = "AKIA" + "ABCDEFGHIJKLMNOP"
	tGH  = "ghp_" + strings.Repeat("a1B2", 9)
)

func sp(s string) *string { return &s }

func tReport(host, proj string) *rs.Report {
	cmd := "cd '" + proj + "' && npm install lodash@4.17.21"
	return &rs.Report{SchemaVersion: rs.SchemaVersion, Host: rs.Host{HostID: host, Hostname: "srv-" + host[:1]}, StartedAt: "2026-11-24T10:00:00Z",
		Summary: rs.Summary{BySeverity: rs.SeverityCounts{High: 2}},
		Findings: []rs.Finding{
			{Fingerprint: tFPMal, RuleID: "SA-MAL-HEUR-001", Domain: rs.DomainMalware, Title: "Malware en /tmp/x", Severity: rs.SeverityHigh,
				Evidence: map[string]any{"path": "/tmp/x", "sha256": tSHA, "cmdline": "/tmp/x --password hunter2xyz --key " + tAWS},
				Risk:     "token " + tGH},
			{Fingerprint: tFPDep, RuleID: "SA-APP-VULN-001", Domain: rs.DomainAppDependencies, Title: "lodash vulnerable", Severity: rs.SeverityHigh,
				Evidence:    map[string]any{"component": map[string]any{"name": "lodash", "location": proj + "/package-lock.json", "project_dir": proj}},
				Remediation: &rs.Remediation{Steps: []rs.RemediationStep{{Order: 1, Description: "Actualizar", Command: sp(cmd)}}}},
		},
		FixPlan: &rs.FixPlan{Fixes: []rs.Fix{{ID: "FIX-ABC123", Title: "Actualizar lodash", Severity: rs.SeverityHigh, Fingerprints: []string{tFPDep},
			Counts: rs.FixCounts{High: 1, Total: 1}, FixCommand: cmd, Target: rs.FixTarget{Kind: "dependency", Name: "lodash", Location: proj}}}},
	}
}

// fakeLauncher registra las acciones locales.
type fakeLauncher struct {
	mu    sync.Mutex
	calls []string
	err   error
}

func (f *fakeLauncher) rec(s string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, s)
	return f.err
}
func (f *fakeLauncher) OpenFolder(p string, sel bool) error { return f.rec("folder|" + p) }
func (f *fakeLauncher) OpenHere(exe, dir, text string) error {
	return f.rec("here|" + dir + "|" + text)
}
func (f *fakeLauncher) OpenSteps(exe, fixID, hostID, outDir, dataDir string) error {
	return f.rec("steps|" + fixID)
}
func (f *fakeLauncher) Calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string{}, f.calls...)
}

type tc struct {
	c      *Console
	srv    *httptest.Server
	base   string
	cookie *http.Cookie
	csrf   string
	data   string
	proj   string
	l      *fakeLauncher
}

// newTC arma una consola con el broker real sobre pipes y un servidor en 127.0.0.1.
func newTC(t *testing.T, aiCfg *ai.Config) *tc {
	t.Helper()
	root := t.TempDir()
	out, data, proj := filepath.Join(root, "out"), filepath.Join(root, "data"), filepath.Join(root, "proj")
	_ = os.MkdirAll(proj, 0o700)
	for id, host := range map[string]string{"srv-a": tHost, "srv-b": tOther} {
		d := filepath.Join(out, id)
		_ = os.MkdirAll(d, 0o700)
		b, _ := json.Marshal(tReport(host, proj))
		_ = os.WriteFile(filepath.Join(d, "report.json"), b, 0o600)
	}
	w, _ := outfs.New(data)
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		_ = serve.Serve(ctx, inR, outW, serve.Config{OutDir: out, DataDir: data, HostID: tHost, Hostname: "srv-a", User: "ana", Writer: w, AIAllowed: true,
			Inspect: func(ctx context.Context, r *rs.Report, f rs.Finding) (any, error) {
				return map[string]any{"fingerprint": f.Fingerprint, "cmdline": "/tmp/x --password hunter2xyz"}, nil
			}})
		_ = outW.Close()
	}()
	cl := broker.NewClient(inW, outR)
	var h broker.Hello
	if err := cl.Call(context.Background(), broker.OpHello, broker.HelloArgs{Protocol: broker.Protocol}, &h); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	if aiCfg == nil {
		aiCfg = ai.Defaults()
	}
	fl := &fakeLauncher{}
	c := &Console{sess: newSession(port, nil), b: cl, hello: h, exe: "/usr/bin/server-analytic", outDir: out, dataDir: data,
		idle: 30 * time.Minute, launcher: fl, stopCh: make(chan string, 1), idxCache: map[string]string{}, fleet: newFleetState()}
	c.sess.abuse = c.stop
	c.ai = newTestAI(aiCfg)
	srv := httptest.NewUnstartedServer(c.sess.guard(c.routes()))
	srv.Listener = l
	srv.Start()
	t.Cleanup(func() { srv.Close(); cancel(); _ = inW.Close() })
	x := &tc{c: c, srv: srv, base: srv.URL, data: data, proj: proj, l: fl}
	return x
}

// newTestAI arma la IA sin resolver DNS real (las pruebas usan 127.0.0.1).
func newTestAI(cfg *ai.Config) *aiState {
	s := &aiState{budget: cfg.AI.ContextChars, marker: "m4rk3r", resolve: ai.SystemResolver}
	name, p := cfg.Active()
	if p == nil {
		return s
	}
	s.name = name
	c, err := ai.New(context.Background(), name, *p, s.resolve, os.Getenv)
	if err != nil {
		s.err = err.Error()
		return s
	}
	s.client = c
	return s
}

// pair entra con el código de emparejamiento y guarda la cookie y el CSRF.
func (x *tc) pair(t *testing.T) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, x.base+"/pair", strings.NewReader(`{"code":"`+x.c.sess.code+`"}`))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("pair: %v", resp.Status)
	}
	for _, ck := range resp.Cookies() {
		if ck.Name == cookieName {
			x.cookie = ck
		}
	}
	var s map[string]any
	x.get(t, "/api/session", &s)
	x.csrf, _ = s["csrf"].(string)
	// La primera lista habilita los ID de reporte en el broker.
	x.get(t, "/api/reports", nil)
}

func (x *tc) do(t *testing.T, method, path, body string, hdr map[string]string) *http.Response {
	t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req, _ := http.NewRequest(method, x.base+path, r)
	if x.cookie != nil {
		req.AddCookie(x.cookie)
	}
	if method == http.MethodPost && x.csrf != "" {
		req.Header.Set("X-SA-CSRF", x.csrf)
	}
	for k, v := range hdr {
		if k == "Host" {
			req.Host = v
		} else {
			req.Header.Set(k, v)
		}
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func (x *tc) get(t *testing.T, path string, out any) int {
	t.Helper()
	resp := x.do(t, http.MethodGet, path, "", nil)
	defer func() { _ = resp.Body.Close() }()
	if out != nil {
		_ = json.NewDecoder(resp.Body).Decode(out)
	}
	return resp.StatusCode
}

func (x *tc) post(t *testing.T, path, body string, out any) int {
	t.Helper()
	resp := x.do(t, http.MethodPost, path, body, nil)
	defer func() { _ = resp.Body.Close() }()
	if out != nil {
		_ = json.NewDecoder(resp.Body).Decode(out)
	}
	return resp.StatusCode
}

func readLog(t *testing.T, data string) string {
	t.Helper()
	b, _ := os.ReadFile(serve.LogPath(data))
	return string(b)
}

// text hace la petición y devuelve el cuerpo (cerrándolo).
func (x *tc) text(t *testing.T, method, path, b string) string {
	t.Helper()
	resp := x.do(t, method, path, b, nil)
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	return string(raw)
}
