// Package detectortest ayuda a probar detectores con fixtures.
package detectortest

import (
	"context"
	"sync"
	"testing"

	"server-analytic/internal/detectors"
	"server-analytic/internal/inventory"
	"server-analytic/internal/platform"
	"server-analytic/internal/rules"
	"server-analytic/internal/sysexec"
	"server-analytic/internal/sysfs"
	"server-analytic/internal/vulndb"
	rs "server-analytic/pkg/reportschema"
)

// FakeSystem es una fuente de procesos/sockets fija.
type FakeSystem struct {
	Procs []detectors.Proc
	Socks []detectors.Socket
}

// Processes implementa detectors.SystemSource.
func (f FakeSystem) Processes(context.Context) ([]detectors.Proc, error) { return f.Procs, nil }

// Sockets implementa detectors.SystemSource.
func (f FakeSystem) Sockets(context.Context) ([]detectors.Socket, error) { return f.Socks, nil }

// Recorder es un Emitter que guarda todo.
type Recorder struct {
	mu        sync.Mutex
	Findings  []rs.Finding
	Warnings  []string
	LimitedBy []string
	Items     int
}

// Finding implementa detectors.Emitter.
func (r *Recorder) Finding(f rs.Finding) {
	r.mu.Lock()
	r.Findings = append(r.Findings, f)
	r.mu.Unlock()
}

// Progress implementa detectors.Emitter.
func (r *Recorder) Progress(done int, _ *int) { r.mu.Lock(); r.Items = done; r.mu.Unlock() }

// Warning implementa detectors.Emitter.
func (r *Recorder) Warning(code, msg string) {
	r.mu.Lock()
	r.Warnings = append(r.Warnings, code+": "+msg)
	r.mu.Unlock()
}

// Limit implementa detectors.Emitter.
func (r *Recorder) Limit(l, _ string) {
	r.mu.Lock()
	r.LimitedBy = append(r.LimitedBy, l)
	r.mu.Unlock()
}

// ByRule devuelve los hallazgos de una regla.
func (r *Recorder) ByRule(id string) []rs.Finding {
	var out []rs.Finding
	for _, f := range r.Findings {
		if f.RuleID == id {
			out = append(out, f)
		}
	}
	return out
}

// HasLimit indica si se registró la limitación.
func (r *Recorder) HasLimit(l string) bool {
	for _, x := range r.LimitedBy {
		if x == l {
			return true
		}
	}
	return false
}

// Env construye un entorno de prueba sobre un fixture.
func Env(t testing.TB, fixture string, host platform.Host, db *vulndb.DB, sys detectors.SystemSource) *detectors.Env {
	t.Helper()
	fs := sysfs.Dir(fixture)
	rem, err := rules.RemediationEngine()
	if err != nil {
		t.Fatal(err)
	}
	if host.HostID == "" {
		host.HostID = "0000000000000000000000000000000000000000000000000000000000000000"
	}
	if host.OSFamily == "" {
		host.OSFamily = "linux"
	}
	if host.IsLinux() && host.Distro.ID == "" {
		host.Distro = platform.ParseOSRelease(fs)
	}
	if host.Privilege == "" {
		host.Privilege = rs.PrivilegeAdmin
	}
	if sys == nil {
		sys = FakeSystem{}
	}
	return &detectors.Env{
		Host: host, FS: fs, Exec: sysexec.NewWith(map[string]sysexec.Spec{}),
		Inventory:   inventory.NewCollector(fs, inventory.Options{Host: host}),
		DB:          db,
		Remediation: rem,
		System:      sys,
	}
}

// Run ejecuta un detector y devuelve lo emitido.
func Run(t testing.TB, d detectors.Detector, env *detectors.Env) *Recorder {
	t.Helper()
	r := &Recorder{}
	if err := d.Run(context.Background(), env, r); err != nil {
		t.Fatalf("Run: %v", err)
	}
	return r
}
