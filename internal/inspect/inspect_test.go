package inspect

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"server-analytic/internal/detectors"
	rs "server-analytic/pkg/reportschema"
)

type fakeSys struct {
	procs  []detectors.Proc
	socks  []detectors.Socket
	err    error
	sleep  time.Duration
	detail map[int32]detectors.ProcDetail
}

func (f fakeSys) Processes(ctx context.Context) ([]detectors.Proc, error) {
	if f.sleep > 0 {
		select {
		case <-time.After(f.sleep):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return f.procs, f.err
}
func (f fakeSys) Sockets(ctx context.Context) ([]detectors.Socket, error) { return f.socks, nil }
func (f fakeSys) Detail(ctx context.Context, pid int32) (detectors.ProcDetail, error) {
	return f.detail[pid], nil
}

func malware(path, sha string, engines ...string) rs.Finding {
	var ms []rs.MalwareMatch
	for _, e := range engines {
		ms = append(ms, rs.MalwareMatch{Engine: e, Rule: e + "-rule"})
	}
	return rs.Finding{Fingerprint: strings.Repeat("1", 64), Domain: rs.DomainMalware, Evidence: map[string]any{"path": path, "sha256": sha},
		MalwareIntel: &rs.MalwareIntel{Matches: ms}}
}

// nonTempDir crea una carpeta fuera de /tmp (t.TempDir está en /tmp y cuenta como temporal).
func nonTempDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp(".", "testdata-run-")
	if err != nil {
		t.Fatal(err)
	}
	abs, _ := filepath.Abs(d)
	t.Cleanup(func() { _ = os.RemoveAll(abs) })
	return abs
}

func write(t *testing.T, dir, name, content string) (string, string) {
	t.Helper()
	p := filepath.Join(dir, name)
	_ = os.WriteFile(p, []byte(content), 0o700)
	h, _ := hashFile(p)
	return p, h
}

// TestSignalsTable (SC-004): los dos escenarios de la historia 2 y las reglas decisivas.
func TestSignalsTable(t *testing.T) {
	dir := nonTempDir(t)
	pkgFile, h1 := write(t, dir, "ls", "binario legítimo")
	owned := func(context.Context, string) (*rs.FileOwner, error) {
		return &rs.FileOwner{Kind: rs.OwnerOSPackage, Name: "coreutils", Version: "9.4", Integrity: "ok"}, nil
	}
	r := Check(context.Background(), Deps{GOOS: "linux", Elevated: true, System: fakeSys{}, Owner: owned}, malware(pkgFile, h1, "heuristic"))
	if r.Suggestion.Verdict != LikelyFalsePositive {
		t.Fatalf("archivo de paquete sin modificar: %s %v", r.Suggestion.Verdict, r.Signals)
	}

	// /tmp no siempre es el TempDir de las pruebas: se usa una ruta /tmp real.
	tmp, err := os.MkdirTemp("/tmp", "sa-inspect-")
	if err != nil {
		t.Skip("sin /tmp")
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	evil, h2 := write(t, tmp, "xmrig", "minero")
	sys := fakeSys{
		procs: []detectors.Proc{{PID: 1, Name: "systemd", Exe: "/usr/lib/systemd/systemd"}, {PID: 40, PPID: 1, Name: "bash", Exe: "/usr/bin/bash", User: "www"},
			{PID: 4312, PPID: 40, Name: "xmrig", Exe: evil, User: "www", Cmdline: evil + " --password hunter2xyz"}},
		socks:  []detectors.Socket{{Proto: "tcp", LocalAddr: "10.0.0.5", LocalPort: 40000, RemoteAddr: "45.9.1.2", RemotePort: 3333, State: "ESTABLISHED", PID: 4312}},
		detail: map[int32]detectors.ProcDetail{4312: {StartedAt: time.Unix(1700000000, 0), CPUPct: 97.5, RSS: 1 << 20}},
	}
	none := func(context.Context, string) (*rs.FileOwner, error) { return &rs.FileOwner{Kind: rs.OwnerNone}, nil }
	r = Check(context.Background(), Deps{GOOS: "linux", Elevated: true, System: sys, Owner: none}, malware(evil, h2, "heuristic"))
	if r.Suggestion.Verdict != Confirmed {
		t.Fatalf("sin dueño en /tmp con conexión pública: %s %v", r.Suggestion.Verdict, r.Signals)
	}
	if len(r.Processes) != 1 || r.Processes[0].Via != "exe" || len(r.Processes[0].Parents) != 2 || r.Processes[0].Parents[1].PID != 1 ||
		strings.Contains(r.Processes[0].Cmdline, "hunter2xyz") || r.Processes[0].CPUPct != 97.5 {
		t.Fatalf("proceso: %+v", r.Processes)
	}
	if len(r.Network) != 1 || !r.Network[0].PublicRemote {
		t.Fatalf("red: %+v", r.Network)
	}
	for _, s := range r.Signals {
		if s.Text == "" || (s.Source != "report" && s.Source != "live") {
			t.Fatalf("señal sin texto u origen: %+v", s)
		}
	}

	// Un hash conocido es decisivo, aunque el archivo pertenezca a un paquete.
	r = Check(context.Background(), Deps{GOOS: "linux", Elevated: true, System: fakeSys{}, Owner: owned}, malware(pkgFile, h1, "hash"))
	if r.Suggestion.Verdict != Confirmed {
		t.Fatalf("hash conocido: %s", r.Suggestion.Verdict)
	}

	// Sin datos de la spec 006 (sin dueño conocido) nunca sale "probable falso positivo" por ser
	// de un paquete.
	r = Check(context.Background(), Deps{GOOS: "linux", Elevated: true, System: fakeSys{}}, malware(pkgFile, h1, "heuristic"))
	if r.Suggestion.Verdict == LikelyFalsePositive {
		t.Fatal("sin integridad no hay probable falso positivo por dueño")
	}

	// Firmado + solo heurística: probable falso positivo solo si el total llega a −3.
	signed := func(context.Context, string) Signature { return Signature{Status: "valid", Signer: "Apple"} }
	r = Check(context.Background(), Deps{GOOS: "darwin", Elevated: true, System: fakeSys{}, Owner: owned, Signature: signed}, malware(pkgFile, h1, "heuristic"))
	if r.Suggestion.Verdict != LikelyFalsePositive {
		t.Fatalf("firmado y de paquete: %s", r.Suggestion.Verdict)
	}
}

func TestSuggestThresholds(t *testing.T) {
	cases := []struct {
		ss   []Signal
		want string
	}{
		{[]Signal{{Direction: "+", Weight: 2}, {Direction: "+", Weight: 2}}, Confirmed},
		{[]Signal{{Direction: "+", Weight: 3}, {Direction: "+", Weight: 2}, {Direction: "-", Weight: 4}}, Undecided},
		{[]Signal{{Direction: "-", Weight: 3}, {Direction: "+", Weight: 1}, {Direction: "-", Weight: 1}}, LikelyFalsePositive},
		{[]Signal{{Direction: "-", Weight: 4}, {Direction: "+", Weight: 3}}, Undecided},
		{[]Signal{{Direction: "-", Weight: 4}, {Decisive: true, Direction: "+"}}, Confirmed},
		{nil, Undecided},
	}
	for i, c := range cases {
		if got := Suggest(c.ss).Verdict; got != c.want {
			t.Errorf("caso %d: %s, se esperaba %s", i, got, c.want)
		}
	}
}

func TestDiffAndGaps(t *testing.T) {
	dir := t.TempDir()
	p, _ := write(t, dir, "bin", "nuevo contenido")
	f := malware(p, strings.Repeat("0", 64), "heuristic")
	f.MalwareIntel.Links = rs.MalwareLinks{Processes: []rs.LinkProcess{{PID: 77, Exe: p}}, Persistence: []rs.LinkPersistence{{Mechanism: "cron", Location: "/etc/cron.d/x"}}}
	sys := fakeSys{procs: []detectors.Proc{{PID: 1, Name: "init"}, {PID: 900, Name: "otro"}, {PID: 91, PPID: 1, Name: "bin", Cmdline: "/usr/bin/python3 " + p}},
		socks: []detectors.Socket{{Proto: "tcp", LocalAddr: "0.0.0.0", LocalPort: 8080, State: "LISTEN", PID: 91}, {Proto: "tcp", LocalAddr: "10.0.0.1", LocalPort: 5, RemoteAddr: "1.2.3.4", RemotePort: 80, State: "ESTABLISHED", PID: 91}}}
	pers := func(context.Context) ([]PersistItem, error) {
		return []PersistItem{{Mechanism: "systemd", Location: "/etc/systemd/system/x.service", Target: p + " --run"}}, nil
	}
	r := Check(context.Background(), Deps{GOOS: "linux", Elevated: false, System: sys, Persistence: pers}, f)
	kinds := map[string]bool{}
	for _, d := range r.Diff {
		kinds[d.Kind] = true
	}
	for _, k := range []string{"hash_changed", "process_gone", "process_new", "conn_new", "persist_new", "persist_gone"} {
		if !kinds[k] {
			t.Errorf("falta la diferencia %s: %+v", k, r.Diff)
		}
	}
	if len(r.Processes) != 1 || r.Processes[0].Via != "arg" {
		t.Fatalf("proceso por argumento: %+v", r.Processes)
	}
	if len(r.Network) != 2 || !r.Network[0].Exposed {
		t.Fatalf("red: %+v", r.Network)
	}
	gap := false
	for _, g := range r.Incomplete {
		if g.Area == "processes" && strings.Contains(g.Reason, "sin privilegios") {
			gap = true
		}
	}
	if !gap {
		t.Fatalf("sin privilegios debe decir qué no vio: %+v", r.Incomplete)
	}

	// Archivo borrado.
	_ = os.Remove(p)
	r = Check(context.Background(), Deps{GOOS: "linux", Elevated: true, System: fakeSys{}}, f)
	if !r.File.Exists == false || len(r.Diff) == 0 || r.Diff[0].Kind != "file_missing" {
		t.Fatalf("archivo borrado: %+v", r.Diff)
	}

	// Error leyendo procesos: es una brecha, no "sin procesos".
	r = Check(context.Background(), Deps{GOOS: "linux", Elevated: true, System: fakeSys{err: errors.New("denegado")}}, f)
	if len(r.Incomplete) == 0 {
		t.Fatal("un error de procesos debe quedar en incomplete")
	}
	for _, s := range r.Signals {
		if s.ID == "no_activity" {
			t.Fatal("sin poder ver los procesos no se afirma 'sin actividad'")
		}
	}
}

func TestDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	r := Check(ctx, Deps{GOOS: "linux", System: fakeSys{sleep: time.Second}}, malware("/nope", "", "heuristic"))
	found := false
	for _, g := range r.Incomplete {
		if g.Area == "all" || g.Area == "processes" {
			found = true
		}
	}
	if !found {
		t.Fatalf("el plazo se respeta y se informa: %+v", r.Incomplete)
	}
}

// Si el dueño no se pudo averiguar, no se afirma "sin dueño" y se dice qué faltó.
func TestOwnerUnknown(t *testing.T) {
	dir := nonTempDir(t)
	p, h := write(t, dir, "x", "contenido")
	loading := func(context.Context, string) (*rs.FileOwner, error) { return nil, errors.New("el inventario todavía se está leyendo") }
	r := Check(context.Background(), Deps{GOOS: "linux", Elevated: true, System: fakeSys{}, Owner: loading}, malware(p, h, "heuristic"))
	for _, s := range r.Signals {
		if s.ID == "no_owner" {
			t.Fatal("dueño desconocido no es 'sin dueño'")
		}
	}
	if len(r.Incomplete) == 0 || r.Incomplete[0].Area != "owner" {
		t.Fatalf("debe decir que no pudo saber el dueño: %+v", r.Incomplete)
	}
}
