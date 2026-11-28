package marks

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"server-analytic/internal/outfs"
	rs "server-analytic/pkg/reportschema"
)

var (
	hostA = strings.Repeat("a", 64)
	hostB = strings.Repeat("b", 64)
	fp1   = strings.Repeat("1", 64)
	fp2   = strings.Repeat("2", 64)
	shaX  = strings.Repeat("c", 64)
	shaY  = strings.Repeat("d", 64)
)

func store(t *testing.T) Store {
	t.Helper()
	dir := t.TempDir()
	w, err := outfs.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	return Store{Path: Path(dir), W: w}
}

func mk(fp, kind, reason string) Mark {
	return Mark{HostID: hostA, Fingerprint: fp, Kind: kind, Reason: reason, By: "ana"}
}

func TestValidate(t *testing.T) {
	ok := mk(fp1, rs.MarkFalsePositive, "binario del paquete")
	if err := Validate(ok); err != nil {
		t.Fatalf("marca válida rechazada: %v", err)
	}
	bad := []Mark{
		mk(fp1, "ignore", "motivo"),
		mk(fp1, rs.MarkAccepted, "no"),
		mk(fp1, rs.MarkAccepted, strings.Repeat("x", 501)),
		mk(fp1, rs.MarkAccepted, "con\nsalto"),
		{HostID: "HOST", Fingerprint: fp1, Kind: rs.MarkAccepted, Reason: "motivo"},
		mk("no-es-hex", rs.MarkAccepted, "motivo"),
		{HostID: hostA, Fingerprint: fp1, SHA256: "zz", Kind: rs.MarkAccepted, Reason: "motivo"},
	}
	for i, m := range bad {
		if Validate(m) == nil {
			t.Errorf("caso %d: debería rechazarse %+v", i, m)
		}
	}
}

func TestSetReplaceUnset(t *testing.T) {
	s := store(t)
	if _, err := s.Set(mk(fp1, rs.MarkFalsePositive, "primero")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Set(mk(fp1, rs.MarkAccepted, "segundo")); err != nil {
		t.Fatal(err)
	}
	ms, err := s.Load()
	if err != nil || len(ms) != 1 || ms[0].Kind != rs.MarkAccepted || ms[0].At == "" {
		t.Fatalf("una marca por huella, reemplazada: %+v %v", ms, err)
	}
	st, _ := os.Stat(s.Path)
	if st.Mode().Perm()&0o077 != 0 {
		t.Fatalf("permisos de marks.json: %v", st.Mode())
	}
	if ok, _ := s.Unset(hostA, fp1); !ok {
		t.Fatal("Unset debería quitar la marca")
	}
	if ok, _ := s.Unset(hostA, fp1); ok {
		t.Fatal("segundo Unset no debería encontrar nada")
	}
}

func TestCorruptKeepsBackup(t *testing.T) {
	s := store(t)
	_ = os.MkdirAll(filepath.Dir(s.Path), 0o700)
	_ = os.WriteFile(s.Path, []byte("{no es json"), 0o600)
	if ms, err := s.Load(); !errors.Is(err, ErrCorrupt) || ms != nil {
		t.Fatalf("dañado = sin marcas y ErrCorrupt: %v %v", ms, err)
	}
	if _, err := s.Set(mk(fp1, rs.MarkFalsePositive, "nuevo")); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(s.Path + ".bak"); string(b) != "{no es json" {
		t.Fatalf("la copia .bak debe guardar el contenido dañado: %q", b)
	}
}

func TestConcurrentWriters(t *testing.T) {
	s := store(t)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			fp := strings.Repeat(string("0123456789abcdef"[i]), 64)
			if _, err := s.Set(mk(fp, rs.MarkAccepted, "concurrente")); err != nil {
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()
	if ms, _ := s.Load(); len(ms) != 8 {
		t.Fatalf("se perdieron marcas: %d de 8", len(ms))
	}
}

func finding(fp, sev, sha string) rs.Finding {
	ev := map[string]any{"path": "/tmp/x"}
	if sha != "" {
		ev["sha256"] = sha
	}
	return rs.Finding{Fingerprint: fp, Severity: sev, Title: "Malware en /tmp/x", Evidence: ev}
}

func TestApply(t *testing.T) {
	ms := []Mark{
		{HostID: hostA, Fingerprint: fp1, SHA256: shaX, Kind: rs.MarkFalsePositive, Reason: "binario propio", By: "ana", At: "t1"},
		{HostID: hostA, Fingerprint: fp2, Kind: rs.MarkAccepted, Reason: "riesgo aceptado", By: "ana", At: "t2"},
		{HostID: hostB, Fingerprint: strings.Repeat("3", 64), Kind: rs.MarkAccepted, Reason: "otro equipo", By: "x", At: "t3"},
	}
	fs := []rs.Finding{
		finding(fp1, rs.SeverityHigh, shaX),
		finding(fp2, rs.SeverityMedium, ""),
		finding(strings.Repeat("3", 64), rs.SeverityHigh, ""),
	}
	applied, expired := Apply(fs, hostA, ms)
	if applied != 2 || expired != 0 {
		t.Fatalf("applied=%d expired=%d", applied, expired)
	}
	if fs[0].Severity != rs.SeverityInfo || fs[0].Evidence["original_severity"] != rs.SeverityHigh || !Marked(fs[0]) ||
		!strings.HasSuffix(fs[0].Title, "(marcado por el operador: falso positivo)") {
		t.Fatalf("marca de archivo no aplicada: %+v", fs[0])
	}
	if om := fs[0].Evidence["operator_mark"].(rs.OperatorMark); om.Reason != "binario propio" || om.By != "ana" || om.At != "t1" {
		t.Fatalf("operator_mark: %+v", om)
	}
	if fs[1].Severity != rs.SeverityInfo || !Marked(fs[1]) {
		t.Fatal("un hallazgo sin archivo se marca solo por la huella")
	}
	if fs[2].Severity != rs.SeverityHigh || Marked(fs[2]) {
		t.Fatal("una marca de otro equipo no se aplica")
	}

	// El archivo cambió: la marca caduca y la severidad se conserva.
	fs = []rs.Finding{finding(fp1, rs.SeverityHigh, shaY)}
	applied, expired = Apply(fs, hostA, ms)
	if applied != 0 || expired != 1 || fs[0].Severity != rs.SeverityHigh || Marked(fs[0]) {
		t.Fatalf("caducada: applied=%d expired=%d %+v", applied, expired, fs[0])
	}
	if em := fs[0].Evidence["operator_mark_expired"].(rs.ExpiredMark); em.SHA256Marked != shaX {
		t.Fatalf("operator_mark_expired: %+v", em)
	}
}

func TestTitleStaysWithinSchema(t *testing.T) {
	fs := []rs.Finding{finding(fp2, rs.SeverityHigh, "")}
	fs[0].Title = strings.Repeat("título largo ", 12)[:118]
	Apply(fs, hostA, []Mark{{HostID: hostA, Fingerprint: fp2, Kind: rs.MarkAccepted, Reason: "ok ok", By: "a", At: "t"}})
	if n := len([]rune(fs[0].Title)); n > 120 {
		t.Fatalf("título de %d caracteres (máximo 120)", n)
	}
}

// Revisión de código: si el hash actual ya no se pudo calcular, la marca vence.
func TestMissingHashExpires(t *testing.T) {
	ms := []Mark{{HostID: hostA, Fingerprint: fp1, SHA256: shaX, Kind: rs.MarkFalsePositive, Reason: "binario propio", By: "ana", At: "t"}}
	fs := []rs.Finding{finding(fp1, rs.SeverityHigh, "")}
	if applied, expired := Apply(fs, hostA, ms); applied != 0 || expired != 1 || fs[0].Severity != rs.SeverityHigh {
		t.Fatalf("sin hash actual la marca vence: %d %d %+v", applied, expired, fs[0])
	}
	f := finding(fp1, rs.SeverityHigh, shaX)
	Apply([]rs.Finding{f}, hostA, ms)
	g := []rs.Finding{f}
	Apply(g, hostA, ms)
	Unapply(&g[0])
	if g[0].Severity != rs.SeverityHigh || Marked(g[0]) || strings.Contains(g[0].Title, "marcado") {
		t.Fatalf("Unapply devuelve el hallazgo a su estado original: %+v", g[0])
	}
}
