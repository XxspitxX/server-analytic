package apply

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"server-analytic/internal/platform"
	"server-analytic/internal/remediation"
	"server-analytic/internal/termio"
	rs "server-analytic/pkg/reportschema"
)

// rep renderiza la guía real (plantillas embebidas) del hallazgo representativo.
func rep(t *testing.T, rule string, h platform.Host, vars remediation.Vars) *rs.Finding {
	t.Helper()
	eng, err := remediation.Default()
	if err != nil {
		t.Fatal(err)
	}
	r, err := eng.Render(rule, h, vars)
	if err != nil {
		t.Fatal(err)
	}
	return &rs.Finding{RuleID: rule, Risk: r.Risk, Remediation: r.Remediation, Verification: r.Verification}
}

func linuxHost(family string) platform.Host {
	return platform.Host{OSFamily: "linux", Distro: platform.Distro{Family: family, ID: family, VersionID: "12", Major: "12"}}
}

func upgradeRep(t *testing.T, family, pkg string) *rs.Finding {
	return rep(t, "SA-VULN-OS-001", linuxHost(family), remediation.Vars{"Package": pkg, "Version": "1.0", "FixedVersion": "3.0.15", "VulnID": "CVE-2024-0001"})
}

func malwareRep(t *testing.T, path string) *rs.Finding {
	return rep(t, "SA-MAL-HASH-001", linuxHost("debian"), remediation.Vars{"Path": path, "SHA256": "abc"})
}

func quarantineFix(t *testing.T) (rs.Fix, string) {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "evil.bin")
	if err := os.WriteFile(p, []byte("X5O!P%@AP EICAR"), 0o644); err != nil {
		t.Fatal(err)
	}
	return rs.Fix{ID: "FIX-CCCCCC", Action: rs.FixQuarantine, Title: "Poner en cuarentena evil.bin", Fingerprints: []string{"m"},
		Domains: []string{rs.DomainMalware}, Target: rs.FixTarget{Kind: "file_set", Name: dir, Paths: []string{p}}, Applyable: true, RequiresAdmin: true}, p
}

func kinds(items []StepItem) string {
	var b []string
	for _, it := range items {
		b = append(b, string(it.Kind))
	}
	return strings.Join(b, ",")
}

func TestBuildSteps(t *testing.T) {
	t.Run("a: upgrade aplicable en debian", func(t *testing.T) {
		e := newEnv(t, "debian")
		items, reason := New(e.cfg).BuildSteps(upgradeFix(), upgradeRep(t, "debian", "openssl"))
		if reason != "" || kinds(items) != "run,run,manual" {
			t.Fatalf("reason=%q kinds=%s %+v", reason, kinds(items), items)
		}
		if strings.Join(items[0].Argv, " ") != "/usr/bin/apt-get update" ||
			strings.Join(items[1].Argv, " ") != "/usr/bin/apt-get -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold install -y --only-upgrade openssl" {
			t.Fatalf("argv: %v / %v", items[0].Argv, items[1].Argv)
		}
		if !strings.Contains(items[2].Command, "needrestart") || items[2].Why == "" {
			t.Fatalf("el paso restante de la guía queda manual con su nota: %+v", items[2])
		}
		for _, it := range items {
			if it.Kind == KindManual && (strings.Contains(it.Command, "apt-get update") || strings.Contains(it.Command, "--only-upgrade")) {
				t.Fatalf("la guía no debe repetir la acción: %+v", it)
			}
		}
	})
	t.Run("b: reinstall en rhel con dnf", func(t *testing.T) {
		e := newEnv(t, "rhel")
		fx := upgradeFix()
		fx.Action, fx.ToVersion = rs.FixReinstall, nil
		items, _ := New(e.cfg).BuildSteps(fx, malwareRep(t, "/usr/lib/libssl.so"))
		var run []StepItem
		for _, it := range items {
			if it.Kind == KindRun {
				run = append(run, it)
			}
		}
		if len(run) != 1 || strings.Join(run[0].Argv, " ") != "/usr/bin/dnf -y reinstall openssl" {
			t.Fatalf("un paso run: %+v", run)
		}
	})
	t.Run("c: cuarentena", func(t *testing.T) {
		e := newEnv(t, "debian")
		fx, p := quarantineFix(t)
		s := New(e.cfg)
		items, _ := s.BuildSteps(fx, malwareRep(t, p))
		if kinds(items) != "info,manual,run,manual" {
			t.Fatalf("kinds=%s %+v", kinds(items), items)
		}
		q := items[2]
		if !q.Internal || len(q.Argv) != 0 || q.Description != "Mover 1 archivo(s) a cuarentena (no se borran)." {
			t.Fatalf("paso de cuarentena: %+v", q)
		}
		if !strings.Contains(items[1].Command, "chmod 000") || !strings.Contains(items[3].Command, "lsof") {
			t.Fatalf("chmod y grep/lsof quedan manuales: %+v", items)
		}
		for _, it := range items {
			if it.Kind == KindManual && movesFile(it.Command) {
				t.Fatalf("el mv de la guía debe ocultarse: %+v", it)
			}
		}
		pv := s.StepsPreview(fx, malwareRep(t, p))
		if pv[2] != "3. run     move to quarantine: "+p {
			t.Fatalf("la cuarentena se muestra sin $: %q", pv[2])
		}
	})
	t.Run("d: sin Apply (no-apply) los pasos de paquete son manuales y no se repiten", func(t *testing.T) {
		e := newEnv(t, "debian")
		e.cfg.NoApply = true
		items, reason := New(e.cfg).BuildSteps(upgradeFix(), upgradeRep(t, "debian", "openssl"))
		if !strings.Contains(reason, "--no-apply") || kinds(items) != "manual,manual,manual" {
			t.Fatalf("reason=%q kinds=%s", reason, kinds(items))
		}
		if items[0].Command != "/usr/bin/apt-get update" || len(items[0].Argv) != 0 {
			t.Fatalf("comando real, sin argv: %+v", items[0])
		}
		n := 0
		for _, it := range items {
			if strings.Contains(it.Command, "--only-upgrade") {
				n++
			}
		}
		if n != 1 {
			t.Fatalf("ningún comando aparece dos veces: %d", n)
		}
	})
	t.Run("d: familia no verificada (darwin)", func(t *testing.T) {
		e := newEnv(t, "darwin")
		e.cfg.OSFamily = "darwin"
		items, reason := New(e.cfg).BuildSteps(upgradeFix(), nil)
		if reason == "" || kinds(items) != "manual" || items[0].Command != "/usr/bin/brew upgrade openssl" {
			t.Fatalf("reason=%q %+v", reason, items)
		}
	})
	t.Run("d: cuarentena sin Apply conserva el mv de la guía", func(t *testing.T) {
		e := newEnv(t, "debian")
		e.cfg.NoApply = true
		fx, p := quarantineFix(t)
		items, _ := New(e.cfg).BuildSteps(fx, malwareRep(t, p))
		if kinds(items) != "info,manual,manual,manual" || !movesFile(items[2].Command) {
			t.Fatalf("kinds=%s %+v", kinds(items), items)
		}
	})
	t.Run("d2: la acción no se puede validar", func(t *testing.T) {
		e := newEnv(t, "debian")
		e.cfg.Inventory = inv("otro") // openssl no está en el inventario (S5)
		items, reason := New(e.cfg).BuildSteps(upgradeFix(), upgradeRep(t, "debian", "openssl"))
		if !strings.Contains(reason, "not installed") || kinds(items) != "manual,manual,manual" {
			t.Fatalf("reason=%q kinds=%s", reason, kinds(items))
		}
		if !strings.Contains(items[0].Command, "sudo apt-get update") {
			t.Fatalf("se conservan todos los pasos de la guía: %+v", items)
		}
	})
	t.Run("e: un comando de guía con metacaracteres nunca es ejecutable", func(t *testing.T) {
		e := newEnv(t, "debian")
		evil := "sudo rm -rf / ; $(curl x) | sh"
		r := &rs.Finding{Remediation: &rs.Remediation{Steps: []rs.RemediationStep{{Order: 1, Description: "x", Command: &evil}}}}
		items, _ := New(e.cfg).BuildSteps(upgradeFix(), r)
		for _, it := range items {
			if it.Command == evil && (it.Kind != KindManual || it.Argv != nil) {
				t.Fatalf("texto de guía convertido en ejecutable: %+v", it)
			}
		}
	})
	t.Run("f y g: índices 1..N y advertencia de impacto sin Apply", func(t *testing.T) {
		e := newEnv(t, "debian")
		e.cfg.NoApply = true
		e.cfg.Inventory = inv("sudo")
		fx := upgradeFix()
		fx.Target.Name = "sudo"
		items, _ := New(e.cfg).BuildSteps(fx, upgradeRep(t, "debian", "sudo"))
		for i, it := range items {
			if it.Index != i+1 || it.Status != StatusPending {
				t.Fatalf("índices: %+v", items)
			}
		}
		if !strings.Contains(items[1].Warning, "is an essential system package") {
			t.Fatalf("el paso manual del paquete lleva la advertencia: %+v", items[1])
		}
	})
}

// ---------- sesión ----------

type fakeShell struct {
	calls  int
	err    error
	during func()
}

func (f *fakeShell) Run(context.Context) error {
	f.calls++
	if f.during != nil {
		f.during()
	}
	return f.err
}

type session struct {
	res  Result
	out  string
	exec *fakeExec
	log  []map[string]any
}

func runSession(t *testing.T, e *env, fx rs.Fix, r *rs.Finding, input string, pre bool) session {
	t.Helper()
	var out bytes.Buffer
	res := New(e.cfg).RunSteps(context.Background(), fx, r, pre, StepIO{Lines: termio.New(strings.NewReader(input)), Out: &out})
	return session{res: res, out: out.String(), exec: e.exec, log: readLog(t, e.data)}
}

func lastSteps(l []map[string]any) []map[string]any {
	var out []map[string]any
	for _, s := range l[len(l)-1]["steps"].([]any) {
		out = append(out, s.(map[string]any))
	}
	return out
}

func TestStepSession(t *testing.T) {
	fx := upgradeFix()
	t.Run("vista previa antes de la confirmación (S3)", func(t *testing.T) {
		e := newEnv(t, "debian")
		s := runSession(t, e, fx, upgradeRep(t, "debian", "openssl"), "nope\n", false)
		iSteps, iType := strings.Index(s.out, "Steps (3):"), strings.Index(s.out, "Type FIX-AAAAAA to start")
		if iSteps < 0 || iType < 0 || iSteps > iType || !strings.Contains(s.out, "1. run     $ /usr/bin/apt-get update") {
			t.Fatalf("la lista debe ir antes del ID:\n%s", s.out)
		}
		e2 := newEnv(t, "debian")
		s2 := runSession(t, e2, fx, upgradeRep(t, "debian", "openssl"), "q\n", true)
		if !strings.Contains(s2.out, "Steps (3):") || strings.Contains(s2.out, "Type FIX-") {
			t.Fatalf("preconfirmada: la lista se muestra y no se repite el ID:\n%s", s2.out)
		}
	})
	t.Run("ID incorrecto", func(t *testing.T) {
		e := newEnv(t, "debian")
		s := runSession(t, e, fx, upgradeRep(t, "debian", "openssl"), "FIX-BBBBBB\n", false)
		if s.res.Outcome != OutcomeCancelled || s.res.Code != 3 || len(s.exec.calls) != 0 || s.log[0]["mode"] != "steps" {
			t.Fatalf("%+v calls=%v", s.res, s.exec.calls)
		}
	})
	t.Run("recorrido: r+y, m (sin shell) + y, s", func(t *testing.T) {
		e := newEnv(t, "debian")
		in := "FIX-AAAAAA\n" + "\n" + "r\n" + "n\n" + "r\ny\n" + "m\ny\n" + "x\n" + "r\n" + "s\n"
		s := runSession(t, e, fx, upgradeRep(t, "debian", "openssl"), in, false)
		if s.res.Outcome != OutcomeCompleted || s.res.Code != 0 {
			t.Fatalf("%+v\n%s", s.res, s.out)
		}
		if len(s.exec.calls) != 1 || strings.Join(s.exec.calls[0], " ") != "/usr/bin/apt-get update" {
			t.Fatalf("solo se ejecuta lo confirmado con y: %v", s.exec.calls)
		}
		for _, want := range []string{"── Step 1 of 3 · run", "── Step 2 of 3 · run", "── Step 3 of 3 · manual",
			"✓ Step 1 done", "✓ Step 2 done manually", "– Step 3 skipped", "Verification: passed",
			"Resolved 2 of 2 findings.", "Summary: 1 run · 1 done manually · 1 skipped · 0 info"} {
			if !strings.Contains(s.out, want) {
				t.Fatalf("falta %q:\n%s", want, s.out)
			}
		}
		if strings.Count(s.out, "[m] do it myself  [s] skip  [q] stop > ") < 3 {
			t.Fatalf("Enter, una tecla inválida y r en un paso manual repiten el prompt:\n%s", s.out)
		}
		st := lastSteps(s.log)
		got := []string{}
		for _, x := range st {
			got = append(got, x["kind"].(string)+":"+x["status"].(string))
		}
		if strings.Join(got, ",") != "run:done,run:done_manually,manual:skipped" || s.log[0]["outcome"] != "completed" {
			t.Fatalf("registro = resumen: %v %v", got, s.log[0]["outcome"])
		}
	})
	t.Run("q detiene sin verificar", func(t *testing.T) {
		e := newEnv(t, "debian")
		s := runSession(t, e, fx, upgradeRep(t, "debian", "openssl"), "FIX-AAAAAA\nq\n", false)
		if s.res.Outcome != OutcomeStopped || s.res.Code != 3 || strings.Contains(s.out, "Verification:") ||
			!strings.Contains(s.out, "Stopped at step 1. Nothing else was run.") {
			t.Fatalf("%+v\n%s", s.res, s.out)
		}
	})
	t.Run("info: c continúa", func(t *testing.T) {
		e := newEnv(t, "debian")
		qfx, p := quarantineFix(t)
		s := runSession(t, e, qfx, malwareRep(t, p), "FIX-CCCCCC\nc\ns\nr\ny\ns\n", false)
		if s.res.Outcome != OutcomeCompleted || !strings.Contains(s.out, "Summary: 1 run · 0 done manually · 2 skipped · 1 info") {
			t.Fatalf("%+v\n%s", s.res, s.out)
		}
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("la cuarentena debe haberse hecho")
		}
	})
	t.Run("sin TTY se rechaza", func(t *testing.T) {
		e := newEnv(t, "debian")
		e.cfg.IsTTY = func() bool { return false }
		s := runSession(t, e, fx, upgradeRep(t, "debian", "openssl"), "", false)
		if s.res.Code != 10 || s.res.Outcome != OutcomeRefused {
			t.Fatalf("%+v", s.res)
		}
	})
}

func TestStepSessionShell(t *testing.T) {
	fx := upgradeFix()
	rest := "y\ns\n"
	in := "FIX-AAAAAA\ns\nm\n" + rest
	reader := strings.NewReader(in)
	e := newEnv(t, "debian")
	sh := &fakeShell{}
	sh.during = func() {
		if reader.Len() != len(rest) {
			t.Errorf("la shell recibe la terminal sin que la sesión haya leído de más: quedan %d bytes", reader.Len())
		}
	}
	var copied string
	e.cfg.Shell = sh
	e.cfg.Copy = func(s string) { copied = s }
	var out bytes.Buffer
	res := New(e.cfg).RunSteps(context.Background(), fx, upgradeRep(t, "debian", "openssl"), false, StepIO{Lines: termio.New(reader), Out: &out})
	if sh.calls != 1 || len(e.exec.calls) != 0 {
		t.Fatalf("m abre la shell una vez y nunca llama al executor: shell=%d exec=%v", sh.calls, e.exec.calls)
	}
	o := out.String()
	if !strings.Contains(o, "── Your shell ── run the command below, then type `exit` to come back (runs as root):\n  $ /usr/bin/apt-get -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold install -y --only-upgrade openssl") {
		t.Fatalf("aviso y comando antes de la shell:\n%s", o)
	}
	if copied != "/usr/bin/apt-get -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold install -y --only-upgrade openssl" || res.Outcome != OutcomeCompleted {
		t.Fatalf("copiado=%q %+v", copied, res)
	}
	if !strings.Contains(o, "✓ Step 2 done manually") {
		t.Fatalf("y → done_manually:\n%s", o)
	}

	t.Run("n vuelve al paso; ErrNoShell usa la alternativa", func(t *testing.T) {
		e := newEnv(t, "debian")
		e.cfg.Shell = &fakeShell{err: ErrNoShell}
		s := runSession(t, e, fx, upgradeRep(t, "debian", "openssl"), "FIX-AAAAAA\nm\nn\nm\ns\ns\ns\n", false)
		if !strings.Contains(s.out, "Cannot open your shell") || !strings.Contains(s.out, "Do it in another terminal") {
			t.Fatalf("%s", s.out)
		}
		if strings.Count(s.out, "── Step 1 of 3") != 1 || strings.Count(s.out, "── Your shell ──") != 2 {
			t.Fatalf("n vuelve al mismo paso:\n%s", s.out)
		}
		if st := lastSteps(s.log); st[0]["status"] != "skipped" {
			t.Fatalf("%v", st)
		}
	})
}

func TestStepSessionFailure(t *testing.T) {
	fx := upgradeFix()
	t.Run("retry pide y otra vez y luego avanza", func(t *testing.T) {
		e := newEnv(t, "debian")
		e.exec.fail = 1
		s := runSession(t, e, fx, upgradeRep(t, "debian", "openssl"), "FIX-AAAAAA\nr\ny\n\nr\ny\ns\ns\n", false)
		if !strings.Contains(s.out, "✗ Step 1 failed (exit 100)") || !strings.Contains(s.out, "E: simulated failure") ||
			!strings.Contains(s.out, "[r] retry  [m] do it myself  [s] skip  [q] stop > ") {
			t.Fatalf("%s", s.out)
		}
		if strings.Count(s.out, "Run this step? type y to confirm:") != 2 || len(s.exec.calls) != 2 || s.res.Outcome != OutcomeCompleted {
			t.Fatalf("calls=%v %+v\n%s", s.exec.calls, s.res, s.out)
		}
		if st := lastSteps(s.log); st[0]["status"] != "done" || st[0]["exit_code"].(float64) != 0 {
			t.Fatalf("gana el último intento: %v", st[0])
		}
	})
	t.Run("q tras el fallo: código 2", func(t *testing.T) {
		e := newEnv(t, "debian")
		e.exec.fail = 1
		s := runSession(t, e, fx, upgradeRep(t, "debian", "openssl"), "FIX-AAAAAA\nr\ny\nq\n", false)
		if s.res.Code != 2 || s.res.Outcome != OutcomeStopped || len(s.exec.calls) != 1 {
			t.Fatalf("%+v %v", s.res, s.exec.calls)
		}
		if st := lastSteps(s.log); len(st) != 1 || st[0]["status"] != "failed" || st[0]["exit_code"].(float64) != 100 {
			t.Fatalf("%v", st)
		}
	})
	t.Run("s tras el fallo: continúa", func(t *testing.T) {
		e := newEnv(t, "debian")
		e.exec.fail = 1
		s := runSession(t, e, fx, upgradeRep(t, "debian", "openssl"), "FIX-AAAAAA\nr\ny\ns\ns\ns\n", false)
		if s.res.Outcome != OutcomeCompleted || !strings.Contains(s.out, "– Step 1 skipped") {
			t.Fatalf("%+v\n%s", s.res, s.out)
		}
	})
}

// cancelLines cancela el contexto al pedir la línea número at (0-based).
type cancelLines struct {
	lines  []string
	at     int
	n      int
	cancel context.CancelFunc
}

func (c *cancelLines) ReadLine(ctx context.Context) (string, error) {
	if c.n == c.at {
		c.cancel()
		<-ctx.Done()
		return "", ctx.Err()
	}
	l := c.lines[c.n]
	c.n++
	return l, nil
}

func TestStepSessionInterrupt(t *testing.T) {
	e := newEnv(t, "debian")
	ctx, cancel := context.WithCancel(context.Background())
	var out bytes.Buffer
	cl := &cancelLines{lines: []string{"FIX-AAAAAA", "r", "y"}, at: 3, cancel: cancel}
	res := New(e.cfg).RunSteps(ctx, upgradeFix(), upgradeRep(t, "debian", "openssl"), false, StepIO{Lines: cl, Out: &out})
	if res.Outcome != OutcomeInterrupted || res.Code != 130 || len(e.exec.calls) != 1 {
		t.Fatalf("%+v calls=%v\n%s", res, e.exec.calls, out.String())
	}
	l := readLog(t, e.data)
	if l[0]["outcome"] != "interrupted" || len(lastSteps(l)) != 1 {
		t.Fatalf("el registro guarda lo decidido hasta ahí: %v", l[0])
	}
}

func TestNoPendingReadDuringChild(t *testing.T) {
	e := newEnv(t, "debian")
	lines := termio.New(strings.NewReader("FIX-AAAAAA\nr\ny\nm\ny\ns\n"))
	check := func(who string) {
		if lines.Pending() {
			t.Errorf("hay una lectura en curso mientras corre %s", who)
		}
	}
	e.cfg.Shell = &fakeShell{during: func() { check("la shell") }}
	e.cfg.Exec = execFunc(func() { check("el comando") })
	var out bytes.Buffer
	res := New(e.cfg).RunSteps(context.Background(), upgradeFix(), upgradeRep(t, "debian", "openssl"), false, StepIO{Lines: lines, Out: &out})
	if res.Outcome != OutcomeCompleted {
		t.Fatalf("%+v\n%s", res, out.String())
	}
}

type execFunc func()

func (f execFunc) Run(context.Context, []string, io.Writer) (int, string, error) {
	f()
	return 0, "ok", nil
}

func TestStepSessionPrevious(t *testing.T) {
	e := newEnv(t, "debian")
	fx := upgradeFix()
	r := upgradeRep(t, "debian", "openssl")
	items, _ := New(e.cfg).BuildSteps(fx, r)
	w := e.cfg.Writer
	_ = appendLog(w, e.data, Attempt{FixID: fx.ID, Mode: "steps", Steps: []StepResult{
		{Kind: "run", Status: "done_manually", Description: items[1].Description},
		{Kind: "manual", Status: "skipped", Description: items[2].Description}}})
	_ = appendLog(w, e.data, Attempt{FixID: fx.ID, Mode: "apply", Steps: []StepResult{{Kind: "run", Status: "failed", Description: items[1].Description}}})
	_ = appendLog(w, e.data, Attempt{FixID: "FIX-ZZZZZZ", Mode: "steps", Steps: []StepResult{{Kind: "run", Status: "failed", Description: items[0].Description}}})
	s := runSession(t, e, fx, r, "FIX-AAAAAA\nq\n", false)
	if !strings.Contains(s.out, "(previous session: done manually)") || !strings.Contains(s.out, "Stopped at step 1") {
		t.Fatalf("%s", s.out)
	}
	if strings.Contains(s.out, "(previous session: failed)") {
		t.Fatalf("se ignoran las líneas apply y de otras soluciones:\n%s", s.out)
	}
	if prev := lastStepsAttempt(e.data, fx.ID); prev == nil || len(prev.Steps) != 2 {
		t.Fatalf("%+v", prev)
	}
}

// Revisión de código: rechazar la confirmación no es un fallo.
func TestDeclinedConfirmationIsNotAFailure(t *testing.T) {
	e := newEnv(t, "debian")
	s := runSession(t, e, upgradeFix(), upgradeRep(t, "debian", "openssl"), "FIX-AAAAAA\nr\nn\nq\n", false)
	if strings.Contains(s.out, "[r] retry") || s.res.Code != 3 || strings.Contains(s.out, "after a failure") || len(s.exec.calls) != 0 {
		t.Fatalf("%+v\n%s", s.res, s.out)
	}
}

// Revisión de código: reintentar una cuarentena que falló a mitad no repite lo ya movido.
func TestQuarantineRetryAfterPartialFailure(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("como root los permisos del directorio no impiden mover el archivo")
	}
	e := newEnv(t, "debian")
	okDir, lockedDir := t.TempDir(), t.TempDir()
	a, b := filepath.Join(okDir, "a.bin"), filepath.Join(lockedDir, "b.bin")
	for _, p := range []string{a, b} {
		if err := os.WriteFile(p, []byte("EICAR "+p), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(lockedDir, 0o555); err != nil { // no se puede sacar b.bin de ahí
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(lockedDir, 0o755) })
	fx := rs.Fix{ID: "FIX-CCCCCC", Action: rs.FixQuarantine, Title: "cuarentena", Fingerprints: []string{"m"},
		Domains: []string{rs.DomainMalware}, Target: rs.FixTarget{Kind: "file_set", Paths: []string{a, b}}, Applyable: true}
	lines := &unlockLines{lines: []string{"FIX-CCCCCC", "r", "y", "r", "y"}, unlockAt: 3, unlock: func() { _ = os.Chmod(lockedDir, 0o755) }}
	var out bytes.Buffer
	res := New(e.cfg).RunSteps(context.Background(), fx, nil, false, StepIO{Lines: lines, Out: &out})
	if res.Outcome != OutcomeCompleted || !strings.Contains(out.String(), "✗ Step 1 failed") || !strings.Contains(out.String(), "✓ Step 1 done") {
		t.Fatalf("%+v\n%s", res, out.String())
	}
	for _, p := range []string{a, b} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s debe estar en cuarentena", p)
		}
	}
}

// unlockLines responde en orden y ejecuta unlock antes de entregar la línea unlockAt.
type unlockLines struct {
	lines    []string
	n        int
	unlockAt int
	unlock   func()
}

func (u *unlockLines) ReadLine(context.Context) (string, error) {
	if u.n >= len(u.lines) {
		return "", io.EOF
	}
	if u.n == u.unlockAt {
		u.unlock()
	}
	l := u.lines[u.n]
	u.n++
	return l, nil
}

// Revisión de código: detalles de BuildSteps.
func TestBuildStepsReviewCases(t *testing.T) {
	t.Run("macOS sin admin: brew nunca con sudo", func(t *testing.T) {
		e := newEnv(t, "darwin")
		e.cfg.OSFamily, e.cfg.NoApply = "darwin", true
		e.cfg.IsAdmin = func() bool { return false }
		items, _ := New(e.cfg).BuildSteps(upgradeFix(), nil)
		if items[0].Command != "/usr/bin/brew upgrade openssl" {
			t.Fatalf("%q", items[0].Command)
		}
	})
	t.Run("linux sin admin: sudo en el comando manual", func(t *testing.T) {
		e := newEnv(t, "debian")
		e.cfg.IsAdmin = func() bool { return false }
		items, _ := New(e.cfg).BuildSteps(upgradeFix(), nil)
		if items[0].Command != "sudo /usr/bin/apt-get update" {
			t.Fatalf("%q", items[0].Command)
		}
	})
	t.Run("el paquete es el propio gestor", func(t *testing.T) {
		e := newEnv(t, "debian")
		e.cfg.Inventory = inv("apt")
		fx := upgradeFix()
		fx.Target.Name = "apt"
		items, _ := New(e.cfg).BuildSteps(fx, upgradeRep(t, "debian", "apt"))
		if kinds(items) != "run,run,manual" {
			t.Fatalf("la guía no repite la actualización de apt: %s %+v", kinds(items), items)
		}
	})
	t.Run("advertencia en el paso que instala, sin pasos de la acción", func(t *testing.T) {
		e := newEnv(t, "debian")
		e.cfg.Inventory = inv("otro")
		fx := upgradeFix()
		fx.Target.Name = "sudo"
		items, _ := New(e.cfg).BuildSteps(fx, upgradeRep(t, "debian", "sudo"))
		for _, it := range items {
			if it.Warning != "" && !strings.Contains(it.Command, "--only-upgrade sudo") {
				t.Fatalf("advertencia en el paso equivocado: %+v", it)
			}
		}
		if !strings.Contains(items[1].Warning, "essential") {
			t.Fatalf("%+v", items)
		}
	})
}

// Revisión de código: la CLI sabe cuándo la shell del operador está abierta (Ctrl+C es suyo).
func TestShellActiveAroundShell(t *testing.T) {
	e := newEnv(t, "debian")
	var events []bool
	active := false
	e.cfg.ShellActive = func(a bool) { events = append(events, a); active = a }
	e.cfg.Shell = &fakeShell{during: func() {
		if !active {
			t.Error("la shell corre sin el aviso")
		}
	}}
	s := runSession(t, e, upgradeFix(), upgradeRep(t, "debian", "openssl"), "FIX-AAAAAA\nm\ny\ns\ns\n", false)
	if len(events) != 2 || !events[0] || events[1] || s.res.Outcome != OutcomeCompleted {
		t.Fatalf("%v %+v", events, s.res)
	}
}
