package apply

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// RealExecutor ejecuta con exec.CommandContext (argv, sin shell), entorno mínimo y timeout por
// paso. La salida se ve en vivo y se guardan sus últimas 200 líneas para el registro.
type RealExecutor struct {
	Timeout time.Duration
}

// Run ejecuta argv[0] (ruta absoluta) con argv[1:] como argumentos separados.
func (e RealExecutor) Run(ctx context.Context, argv []string, out io.Writer) (int, string, error) {
	if len(argv) == 0 {
		return -1, "", errors.New("empty command")
	}
	to := e.Timeout
	if to == 0 {
		to = 30 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, to)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...) // #nosec G204 -- argv de acciones embebidas, parámetros validados (salvaguardas 4 y 5)
	cmd.Env = minimalEnv()
	// Ctrl+C (o el timeout): primero una interrupción, para que el gestor de paquetes deje su
	// base consistente (dpkg/rpm); si no termina en 30 s, se mata.
	cmd.Cancel = func() error {
		if runtime.GOOS == "windows" {
			return cmd.Process.Kill()
		}
		return cmd.Process.Signal(os.Interrupt)
	}
	cmd.WaitDelay = 30 * time.Second
	var tail tailBuffer
	cmd.Stdout = io.MultiWriter(out, &tail)
	cmd.Stderr = io.MultiWriter(out, &tail)
	err := cmd.Run()
	code := 0
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code, err = ee.ExitCode(), nil
		} else {
			code = -1
		}
	}
	return code, tail.String(), err
}

func minimalEnv() []string {
	if runtime.GOOS == "windows" {
		return []string{"SystemRoot=C:\\Windows", "PATH=C:\\Windows\\System32"}
	}
	return []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C", "DEBIAN_FRONTEND=noninteractive", "HOME=/root"}
}

// tailBuffer conserva las últimas 200 líneas.
type tailBuffer struct {
	lines []string
	cur   bytes.Buffer
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	for _, b := range p {
		if b == '\n' {
			t.lines = append(t.lines, t.cur.String())
			t.cur.Reset()
			if len(t.lines) > 200 {
				t.lines = t.lines[len(t.lines)-200:]
			}
			continue
		}
		t.cur.WriteByte(b)
	}
	return len(p), nil
}

func (t *tailBuffer) String() string {
	l := t.lines
	if t.cur.Len() > 0 {
		l = append(append([]string{}, l...), t.cur.String())
	}
	return strings.Join(l, "\n")
}
