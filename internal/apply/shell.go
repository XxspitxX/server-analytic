package apply

// Shell del operador para los pasos "do it myself" (constitución III, "Modo paso a paso"): la
// herramienta abre la shell interactiva del propio operador, SIN argumentos y sin escribir nada
// en ella. Todo lo que se ejecuta ahí lo teclea el operador.

import (
	"bufio"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// ErrNoShell indica que no se pudo abrir la shell del operador.
var ErrNoShell = errors.New("no interactive shell")

// ShellRunner abre la shell del operador y espera a que salga.
type ShellRunner interface {
	Run(ctx context.Context) error
}

// ResolveShell elige la shell del operador (research R4): $SHELL si es una ruta absoluta, sin
// espacios, que existe y figura en shellsFile (/etc/shells); si no, /bin/sh. En Windows,
// %COMSPEC% (o cmd.exe).
func ResolveShell(getenv func(string) string, shellsFile, goos string) string {
	if goos == "windows" {
		if c := getenv("COMSPEC"); c != "" {
			return c
		}
		return "cmd.exe"
	}
	sh := getenv("SHELL")
	if sh == "" || !filepath.IsAbs(sh) || strings.ContainsAny(sh, " \t") {
		return "/bin/sh"
	}
	if st, err := os.Stat(sh); err != nil || st.IsDir() {
		return "/bin/sh"
	}
	f, err := os.Open(shellsFile) // #nosec G304 -- /etc/shells (o el de la prueba)
	if err != nil {
		return "/bin/sh"
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if strings.TrimSpace(sc.Text()) == sh {
			return sh
		}
	}
	return "/bin/sh"
}

// RealShell abre la shell en la terminal actual.
type RealShell struct {
	Path string
}

// command arma el proceso: la ruta sola, sin argumentos, con la entrada y la salida de la
// terminal heredadas (nunca una tubería que la herramienta pueda escribir).
func (r RealShell) command(ctx context.Context) *exec.Cmd {
	cmd := exec.CommandContext(ctx, r.Path) // #nosec G204 -- ruta de ResolveShell, sin argumentos ni entrada inyectada
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd
}

// Run abre la shell y espera a que el operador salga. ErrNoShell si no se pudo iniciar.
func (r RealShell) Run(ctx context.Context) error {
	if r.Path == "" {
		return ErrNoShell
	}
	cmd := r.command(ctx)
	if err := cmd.Start(); err != nil {
		return errors.Join(ErrNoShell, err)
	}
	_ = cmd.Wait() // el código de salida de la shell es del operador
	return nil
}
