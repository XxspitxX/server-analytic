package desktop

// Lanzadores de procesos de la consola de análisis (spec 008, research R1 y R17). Viven aquí
// porque internal/desktop es el único paquete autorizado (outfscheck) a abrir procesos del
// escritorio del usuario; la consola (internal/console) no ejecuta nada por su cuenta.

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// ErrNoConsole indica que falta el binario de la consola junto al del análisis.
var ErrNoConsole = errors.New("server-analytic-console no encontrado")

// ConsoleBinary busca el binario de la consola junto a selfExe. Acepta el nombre simple
// (server-analytic-console) y el del paquete (server-analytic-console_<os>_<arch>).
func ConsoleBinary(selfExe string) (string, error) {
	if real, err := filepath.EvalSymlinks(selfExe); err == nil {
		selfExe = real
	}
	dir, base := filepath.Dir(selfExe), filepath.Base(selfExe)
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	cands := []string{"server-analytic-console" + ext}
	if strings.HasPrefix(base, "server-analytic_") {
		cands = append([]string{"server-analytic-console_" + strings.TrimPrefix(base, "server-analytic_")}, cands...)
	}
	for _, c := range cands {
		p := filepath.Join(dir, c)
		if st, err := os.Lstat(p); err == nil && st.Mode().IsRegular() {
			return p, nil
		}
	}
	return "", ErrNoConsole
}

// ExecConsole ejecuta el binario de la consola con la entrada/salida de esta terminal y espera
// a que termine. Ctrl+C lo recibe la consola (mismo grupo de procesos); aquí solo se espera.
func ExecConsole(consoleExe string, args []string) (int, error) {
	if !filepath.IsAbs(consoleExe) {
		return 11, errors.New("ruta de la consola no absoluta")
	}
	cmd := exec.Command(consoleExe, args...) // #nosec G204 -- binario propio junto al ejecutable, argumentos propios
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	defer signal.Stop(sig)
	err := cmd.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode(), nil
	}
	if err != nil {
		return 11, err
	}
	return 0, nil
}

// Broker es el proceso del broker con sus pipes. Done se cierra cuando el proceso termina.
type Broker struct {
	Stdin  io.WriteCloser
	Stdout io.ReadCloser
	Cmd    *exec.Cmd
	Sudo   bool
	Done   chan struct{}
}

// StartBroker lanza `<exe> console-broker <args>`, con sudo si useSudo y existe en rutas del
// sistema (Linux/macOS). sudo pide la contraseña por /dev/tty, en la misma terminal; stdin y
// stdout son los pipes del protocolo y stderr se hereda.
func StartBroker(ctx context.Context, exe string, args []string, useSudo bool) (*Broker, error) {
	if !filepath.IsAbs(exe) {
		return nil, errors.New("ruta del binario no absoluta")
	}
	argv := append([]string{exe, "console-broker"}, args...)
	sudo := false
	if useSudo && runtime.GOOS != "windows" {
		if s, err := lookSystem("sudo"); err == nil {
			argv = append([]string{s, "-p", "server-analytic: contraseña de %u para leer los reportes: ", "--"}, argv...)
			sudo = true
		}
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...) // #nosec G204 -- sudo y binario propio con rutas absolutas; argumentos propios
	cmd.Stderr = os.Stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	b := &Broker{Stdin: in, Stdout: out, Cmd: cmd, Sudo: sudo, Done: make(chan struct{})}
	go func() { _ = cmd.Wait(); close(b.Done) }()
	return b, nil
}

// Stop cierra el pipe del broker (termina al leer EOF) y espera hasta 5 s; después lo mata.
func (b *Broker) Stop() {
	if b == nil {
		return
	}
	_ = b.Stdin.Close()
	select {
	case <-b.Done:
	case <-time.After(5 * time.Second):
		_ = b.Cmd.Process.Kill()
		<-b.Done
	}
}

// ValidLoopbackURL indica si u es una dirección de la consola en loopback.
func ValidLoopbackURL(u string) bool {
	return (strings.HasPrefix(u, "http://127.0.0.1:") || strings.HasPrefix(u, "http://[::1]:")) && !strings.ContainsAny(u, " \t\r\n\"'`")
}

// OpenBrowser abre u en el navegador del usuario sin esperar. Solo acepta direcciones de la
// consola en loopback (sin token: el código de emparejamiento se escribe en la página).
func OpenBrowser(u string) error {
	if !ValidLoopbackURL(u) {
		return errors.New("dirección no permitida")
	}
	argv, err := browserArgv(runtime.GOOS, u)
	if err != nil {
		return err
	}
	cmd := exec.Command(argv[0], argv[1:]...) // #nosec G204 -- abridor del sistema con ruta absoluta y URL de loopback validada
	cmd.Stdin, cmd.Stdout, cmd.Stderr = nil, nil, nil
	detach(cmd)
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

// browserArgv arma el comando que abre el navegador en cada sistema.
func browserArgv(goos, u string) ([]string, error) {
	switch goos {
	case "darwin":
		return []string{"/usr/bin/open", u}, nil
	case "windows":
		rd, err := lookSystem("rundll32.exe")
		if err != nil {
			return nil, err
		}
		return []string{rd, "url.dll,FileProtocolHandler", u}, nil
	default:
		for _, n := range []string{"xdg-open", "gio"} {
			if p, err := lookSystem(n); err == nil {
				if n == "gio" {
					return []string{p, "open", u}, nil
				}
				return []string{p, u}, nil
			}
		}
		return nil, errors.New("no se encontró xdg-open")
	}
}
