//go:build linux

package desktop

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// ErrNoTerminal indica que no hay ninguna terminal gráfica disponible (FR-013).
var ErrNoTerminal = errors.New("no terminal found")

// terminals: orden de preferencia (research R3) y flag para ejecutar un comando.
// xdg-terminal-exec es el estándar freedesktop que abre la terminal elegida por el usuario y
// recibe el comando tal cual; va primero. Después, la alternativa de Debian/Ubuntu y las
// terminales conocidas (Ptyxis y GNOME Console son las de GNOME desde 2024).
var terminals = []struct{ name, flag string }{
	{"xdg-terminal-exec", ""}, {"x-terminal-emulator", "-e"}, {"ptyxis", "--"}, {"gnome-terminal", "--"},
	{"kgx", "--"}, {"konsole", "-e"}, {"xfce4-terminal", "-x"}, {"mate-terminal", "-x"},
	{"terminator", "-x"}, {"tilix", "-e"}, {"lxterminal", "-e"}, {"qterminal", "-e"},
	{"foot", ""}, {"kitty", ""}, {"alacritty", "-e"}, {"xterm", "-e"},
}

// altFlags: x-terminal-emulator es un enlace a la terminal real. Las de Debian aceptan "-e"
// con el comando en argumentos separados, pero algunas no (Ptyxis rechaza "-e" y no abre
// nada): para esas se usa su propio flag.
var altFlags = map[string]string{
	"ptyxis": "--", "kgx": "--", "gnome-terminal": "--", "kitty": "", "foot": "",
	"xfce4-terminal": "-x", "mate-terminal": "-x", "terminator": "-x",
}

// FindTerminal elige la terminal: SA_TERMINAL ("<ruta absoluta> [flag]") o la primera
// disponible en rutas del sistema.
func FindTerminal(look func(string) (string, error), getenv func(string) string) (string, string, error) {
	return findTerminal(look, getenv, filepath.EvalSymlinks)
}

func findTerminal(look func(string) (string, error), getenv func(string) string, resolve func(string) (string, error)) (string, string, error) {
	if v := strings.TrimSpace(getenv("SA_TERMINAL")); v != "" {
		f := strings.Fields(v)
		if !filepath.IsAbs(f[0]) {
			return "", "", fmt.Errorf("SA_TERMINAL must be an absolute path: %q", f[0])
		}
		flag := ""
		if len(f) > 1 {
			flag = f[1]
		}
		return f[0], flag, nil
	}
	for _, t := range terminals {
		p, err := look(t.name)
		if err != nil || !filepath.IsAbs(p) {
			continue
		}
		flag := t.flag
		if t.name == "x-terminal-emulator" {
			if real, err := resolve(p); err == nil {
				if f, ok := altFlags[filepath.Base(real)]; ok {
					flag = f
				}
			}
		}
		return p, flag, nil
	}
	return "", "", ErrNoTerminal
}

func terminalArgv(term, flag, exe, fixID, hostID, outDir, dataDir string) []string {
	argv := []string{term}
	if flag != "" {
		argv = append(argv, flag)
	}
	return append(argv, exe, "fix", "--link-session", fixID, hostID, "--output-dir", outDir, "--data-dir", dataDir)
}

// systemLook busca binarios solo en rutas del sistema.
func systemLook(name string) (string, error) {
	for _, d := range []string{"/usr/bin", "/usr/local/bin", "/bin", "/usr/sbin", "/sbin"} {
		p := filepath.Join(d, name)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, nil
		}
	}
	return "", os.ErrNotExist
}

// OpenTerminal abre una terminal nueva con la vista de la solución (--link-session). No
// espera a que termine. Los argumentos ya fueron validados y van separados (sin shell).
func OpenTerminal(exe, fixID, hostID, outDir, dataDir string) error {
	if !ValidIDs(fixID, hostID) || !filepath.IsAbs(exe) {
		return ErrInvalidLink
	}
	term, flag, err := FindTerminal(systemLook, os.Getenv)
	if err != nil {
		msg := "No terminal found: run sudo ./run.sh fix " + fixID
		if ns, e := systemLook("notify-send"); e == nil {
			_ = exec.Command(ns, "server-analytic", msg).Start() // #nosec G204 -- argv fijo, mensaje validado
		}
		logLine("no-terminal " + fixID)
		return err
	}
	argv := terminalArgv(term, flag, exe, fixID, hostID, outDir, dataDir)
	cmd := exec.Command(argv[0], argv[1:]...) // #nosec G204 -- terminal resuelta a ruta absoluta; argumentos validados
	cmd.Env = desktopEnv()
	// Sesión propia: la terminal no debe morir cuando termina el proceso que la lanzó (el
	// lanzador del escritorio, o su/sudo en pruebas). Sin heredar la entrada/salida.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = nil, nil, nil
	if err := cmd.Start(); err != nil {
		logLine("terminal-failed " + fixID + " " + err.Error())
		return err
	}
	return cmd.Process.Release()
}

func desktopEnv() []string {
	var env []string
	for _, k := range []string{"DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS", "HOME", "LANG", "XAUTHORITY", "SA_TERMINAL"} {
		if v := os.Getenv(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	return append(env, "PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin")
}

// LogRejected anota un enlace rechazado en $XDG_CACHE_HOME/server-analytic/link.log.
func LogRejected(raw string) { logLine(fmt.Sprintf("rejected %q", raw)) }

func logLine(s string) {
	home := os.Getenv("HOME")
	cache := os.Getenv("XDG_CACHE_HOME")
	if cache == "" || !filepath.IsAbs(cache) {
		if home == "" {
			return
		}
		cache = filepath.Join(home, ".cache")
	}
	dir := filepath.Join(cache, "server-analytic")
	if err := os.MkdirAll(dir, 0o700); err != nil { // #nosec G703 -- caché del propio usuario
		return
	}
	f, err := os.OpenFile(filepath.Join(dir, "link.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600) // #nosec G304 G703 -- archivo propio en la caché del usuario
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
	_, _ = fmt.Fprintf(f, "%s %s\n", time.Now().UTC().Format(time.RFC3339), s)
}
